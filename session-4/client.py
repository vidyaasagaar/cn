"""TCP File Transfer Client: reliable networking client and Tkinter GUI."""

import argparse
from datetime import datetime
from pathlib import Path
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, Optional

import config
import protocol
import utils


class ServerRejectedError(Exception):
    """Raised when the server responds with an ERROR frame."""


class FileTransferClient:
    """Reliable TCP client for sending text messages and SHA-256 verified files."""

    def __init__(self, event_queue: Optional[queue.Queue] = None) -> None:
        self.event_queue = event_queue
        self.logger = utils.setup_logger("tcp_client", "client.log")

        self._sock: Optional[socket.socket] = None
        self._io_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._connected = False
        self.server_host = ""
        self.server_port = config.DEFAULT_PORT

    @property
    def is_connected(self) -> bool:
        with self._state_lock:
            return self._connected and self._sock is not None

    def _emit(self, event_type: str, **data: Any) -> None:
        if self.event_queue is not None:
            self.event_queue.put({"event": event_type, **data})

    def connect(self, host: str, port: int) -> None:
        """Open a TCP connection to `(host, port)`."""
        clean_host = host.strip()
        if not clean_host:
            raise ValueError("Server IP address cannot be empty.")
        validated_port = utils.validate_port(port)

        with self._state_lock:
            if self._connected:
                return

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(config.CONNECT_TIMEOUT)
        try:
            sock.connect((clean_host, validated_port))
            sock.settimeout(config.SOCKET_TIMEOUT)
        except OSError as exc:
            sock.close()
            self.logger.error("Failed to connect to %s:%d: %s", clean_host, validated_port, exc)
            raise

        with self._state_lock:
            self._sock = sock
            self._connected = True
            self.server_host = clean_host
            self.server_port = validated_port
            self._cancel_event.clear()

        self.logger.info("Connected to server %s:%d", clean_host, validated_port)
        self._emit("connected", host=clean_host, port=validated_port)

    def disconnect(self, reason: str = "Disconnected by user") -> None:
        """Close the active TCP connection cleanly."""
        self._cancel_event.set()
        with self._state_lock:
            sock = self._sock
            was_connected = self._connected
            self._sock = None
            self._connected = False

        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        if was_connected:
            self.logger.info("Disconnected from %s:%d (%s)", self.server_host, self.server_port, reason)
            self._emit("disconnected", reason=reason)

    def cancel_transfer(self) -> None:
        """Signal any active file transfer to abort."""
        self._cancel_event.set()

    def _require_socket(self) -> socket.socket:
        with self._state_lock:
            if not self._connected or self._sock is None:
                raise ConnectionError("Not connected to server.")
            return self._sock

    def send_text(self, message: str) -> Dict[str, Any]:
        """Send a text message and verify server ACK."""
        msg_dict = protocol.make_text_message(message)

        with self._io_lock:
            sock = self._require_socket()
            try:
                protocol.send_message(sock, msg_dict)
                resp = protocol.recv_message(sock)
            except (protocol.ConnectionClosedError, ConnectionResetError, BrokenPipeError, socket.timeout, OSError) as exc:
                self.disconnect(f"Connection lost: {exc}")
                raise ConnectionError(f"Connection lost while sending message: {exc}") from exc

        if resp.get("type") == config.MSG_TYPE_ERROR:
            err_msg = resp.get("message", "Server rejected text message.")
            self.logger.error("Server ERROR for text: %s", err_msg)
            raise ServerRejectedError(err_msg)

        if resp.get("type") != config.MSG_TYPE_ACK or resp.get("ref_type") != config.MSG_TYPE_TEXT:
            raise protocol.ProtocolError(f"Unexpected server response to TEXT: {resp}")

        self.logger.info("TEXT acknowledged by server: %r", message[:80])
        return resp

    def send_file(
        self,
        filepath: Path,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> Dict[str, Any]:
        """Stream a file to the server and verify SHA-256 acknowledgment."""
        if not filepath.is_file():
            raise FileNotFoundError(f"Selected file does not exist: {filepath}")

        self._cancel_event.clear()

        with self._io_lock:
            sock = self._require_socket()
            try:
                self._emit("hashing_started", filename=filepath.name)
                safe_name, total_size, local_sha256 = protocol.send_file_stream(
                    sock,
                    filepath,
                    progress_callback=progress_callback,
                    cancel_event=self._cancel_event,
                )
                resp = protocol.recv_message(sock)
            except protocol.TransferCancelledError:
                # Close socket immediately so the server detects EOF and discards the partial file.
                self.disconnect("Transfer cancelled mid-stream")
                raise
            except (
                protocol.ConnectionClosedError,
                ConnectionResetError,
                BrokenPipeError,
                socket.timeout,
                OSError,
            ) as exc:
                self.disconnect(f"Connection lost: {exc}")
                raise ConnectionError(f"Connection lost during file transfer: {exc}") from exc

        if resp.get("type") == config.MSG_TYPE_ERROR:
            err_msg = resp.get("message", "Server rejected file transfer.")
            self.logger.error("Server ERROR for file %s: %s", safe_name, err_msg)
            raise ServerRejectedError(err_msg)

        if resp.get("type") != config.MSG_TYPE_ACK or resp.get("ref_type") != config.MSG_TYPE_FILE:
            raise protocol.ProtocolError(f"Unexpected server response to FILE: {resp}")

        ack_sha256 = str(resp.get("sha256", "")).lower()
        if ack_sha256 != local_sha256:
            raise protocol.ChecksumMismatchError(
                f"Server ACK checksum ({ack_sha256}) does not match local SHA-256 ({local_sha256})."
            )

        self.logger.info(
            "FILE '%s' (%s) acknowledged by server as '%s' | SHA-256=%s",
            safe_name,
            utils.format_bytes(total_size),
            resp.get("saved_as", safe_name),
            local_sha256,
        )
        return resp


class ClientGUI:
    """Tkinter desktop interface for FileTransferClient."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("TCP Reliable File Sharing — Client")
        self.root.geometry("860x640")
        self.root.minsize(740, 540)

        self.event_queue: queue.Queue = queue.Queue()
        self.client = FileTransferClient(event_queue=self.event_queue)

        self.host_var = tk.StringVar(value=config.DEFAULT_CLIENT_HOST)
        self.port_var = tk.StringVar(value=str(config.DEFAULT_PORT))
        self.status_var = tk.StringVar(value="Disconnected")
        self.selected_file_var = tk.StringVar(value="No file selected")
        self.transfer_status_var = tk.StringVar(value="Idle")
        self.progress_var = tk.DoubleVar(value=0.0)

        self._selected_filepath: Optional[Path] = None
        self._busy = False

        self._configure_styles()
        self._build_layout()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_events)

    def _configure_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("StatusOff.TLabel", foreground="#b91c1c", font=("Segoe UI", 10, "bold"))
        style.configure("StatusOn.TLabel", foreground="#15803d", font=("Segoe UI", 10, "bold"))
        style.configure("StatusBusy.TLabel", foreground="#b45309", font=("Segoe UI", 10, "bold"))

    def _build_layout(self) -> None:
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # Connection Panel
        conn_frame = ttk.LabelFrame(main, text="Server Connection", padding=10)
        conn_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(conn_frame, text="Server IP:").grid(row=0, column=0, sticky=tk.W, padx=(0, 6))
        self.host_entry = ttk.Entry(conn_frame, textvariable=self.host_var, width=20)
        self.host_entry.grid(row=0, column=1, sticky=tk.W, padx=(0, 14))

        ttk.Label(conn_frame, text="Port:").grid(row=0, column=2, sticky=tk.W, padx=(0, 6))
        self.port_entry = ttk.Entry(conn_frame, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=3, sticky=tk.W, padx=(0, 14))

        self.connect_btn = ttk.Button(conn_frame, text="Connect", command=self._connect)
        self.connect_btn.grid(row=0, column=4, padx=(0, 8))

        self.disconnect_btn = ttk.Button(
            conn_frame, text="Disconnect", command=self._disconnect, state=tk.DISABLED
        )
        self.disconnect_btn.grid(row=0, column=5, padx=(0, 16))

        ttk.Label(conn_frame, text="Status:").grid(row=0, column=6, sticky=tk.W, padx=(0, 6))
        self.status_label = ttk.Label(
            conn_frame, textvariable=self.status_var, style="StatusOff.TLabel"
        )
        self.status_label.grid(row=0, column=7, sticky=tk.W)
        conn_frame.columnconfigure(8, weight=1)

        # Text Message Panel
        msg_frame = ttk.LabelFrame(main, text="Send Text Message", padding=10)
        msg_frame.pack(fill=tk.X, pady=(0, 10))

        self.msg_entry = ttk.Entry(msg_frame)
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.msg_entry.bind("<Return>", lambda _e: self._send_text())

        self.send_msg_btn = ttk.Button(
            msg_frame, text="Send Message", command=self._send_text, state=tk.DISABLED
        )
        self.send_msg_btn.pack(side=tk.RIGHT)

        # File Transfer Panel
        file_frame = ttk.LabelFrame(main, text="Send File (SHA-256 Verified)", padding=10)
        file_frame.pack(fill=tk.X, pady=(0, 10))

        row1 = ttk.Frame(file_frame)
        row1.pack(fill=tk.X, pady=(0, 8))

        self.browse_btn = ttk.Button(row1, text="Choose File...", command=self._choose_file)
        self.browse_btn.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(row1, textvariable=self.selected_file_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )

        self.cancel_btn = ttk.Button(
            row1, text="Cancel", command=self._cancel_transfer, state=tk.DISABLED
        )
        self.cancel_btn.pack(side=tk.RIGHT, padx=(8, 0))

        self.send_file_btn = ttk.Button(
            row1, text="Send File", command=self._send_file, state=tk.DISABLED
        )
        self.send_file_btn.pack(side=tk.RIGHT)

        row2 = ttk.Frame(file_frame)
        row2.pack(fill=tk.X)

        self.progress_bar = ttk.Progressbar(
            row2, variable=self.progress_var, maximum=100.0
        )
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 12))

        ttk.Label(row2, textvariable=self.transfer_status_var, width=34, anchor=tk.E).pack(
            side=tk.RIGHT
        )

        # Transfer & Message History
        hist_frame = ttk.LabelFrame(main, text="Transfer & Message History", padding=8)
        hist_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("time", "type", "item", "size", "status", "details")
        self.history_tree = ttk.Treeview(
            hist_frame, columns=columns, show="headings", height=10
        )
        self.history_tree.heading("time", text="Time")
        self.history_tree.heading("type", text="Type")
        self.history_tree.heading("item", text="Message / File")
        self.history_tree.heading("size", text="Size")
        self.history_tree.heading("status", text="Status")
        self.history_tree.heading("details", text="Server Ack / Details")

        self.history_tree.column("time", width=75, anchor=tk.CENTER)
        self.history_tree.column("type", width=65, anchor=tk.CENTER)
        self.history_tree.column("item", width=180)
        self.history_tree.column("size", width=85, anchor=tk.E)
        self.history_tree.column("status", width=130)
        self.history_tree.column("details", width=260)

        scrollbar = ttk.Scrollbar(
            hist_frame, orient=tk.VERTICAL, command=self.history_tree.yview
        )
        self.history_tree.configure(yscrollcommand=scrollbar.set)
        self.history_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        connected = self.client.is_connected
        self.send_msg_btn.configure(state=tk.NORMAL if (connected and not busy) else tk.DISABLED)
        self.send_file_btn.configure(
            state=tk.NORMAL
            if (connected and not busy and self._selected_filepath is not None)
            else tk.DISABLED
        )
        self.browse_btn.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.cancel_btn.configure(state=tk.NORMAL if busy else tk.DISABLED)

    def _connect(self) -> None:
        host = self.host_var.get().strip()
        try:
            port = utils.validate_port(self.port_var.get())
        except ValueError as exc:
            messagebox.showerror("Invalid Port", str(exc))
            return

        if not host:
            messagebox.showerror("Invalid Host", "Please enter the Server LAN IPv4 address.")
            return

        self.status_var.set("Connecting...")
        self.status_label.configure(style="StatusBusy.TLabel")
        self.connect_btn.configure(state=tk.DISABLED)

        def worker() -> None:
            try:
                self.client.connect(host, port)
            except OSError as exc:
                self.event_queue.put({"event": "connect_failed", "error": str(exc)})

        threading.Thread(target=worker, name="ClientConnectThread", daemon=True).start()

    def _disconnect(self) -> None:
        self.client.disconnect()

    def _choose_file(self) -> None:
        path_str = filedialog.askopenfilename(title="Select a file to send")
        if not path_str:
            return
        filepath = Path(path_str)
        if not filepath.is_file():
            return
        self._selected_filepath = filepath
        size_str = utils.format_bytes(filepath.stat().st_size)
        self.selected_file_var.set(f"{filepath.name} ({size_str})")
        self._set_busy(self._busy)

    def _send_text(self) -> None:
        if not self.client.is_connected or self._busy:
            return
        text = self.msg_entry.get().strip()
        if not text:
            messagebox.showwarning("Empty Message", "Please enter a text message to send.")
            return

        self.msg_entry.delete(0, tk.END)
        self._set_busy(True)
        self.transfer_status_var.set("Sending message...")

        def worker() -> None:
            try:
                ack = self.client.send_text(text)
                self.event_queue.put(
                    {
                        "event": "text_sent",
                        "text": text,
                        "ack_message": ack.get("message", "ACK received"),
                    }
                )
            except Exception as exc:
                self.event_queue.put({"event": "text_failed", "text": text, "error": str(exc)})

        threading.Thread(target=worker, name="ClientTextThread", daemon=True).start()

    def _send_file(self) -> None:
        if not self.client.is_connected or self._busy or self._selected_filepath is None:
            return

        filepath = self._selected_filepath
        if not filepath.is_file():
            messagebox.showerror("File Missing", f"Cannot find file: {filepath}")
            return

        self._set_busy(True)
        self.progress_var.set(0.0)
        self.transfer_status_var.set("Computing SHA-256...")

        def worker() -> None:
            last_percent = -1
            start_time = time.monotonic()

            def on_progress(sent: int, total: int) -> None:
                nonlocal last_percent
                pct = 100 if total == 0 else int((sent * 100) / total)
                if pct != last_percent or sent == total:
                    last_percent = pct
                    elapsed = max(0.001, time.monotonic() - start_time)
                    speed = utils.format_bytes(int(sent / elapsed))
                    self.event_queue.put(
                        {
                            "event": "file_progress",
                            "percent": pct,
                            "sent": sent,
                            "total": total,
                            "speed": f"{speed}/s",
                        }
                    )

            try:
                ack = self.client.send_file(filepath, progress_callback=on_progress)
                self.event_queue.put(
                    {
                        "event": "file_sent",
                        "filename": filepath.name,
                        "size": filepath.stat().st_size,
                        "ack": ack,
                    }
                )
            except Exception as exc:
                self.event_queue.put(
                    {
                        "event": "file_failed",
                        "filename": filepath.name,
                        "size": filepath.stat().st_size if filepath.exists() else 0,
                        "error": str(exc),
                    }
                )

        threading.Thread(target=worker, name="ClientFileThread", daemon=True).start()

    def _cancel_transfer(self) -> None:
        self.client.cancel_transfer()
        self.transfer_status_var.set("Cancelling transfer...")

    def _add_history(self, kind: str, item: str, size: str, status: str, details: str) -> None:
        now = datetime.now().strftime("%H:%M:%S")
        self.history_tree.insert("", 0, values=(now, kind, item, size, status, details))

    def _poll_events(self) -> None:
        while True:
            try:
                ev = self.event_queue.get_nowait()
            except queue.Empty:
                break
            self._handle_event(ev)

        self.root.after(100, self._poll_events)

    def _handle_event(self, ev: Dict[str, Any]) -> None:
        kind = ev.get("event")

        if kind == "connected":
            self.status_var.set(f"Connected ({ev['host']}:{ev['port']})")
            self.status_label.configure(style="StatusOn.TLabel")
            self.connect_btn.configure(state=tk.DISABLED)
            self.disconnect_btn.configure(state=tk.NORMAL)
            self.host_entry.configure(state=tk.DISABLED)
            self.port_entry.configure(state=tk.DISABLED)
            self._set_busy(False)
            self._add_history("CONN", f"{ev['host']}:{ev['port']}", "-", "Connected", "TCP handshake OK")

        elif kind == "connect_failed":
            self.status_var.set("Disconnected")
            self.status_label.configure(style="StatusOff.TLabel")
            self.connect_btn.configure(state=tk.NORMAL)
            self._add_history("CONN", self.host_var.get(), "-", "Failed", ev["error"])
            messagebox.showerror("Connection Failed", ev["error"])

        elif kind == "disconnected":
            self.status_var.set("Disconnected")
            self.status_label.configure(style="StatusOff.TLabel")
            self.connect_btn.configure(state=tk.NORMAL)
            self.disconnect_btn.configure(state=tk.DISABLED)
            self.host_entry.configure(state=tk.NORMAL)
            self.port_entry.configure(state=tk.NORMAL)
            self._set_busy(False)
            self.transfer_status_var.set("Disconnected")
            self._add_history("CONN", "-", "-", "Disconnected", ev.get("reason", "Closed"))

        elif kind == "text_sent":
            self._set_busy(False)
            self.transfer_status_var.set("Message acknowledged")
            preview = ev["text"] if len(ev["text"]) <= 45 else ev["text"][:42] + "..."
            self._add_history(
                "TEXT",
                preview,
                f"{len(ev['text'].encode('utf-8'))} B",
                "ACK Verified",
                ev["ack_message"],
            )

        elif kind == "text_failed":
            self._set_busy(False)
            self.transfer_status_var.set("Message failed")
            self._add_history("TEXT", ev["text"][:40], "-", "Failed", ev["error"])
            messagebox.showerror("Message Send Failed", ev["error"])

        elif kind == "hashing_started":
            self.transfer_status_var.set(f"Hashing {ev['filename']}...")

        elif kind == "file_progress":
            pct = ev["percent"]
            self.progress_var.set(float(pct))
            self.transfer_status_var.set(f"Uploading: {pct}% ({ev['speed']})")

        elif kind == "file_sent":
            self._set_busy(False)
            self.progress_var.set(100.0)
            ack = ev["ack"]
            sha_short = str(ack.get("sha256", ""))[:16]
            saved_as = ack.get("saved_as", ev["filename"])
            self.transfer_status_var.set("Transfer verified (ACK OK)")
            self._add_history(
                "FILE",
                ev["filename"],
                utils.format_bytes(ev["size"]),
                "ACK Verified",
                f"Saved as '{saved_as}' | SHA-256: {sha_short}...",
            )
            messagebox.showinfo(
                "Transfer Successful",
                f"File '{ev['filename']}' transferred and verified.\n"
                f"Saved on server as: {saved_as}\n"
                f"SHA-256: {ack.get('sha256', '')}",
            )

        elif kind == "file_failed":
            self._set_busy(False)
            self.transfer_status_var.set("Transfer failed")
            self._add_history(
                "FILE",
                ev["filename"],
                utils.format_bytes(ev["size"]),
                "Failed",
                ev["error"],
            )
            messagebox.showerror("File Transfer Failed", ev["error"])

    def _on_close(self) -> None:
        self.client.disconnect("Application closed")
        self.root.destroy()


def run_cli(host: str, port: int) -> None:
    """Interactive terminal client mode (--nogui)."""
    client = FileTransferClient()
    client.connect(host, port)
    print(f"Connected to {host}:{port}. Commands: /msg <text>, /file <path>, /quit")
    try:
        while client.is_connected:
            raw = input("> ").strip()
            if not raw:
                continue
            if raw == "/quit":
                break
            if raw.startswith("/msg "):
                ack = client.send_text(raw[5:])
                print("Server ACK:", ack.get("message"))
            elif raw.startswith("/file "):
                path = Path(raw[6:].strip().strip('"'))
                ack = client.send_file(
                    path,
                    progress_callback=lambda s, t: print(
                        f"\rProgress: {100 if t == 0 else int(s * 100 / t)}%", end=""
                    ),
                )
                print(f"\nServer ACK: saved as {ack.get('saved_as')} | SHA-256={ack.get('sha256')}")
            else:
                print("Unknown command. Use /msg <text>, /file <path>, or /quit")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        client.disconnect()


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP Reliable File Sharing Client")
    parser.add_argument("--host", default=config.DEFAULT_CLIENT_HOST, help="Server IPv4 address")
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT, help="Server TCP port")
    parser.add_argument("--nogui", action="store_true", help="Run in headless CLI mode")
    args = parser.parse_args()

    if args.nogui:
        run_cli(args.host, args.port)
    else:
        root = tk.Tk()
        app = ClientGUI(root)
        app.host_var.set(args.host)
        app.port_var.set(str(args.port))
        root.mainloop()


if __name__ == "__main__":
    main()
