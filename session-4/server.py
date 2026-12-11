"""TCP File Transfer Server: multithreaded networking engine and Tkinter GUI."""

import argparse
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import queue
import select
import socket
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Any, Callable, Dict, Optional
import uuid

import config
import protocol
import utils


@dataclass
class ClientSession:
    """Tracks metadata for a currently connected TCP client."""

    client_id: str
    ip: str
    port: int
    connected_at: str
    sock: socket.socket


class FileTransferServer:
    """Multithreaded TCP server handling concurrent clients, text, and streamed files."""

    def __init__(
        self,
        received_dir: Path = config.RECEIVED_FILES_DIR,
        event_queue: Optional[queue.Queue] = None,
    ) -> None:
        self.received_dir = received_dir
        self.event_queue = event_queue
        self.logger = utils.setup_logger("tcp_server", "server.log")

        self._server_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False

        self._clients_lock = threading.Lock()
        self._clients: Dict[str, ClientSession] = {}
        self._client_threads: Dict[str, threading.Thread] = {}
        self._client_counter = 0

        self.host = config.DEFAULT_HOST
        self.port = config.DEFAULT_PORT

    @property
    def is_running(self) -> bool:
        return self._running

    def _emit(self, event_type: str, **data: Any) -> None:
        if self.event_queue is not None:
            self.event_queue.put({"event": event_type, **data})

    def start(self, host: str = config.DEFAULT_HOST, port: int = config.DEFAULT_PORT) -> None:
        """Bind TCP socket, start listening, and launch accept loop thread."""
        if self._running:
            return

        utils.ensure_directories()
        self.received_dir.mkdir(parents=True, exist_ok=True)
        validated_port = utils.validate_port(port)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, validated_port))
            sock.listen(config.LISTEN_BACKLOG)
            sock.settimeout(config.ACCEPT_TIMEOUT)
        except OSError:
            sock.close()
            raise

        self.host = host
        self.port = sock.getsockname()[1]
        self._server_sock = sock
        self._stop_event.clear()
        self._running = True

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="ServerAcceptThread",
            daemon=True,
        )
        self._accept_thread.start()

        lan_ip = utils.get_local_ipv4()
        self.logger.info(
            "Server started on %s:%d (LAN IPv4: %s)", self.host, self.port, lan_ip
        )
        self._emit("server_started", host=self.host, port=self.port, lan_ip=lan_ip)

    def stop(self) -> None:
        """Stop accepting new clients and close all active connections gracefully."""
        if not self._running and self._server_sock is None:
            return

        self._stop_event.set()
        self._running = False

        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None

        with self._clients_lock:
            active_sessions = list(self._clients.values())

        for session in active_sessions:
            try:
                session.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                session.sock.close()
            except OSError:
                pass

        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)

        with self._clients_lock:
            threads = list(self._client_threads.values())

        for thread in threads:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=1.0)

        self.logger.info("Server stopped.")
        self._emit("server_stopped")

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._server_sock
            if sock is None:
                break
            try:
                client_sock, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self._stop_event.is_set():
                    self.logger.exception("Accept loop encountered socket error.")
                break

            with self._clients_lock:
                self._client_counter += 1
                client_id = f"C-{self._client_counter:03d}"
                session = ClientSession(
                    client_id=client_id,
                    ip=addr[0],
                    port=addr[1],
                    connected_at=datetime.now().strftime("%H:%M:%S"),
                    sock=client_sock,
                )
                self._clients[client_id] = session

                thread = threading.Thread(
                    target=self._handle_client,
                    args=(session,),
                    name=f"Client-{client_id}",
                    daemon=True,
                )
                self._client_threads[client_id] = thread
                thread.start()

    def _handle_client(self, session: ClientSession) -> None:
        client_label = f"{session.client_id} ({session.ip}:{session.port})"
        self.logger.info("Client connected: %s", client_label)
        self._emit(
            "client_connected",
            client_id=session.client_id,
            ip=session.ip,
            port=session.port,
            connected_at=session.connected_at,
        )

        sock = session.sock
        try:
            while not self._stop_event.is_set():
                # Wait cleanly for incoming data without dropping idle connections.
                try:
                    readable, _, _ = select.select([sock], [], [], 1.0)
                except (OSError, ValueError):
                    break

                if not readable:
                    continue

                sock.settimeout(config.SOCKET_TIMEOUT)
                header = protocol.recv_message(sock)
                msg_type = header["type"]

                if msg_type == config.MSG_TYPE_TEXT:
                    self._process_text_message(session, header)
                elif msg_type == config.MSG_TYPE_FILE:
                    self._process_file_transfer(session, header)
                else:
                    err_msg = f"Unexpected message type from client: {msg_type}"
                    self.logger.warning("%s: %s", client_label, err_msg)
                    self._safe_send_error(sock, "UNSUPPORTED_TYPE", err_msg)

        except protocol.ConnectionClosedError:
            self.logger.info("Client disconnected gracefully: %s", client_label)
        except socket.timeout:
            self.logger.warning("Client timed out during transfer: %s", client_label)
            self._emit(
                "server_log",
                level="WARNING",
                message=f"Connection timed out for {client_label}",
            )
        except protocol.ProtocolError as exc:
            self.logger.warning("Protocol error from %s: %s", client_label, exc)
            self._safe_send_error(sock, "PROTOCOL_ERROR", str(exc))
            self._emit(
                "server_log",
                level="ERROR",
                message=f"Protocol error from {client_label}: {exc}",
            )
        except (ConnectionResetError, BrokenPipeError, OSError) as exc:
            if not self._stop_event.is_set():
                self.logger.warning("Connection lost for %s: %s", client_label, exc)
                self._emit(
                    "server_log",
                    level="WARNING",
                    message=f"Connection lost for {client_label}: {exc}",
                )
        finally:
            try:
                sock.close()
            except OSError:
                pass
            with self._clients_lock:
                self._clients.pop(session.client_id, None)
                self._client_threads.pop(session.client_id, None)
            self._emit(
                "client_disconnected",
                client_id=session.client_id,
                ip=session.ip,
                port=session.port,
            )

    def _process_text_message(self, session: ClientSession, header: Dict[str, Any]) -> None:
        text = header.get("message")
        if not isinstance(text, str) or not text.strip():
            raise protocol.ProtocolError("TEXT message body cannot be empty.")
        if len(text.encode("utf-8")) > config.MAX_TEXT_MESSAGE_LENGTH:
            raise protocol.ProtocolError("TEXT message exceeds maximum allowed length.")

        timestamp = datetime.now().strftime("%H:%M:%S")
        self.logger.info("TEXT from %s:%d -> %s", session.ip, session.port, text)
        self._emit(
            "text_received",
            client_id=session.client_id,
            ip=session.ip,
            port=session.port,
            message=text,
            timestamp=timestamp,
        )

        ack = protocol.make_ack_message(
            ref_type=config.MSG_TYPE_TEXT,
            message="Text message received.",
        )
        protocol.send_message(session.sock, ack)

    def _process_file_transfer(self, session: ClientSession, header: Dict[str, Any]) -> None:
        transfer_id = uuid.uuid4().hex[:8]
        raw_filename = str(header.get("filename", "unknown"))
        try:
            safe_name, expected_size, expected_sha256 = protocol.validate_file_header(header)
        except protocol.ProtocolError as exc:
            self._emit(
                "file_failed",
                transfer_id=transfer_id,
                ip=session.ip,
                filename=utils.sanitize_filename(raw_filename),
                size=0,
                reason=str(exc),
            )
            self._safe_send_error(session.sock, "INVALID_FILE_HEADER", str(exc))
            raise

        self.logger.info(
            "Starting FILE receive [%s] from %s:%d: %s (%s)",
            transfer_id,
            session.ip,
            session.port,
            safe_name,
            utils.format_bytes(expected_size),
        )
        self._emit(
            "file_started",
            transfer_id=transfer_id,
            client_id=session.client_id,
            ip=session.ip,
            filename=safe_name,
            size=expected_size,
        )

        last_percent = -1

        def on_progress(received: int, total: int) -> None:
            nonlocal last_percent
            percent = 100 if total == 0 else int((received * 100) / total)
            if percent != last_percent or received == total:
                last_percent = percent
                self._emit(
                    "file_progress",
                    transfer_id=transfer_id,
                    received=received,
                    total=total,
                    percent=percent,
                )

        try:
            saved_path, size_bytes, verified_sha256 = protocol.receive_file_stream(
                session.sock,
                header,
                self.received_dir,
                progress_callback=on_progress,
            )
        except protocol.ChecksumMismatchError as exc:
            self.logger.error("Checksum mismatch [%s]: %s", transfer_id, exc)
            self._emit(
                "file_failed",
                transfer_id=transfer_id,
                ip=session.ip,
                filename=safe_name,
                size=expected_size,
                reason="SHA-256 checksum mismatch (rejected)",
            )
            self._safe_send_error(session.sock, "CHECKSUM_MISMATCH", str(exc))
            return
        except (protocol.IncompleteTransferError, socket.timeout, OSError) as exc:
            self.logger.error("Incomplete file transfer [%s]: %s", transfer_id, exc)
            self._emit(
                "file_failed",
                transfer_id=transfer_id,
                ip=session.ip,
                filename=safe_name,
                size=expected_size,
                reason=f"Incomplete transfer: {exc}",
            )
            raise

        self.logger.info(
            "Verified & saved FILE [%s]: %s (%s) SHA-256=%s",
            transfer_id,
            saved_path.name,
            utils.format_bytes(size_bytes),
            verified_sha256,
        )
        self._emit(
            "file_completed",
            transfer_id=transfer_id,
            ip=session.ip,
            filename=saved_path.name,
            size=size_bytes,
            sha256=verified_sha256,
            saved_path=str(saved_path),
        )

        ack = protocol.make_ack_message(
            ref_type=config.MSG_TYPE_FILE,
            message=f"File '{saved_path.name}' received and SHA-256 verified.",
            filename=safe_name,
            saved_as=saved_path.name,
            size=size_bytes,
            sha256=verified_sha256,
        )
        protocol.send_message(session.sock, ack)

    @staticmethod
    def _safe_send_error(sock: socket.socket, code: str, message: str) -> None:
        try:
            protocol.send_message(sock, protocol.make_error_message(code, message))
        except OSError:
            pass


class ServerGUI:
    """Tkinter desktop interface for monitoring and controlling FileTransferServer."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("TCP Reliable File Sharing — Server")
        self.root.geometry("980x700")
        self.root.minsize(840, 600)

        self.event_queue: queue.Queue = queue.Queue()
        self.server = FileTransferServer(event_queue=self.event_queue)
        self.local_ip = utils.get_local_ipv4()

        self.port_var = tk.StringVar(value=str(config.DEFAULT_PORT))
        self.ip_var = tk.StringVar(value=self.local_ip)
        self.status_var = tk.StringVar(value="Stopped")
        self.active_transfer_var = tk.StringVar(value="No active file transfer")
        self.progress_var = tk.DoubleVar(value=0.0)

        self._transfer_rows: Dict[str, str] = {}
        self._client_rows: Dict[str, str] = {}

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
        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Subtle.TLabel", foreground="#4b5563")
        style.configure("StatusStop.TLabel", foreground="#b91c1c", font=("Segoe UI", 10, "bold"))
        style.configure("StatusRun.TLabel", foreground="#15803d", font=("Segoe UI", 10, "bold"))

    def _build_layout(self) -> None:
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # Top Control Bar
        top_frame = ttk.LabelFrame(main, text="Server Configuration & Control", padding=10)
        top_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(top_frame, text="Local LAN IPv4:").grid(row=0, column=0, sticky=tk.W, padx=(0, 6))
        ip_entry = ttk.Entry(top_frame, textvariable=self.ip_var, width=18, state="readonly")
        ip_entry.grid(row=0, column=1, sticky=tk.W, padx=(0, 16))

        ttk.Label(top_frame, text="Port:").grid(row=0, column=2, sticky=tk.W, padx=(0, 6))
        self.port_entry = ttk.Entry(top_frame, textvariable=self.port_var, width=8)
        self.port_entry.grid(row=0, column=3, sticky=tk.W, padx=(0, 16))

        self.start_btn = ttk.Button(top_frame, text="Start Server", command=self._start_server)
        self.start_btn.grid(row=0, column=4, padx=(0, 8))

        self.stop_btn = ttk.Button(
            top_frame, text="Stop Server", command=self._stop_server, state=tk.DISABLED
        )
        self.stop_btn.grid(row=0, column=5, padx=(0, 16))

        self.open_dir_btn = ttk.Button(
            top_frame, text="Open received_files/", command=self._open_received_dir
        )
        self.open_dir_btn.grid(row=0, column=6, padx=(0, 16))

        ttk.Label(top_frame, text="Status:").grid(row=0, column=7, sticky=tk.W, padx=(0, 6))
        self.status_label = ttk.Label(
            top_frame, textvariable=self.status_var, style="StatusStop.TLabel"
        )
        self.status_label.grid(row=0, column=8, sticky=tk.W)

        top_frame.columnconfigure(9, weight=1)

        # Middle Split: Connected Clients (left) + Incoming Messages (right)
        mid_pane = ttk.PanedWindow(main, orient=tk.HORIZONTAL)
        mid_pane.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        clients_frame = ttk.LabelFrame(mid_pane, text="Connected Clients", padding=8)
        self.clients_tree = ttk.Treeview(
            clients_frame,
            columns=("id", "ip", "port", "since"),
            show="headings",
            height=8,
        )
        self.clients_tree.heading("id", text="ID")
        self.clients_tree.heading("ip", text="Client IP")
        self.clients_tree.heading("port", text="Port")
        self.clients_tree.heading("since", text="Connected At")
        self.clients_tree.column("id", width=65, anchor=tk.CENTER)
        self.clients_tree.column("ip", width=130)
        self.clients_tree.column("port", width=65, anchor=tk.CENTER)
        self.clients_tree.column("since", width=95, anchor=tk.CENTER)
        self.clients_tree.pack(fill=tk.BOTH, expand=True)
        mid_pane.add(clients_frame, weight=1)

        msg_frame = ttk.LabelFrame(mid_pane, text="Incoming Messages & Activity Log", padding=8)
        self.msg_console = scrolledtext.ScrolledText(
            msg_frame, wrap=tk.WORD, height=8, state=tk.DISABLED, font=("Consolas", 9)
        )
        self.msg_console.pack(fill=tk.BOTH, expand=True)
        mid_pane.add(msg_frame, weight=2)

        # Bottom: File Transfers Table + Active Progress Bar
        transfers_frame = ttk.LabelFrame(main, text="Incoming File Transfers", padding=8)
        transfers_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("ip", "filename", "size", "progress", "status", "checksum")
        self.transfers_tree = ttk.Treeview(
            transfers_frame, columns=columns, show="headings", height=8
        )
        self.transfers_tree.heading("ip", text="Client IP")
        self.transfers_tree.heading("filename", text="File Name")
        self.transfers_tree.heading("size", text="Size")
        self.transfers_tree.heading("progress", text="Progress")
        self.transfers_tree.heading("status", text="Status")
        self.transfers_tree.heading("checksum", text="SHA-256 (Verified)")

        self.transfers_tree.column("ip", width=120)
        self.transfers_tree.column("filename", width=180)
        self.transfers_tree.column("size", width=95, anchor=tk.E)
        self.transfers_tree.column("progress", width=85, anchor=tk.CENTER)
        self.transfers_tree.column("status", width=180)
        self.transfers_tree.column("checksum", width=230)

        scrollbar = ttk.Scrollbar(
            transfers_frame, orient=tk.VERTICAL, command=self.transfers_tree.yview
        )
        self.transfers_tree.configure(yscrollcommand=scrollbar.set)
        self.transfers_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Active transfer progress bar
        progress_frame = ttk.Frame(main, padding=(0, 8, 0, 0))
        progress_frame.pack(fill=tk.X)
        ttk.Label(progress_frame, textvariable=self.active_transfer_var).pack(
            side=tk.LEFT, padx=(0, 12)
        )
        self.progress_bar = ttk.Progressbar(
            progress_frame, variable=self.progress_var, maximum=100.0, length=280
        )
        self.progress_bar.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        self._append_console(
            f"Server ready. Share IP {self.local_ip} and port {self.port_var.get()} with clients."
        )

    def _start_server(self) -> None:
        try:
            port = utils.validate_port(self.port_var.get())
            self.server.start(config.DEFAULT_HOST, port)
        except (ValueError, OSError) as exc:
            messagebox.showerror("Cannot Start Server", str(exc))

    def _stop_server(self) -> None:
        self.server.stop()

    def _open_received_dir(self) -> None:
        utils.ensure_directories()
        target = str(self.server.received_dir.resolve())
        try:
            if sys.platform.startswith("win"):
                os.startfile(target)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", target])
            else:
                subprocess.Popen(["xdg-open", target])
        except OSError as exc:
            messagebox.showerror("Open Folder Failed", str(exc))

    def _append_console(self, line: str) -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.msg_console.configure(state=tk.NORMAL)
        self.msg_console.insert(tk.END, f"[{timestamp}] {line}\n")
        self.msg_console.see(tk.END)
        self.msg_console.configure(state=tk.DISABLED)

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

        if kind == "server_started":
            self.ip_var.set(ev["lan_ip"])
            self.status_var.set(f"Listening on {ev['lan_ip']}:{ev['port']}")
            self.status_label.configure(style="StatusRun.TLabel")
            self.start_btn.configure(state=tk.DISABLED)
            self.stop_btn.configure(state=tk.NORMAL)
            self.port_entry.configure(state=tk.DISABLED)
            self._append_console(f"Server started on {ev['lan_ip']}:{ev['port']}")

        elif kind == "server_stopped":
            self.status_var.set("Stopped")
            self.status_label.configure(style="StatusStop.TLabel")
            self.start_btn.configure(state=tk.NORMAL)
            self.stop_btn.configure(state=tk.DISABLED)
            self.port_entry.configure(state=tk.NORMAL)
            for item in self.clients_tree.get_children():
                self.clients_tree.delete(item)
            self._client_rows.clear()
            self._append_console("Server stopped.")

        elif kind == "client_connected":
            cid = ev["client_id"]
            row_id = self.clients_tree.insert(
                "", tk.END, values=(cid, ev["ip"], ev["port"], ev["connected_at"])
            )
            self._client_rows[cid] = row_id
            self._append_console(f"Client connected: {cid} ({ev['ip']}:{ev['port']})")

        elif kind == "client_disconnected":
            cid = ev["client_id"]
            row_id = self._client_rows.pop(cid, None)
            if row_id and self.clients_tree.exists(row_id):
                self.clients_tree.delete(row_id)
            self._append_console(f"Client disconnected: {cid} ({ev['ip']}:{ev['port']})")

        elif kind == "text_received":
            self._append_console(f"MSG from {ev['ip']}:{ev['port']} -> {ev['message']}")

        elif kind == "file_started":
            tid = ev["transfer_id"]
            size_str = utils.format_bytes(ev["size"])
            row_id = self.transfers_tree.insert(
                "",
                0,
                values=(ev["ip"], ev["filename"], size_str, "0%", "Receiving...", "Pending"),
            )
            self._transfer_rows[tid] = row_id
            self.progress_var.set(0.0)
            self.active_transfer_var.set(f"Receiving {ev['filename']} ({size_str})...")

        elif kind == "file_progress":
            tid = ev["transfer_id"]
            pct = ev["percent"]
            self.progress_var.set(float(pct))
            row_id = self._transfer_rows.get(tid)
            if row_id and self.transfers_tree.exists(row_id):
                vals = list(self.transfers_tree.item(row_id, "values"))
                vals[3] = f"{pct}%"
                self.transfers_tree.item(row_id, values=vals)

        elif kind == "file_completed":
            tid = ev["transfer_id"]
            self.progress_var.set(100.0)
            self.active_transfer_var.set(f"Completed: {ev['filename']} (SHA-256 verified)")
            row_id = self._transfer_rows.get(tid)
            if row_id and self.transfers_tree.exists(row_id):
                vals = list(self.transfers_tree.item(row_id, "values"))
                vals[1] = ev["filename"]
                vals[3] = "100%"
                vals[4] = "Completed (Verified)"
                vals[5] = ev["sha256"]
                self.transfers_tree.item(row_id, values=vals)
            self._append_console(
                f"FILE saved from {ev['ip']}: {ev['filename']} "
                f"({utils.format_bytes(ev['size'])}) | SHA-256: {ev['sha256'][:16]}..."
            )

        elif kind == "file_failed":
            tid = ev["transfer_id"]
            self.active_transfer_var.set(f"Failed: {ev['filename']} ({ev['reason']})")
            row_id = self._transfer_rows.get(tid)
            if row_id and self.transfers_tree.exists(row_id):
                vals = list(self.transfers_tree.item(row_id, "values"))
                vals[4] = f"Rejected: {ev['reason']}"
                vals[5] = "Failed"
                self.transfers_tree.item(row_id, values=vals)
            else:
                self.transfers_tree.insert(
                    "",
                    0,
                    values=(
                        ev["ip"],
                        ev["filename"],
                        utils.format_bytes(ev["size"]),
                        "-",
                        f"Rejected: {ev['reason']}",
                        "Failed",
                    ),
                )
            self._append_console(
                f"FILE rejected from {ev['ip']} ({ev['filename']}): {ev['reason']}"
            )

        elif kind == "server_log":
            self._append_console(f"[{ev['level']}] {ev['message']}")

    def _on_close(self) -> None:
        self.server.stop()
        self.root.destroy()


def run_cli(port: int) -> None:
    """Run the server headlessly in terminal mode (useful for servers/testing)."""
    event_q: queue.Queue = queue.Queue()
    server = FileTransferServer(event_queue=event_q)
    server.start(config.DEFAULT_HOST, port)
    print(f"Server listening on {utils.get_local_ipv4()}:{server.port} (Ctrl+C to stop)")

    try:
        while True:
            try:
                ev = event_q.get(timeout=0.5)
                print(f"[EVENT] {ev}")
            except queue.Empty:
                pass
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP Reliable File Sharing Server")
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT, help="TCP port")
    parser.add_argument("--nogui", action="store_true", help="Run in headless CLI mode")
    args = parser.parse_args()

    if args.nogui:
        run_cli(args.port)
    else:
        root = tk.Tk()
        app = ServerGUI(root)
        app.port_var.set(str(args.port))
        root.mainloop()


if __name__ == "__main__":
    main()
