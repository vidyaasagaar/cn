"""Automated unit and TCP integration test suite for tcp-file-sharing."""

import os
from pathlib import Path
import queue
import socket
import struct
import tempfile
import threading
import time
import tkinter as tk
import unittest

import config
import protocol
import utils
from client import ClientGUI, FileTransferClient, ServerRejectedError
from server import FileTransferServer, ServerGUI


def get_free_port() -> int:
    """Find an available ephemeral port >= 1024 on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        if port < config.MIN_PORT:
            return get_free_port()
        return port


class FragmentedSocketMock:
    """Simulates a TCP socket that delivers at most `max_chunk` bytes per recv()."""

    def __init__(self, payload: bytes, max_chunk: int = 3) -> None:
        self._data = payload
        self._pos = 0
        self._max_chunk = max_chunk

    def recv(self, bufsize: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        n = min(bufsize, self._max_chunk, len(self._data) - self._pos)
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk


class TestProtocolAndSecurity(unittest.TestCase):
    """Unit tests for framing, partial reads, sanitization, and overwrite protection."""

    def test_sanitize_filename_blocks_traversal_and_reserved(self) -> None:
        self.assertEqual(utils.sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(utils.sanitize_filename(r"C:\Windows\System32\cmd.exe"), "cmd.exe")
        self.assertEqual(utils.sanitize_filename("..\\..\\secret.txt"), "secret.txt")
        self.assertEqual(utils.sanitize_filename("CON.txt"), "file_CON.txt")
        self.assertEqual(utils.sanitize_filename("..."), "received_file")
        self.assertEqual(utils.sanitize_filename('bad<>:"|?*.txt'), "bad_______.txt")

    def test_unique_filepath_prevents_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            p1 = dest / "report.txt"
            p1.write_text("first", encoding="utf-8")

            src = dest / ".tmp_part"
            src.write_text("second", encoding="utf-8")
            saved = utils.finalize_temp_file(src, dest, "report.txt")

            self.assertEqual(saved.name, "report (1).txt")
            self.assertEqual(p1.read_text(encoding="utf-8"), "first")
            self.assertEqual(saved.read_text(encoding="utf-8"), "second")

    def test_recv_message_handles_fragmented_tcp_stream(self) -> None:
        msg = protocol.make_text_message("Fragmented TCP test message!")
        import json

        encoded = json.dumps(msg).encode("utf-8")
        wire_bytes = struct.pack(config.HEADER_PREFIX_FORMAT, len(encoded)) + encoded
        fake_sock = FragmentedSocketMock(wire_bytes, max_chunk=2)

        parsed = protocol.recv_message(fake_sock)  # type: ignore[arg-type]
        self.assertEqual(parsed["type"], "TEXT")
        self.assertEqual(parsed["message"], "Fragmented TCP test message!")

    def test_oversized_metadata_header_rejected(self) -> None:
        bad_len = config.MAX_METADATA_SIZE + 100
        wire_bytes = struct.pack(config.HEADER_PREFIX_FORMAT, bad_len) + b"{}"
        fake_sock = FragmentedSocketMock(wire_bytes, max_chunk=4)

        with self.assertRaises(protocol.ProtocolError):
            protocol.recv_message(fake_sock)  # type: ignore[arg-type]


class TestEndToEndTCPTransfers(unittest.TestCase):
    """Real localhost TCP integration tests simulating LAN client-server workflows."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.received_dir = self.base / "received_files"
        self.client_dir = self.base / "client_files"
        self.received_dir.mkdir(parents=True, exist_ok=True)
        self.client_dir.mkdir(parents=True, exist_ok=True)

        self.server_events: queue.Queue = queue.Queue()
        self.server = FileTransferServer(
            received_dir=self.received_dir, event_queue=self.server_events
        )
        self.port = get_free_port()
        self.server.start("127.0.0.1", self.port)

    def tearDown(self) -> None:
        self.server.stop()
        self.tmp_dir.cleanup()

    def _drain_events(self, timeout: float = 1.0) -> list[dict]:
        items = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                items.append(self.server_events.get(timeout=0.05))
            except queue.Empty:
                if items:
                    break
        return items

    def test_text_message_and_ack(self) -> None:
        client = FileTransferClient()
        client.connect("127.0.0.1", self.port)
        try:
            ack = client.send_text("Hello from client laptop!")
            self.assertEqual(ack["type"], "ACK")
            self.assertEqual(ack["ref_type"], "TEXT")
            self.assertEqual(ack["status"], "OK")
        finally:
            client.disconnect()

        events = self._drain_events()
        text_events = [e for e in events if e.get("event") == "text_received"]
        self.assertEqual(len(text_events), 1)
        self.assertEqual(text_events[0]["message"], "Hello from client laptop!")

    def test_small_text_file_and_duplicate_name_preservation(self) -> None:
        sample = self.client_dir / "notes.txt"
        sample.write_text("TCP reliability lab test content.\nLine 2.", encoding="utf-8")
        expected_hash = utils.compute_sha256(sample)

        client = FileTransferClient()
        client.connect("127.0.0.1", self.port)
        try:
            ack1 = client.send_file(sample)
            self.assertEqual(ack1["saved_as"], "notes.txt")
            self.assertEqual(ack1["sha256"], expected_hash)

            # Second upload of same name must NOT overwrite first file
            ack2 = client.send_file(sample)
            self.assertEqual(ack2["saved_as"], "notes (1).txt")
            self.assertEqual(ack2["sha256"], expected_hash)
        finally:
            client.disconnect()

        saved_1 = self.received_dir / "notes.txt"
        saved_2 = self.received_dir / "notes (1).txt"
        self.assertTrue(saved_1.is_file())
        self.assertTrue(saved_2.is_file())
        self.assertEqual(utils.compute_sha256(saved_1), expected_hash)
        self.assertEqual(utils.compute_sha256(saved_2), expected_hash)

    def test_large_file_transfer_over_10mb(self) -> None:
        large_file = self.client_dir / "dataset_12mb.bin"
        total_size = 12 * 1024 * 1024  # 12 MB
        # Deterministic pseudo-random pattern written in 1 MB blocks
        block = os.urandom(1024 * 1024)
        with open(large_file, "wb") as f:
            for _ in range(12):
                f.write(block)
        expected_hash = utils.compute_sha256(large_file)

        progress_updates = []
        client = FileTransferClient()
        client.connect("127.0.0.1", self.port)
        try:
            ack = client.send_file(
                large_file,
                progress_callback=lambda sent, tot: progress_updates.append((sent, tot)),
            )
            self.assertEqual(ack["size"], total_size)
            self.assertEqual(ack["sha256"], expected_hash)
        finally:
            client.disconnect()

        self.assertGreater(len(progress_updates), 10)
        self.assertEqual(progress_updates[-1], (total_size, total_size))
        saved_file = self.received_dir / "dataset_12mb.bin"
        self.assertTrue(saved_file.is_file())
        self.assertEqual(saved_file.stat().st_size, total_size)
        self.assertEqual(utils.compute_sha256(saved_file), expected_hash)

    def test_zero_byte_file_transfer(self) -> None:
        empty_file = self.client_dir / "empty.dat"
        empty_file.write_bytes(b"")
        expected_hash = utils.compute_sha256(empty_file)

        client = FileTransferClient()
        client.connect("127.0.0.1", self.port)
        try:
            ack = client.send_file(empty_file)
            self.assertEqual(ack["size"], 0)
            self.assertEqual(ack["sha256"], expected_hash)
        finally:
            client.disconnect()

        self.assertTrue((self.received_dir / "empty.dat").is_file())

    def test_incomplete_transfer_discarded_and_reconnect_works(self) -> None:
        # Simulate abrupt disconnect mid-transfer using raw socket
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.connect(("127.0.0.1", self.port))
        fake_header = protocol.make_file_message(
            "aborted_video.bin", 1024 * 1024, "a" * 64
        )
        protocol.send_message(raw_sock, fake_header)
        protocol.send_all(raw_sock, b"X" * 4096)  # Send only 4 KB of 1 MB
        raw_sock.close()

        # Wait briefly for server handler to detect EOF and clean up .part file
        time.sleep(0.3)
        leftover_files = list(self.received_dir.iterdir())
        self.assertEqual(leftover_files, [], "Incomplete file or .part must be removed")

        # Reconnect with a clean client and transfer a valid file
        good_file = self.client_dir / "after_reconnect.txt"
        good_file.write_text("Recovered transfer works!", encoding="utf-8")
        client = FileTransferClient()
        client.connect("127.0.0.1", self.port)
        try:
            ack = client.send_file(good_file)
            self.assertEqual(ack["saved_as"], "after_reconnect.txt")
        finally:
            client.disconnect()

        self.assertTrue((self.received_dir / "after_reconnect.txt").is_file())

    def test_corrupt_checksum_rejected_with_error(self) -> None:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.connect(("127.0.0.1", self.port))
        try:
            payload = b"Authentic bytes"
            wrong_sha256 = "0" * 64
            header = protocol.make_file_message("tampered.txt", len(payload), wrong_sha256)
            protocol.send_message(raw_sock, header)
            protocol.send_all(raw_sock, payload)

            resp = protocol.recv_message(raw_sock)
            self.assertEqual(resp["type"], "ERROR")
            self.assertEqual(resp["code"], "CHECKSUM_MISMATCH")
        finally:
            raw_sock.close()

        self.assertFalse((self.received_dir / "tampered.txt").exists())

    def test_concurrent_multithreaded_clients(self) -> None:
        errors = []

        def worker(idx: int) -> None:
            try:
                f = self.client_dir / f"client_{idx}.txt"
                f.write_text(f"Payload from client {idx}" * 500, encoding="utf-8")
                c = FileTransferClient()
                c.connect("127.0.0.1", self.port)
                c.send_text(f"Hello from client {idx}")
                ack = c.send_file(f)
                assert ack["sha256"] == utils.compute_sha256(f)
                c.disconnect()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [])
        for i in range(4):
            self.assertTrue((self.received_dir / f"client_{i}.txt").is_file())


class TestGUISmoke(unittest.TestCase):
    """Verify ServerGUI and ClientGUI initialize, connect over TCP, and shut down cleanly."""

    def test_gui_startup_connect_and_text_transfer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            port = get_free_port()
            root = tk.Tk()
            root.withdraw()
            try:
                server_win = tk.Toplevel(root)
                client_win = tk.Toplevel(root)

                server_gui = ServerGUI(server_win)
                server_gui.server.received_dir = Path(tmp)
                server_gui.port_var.set(str(port))
                server_gui._start_server()

                client_gui = ClientGUI(client_win)
                client_gui.host_var.set("127.0.0.1")
                client_gui.port_var.set(str(port))
                client_gui._connect()

                # Pump Tkinter event loop briefly until connected
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not client_gui.client.is_connected:
                    root.update()
                    time.sleep(0.02)

                self.assertTrue(client_gui.client.is_connected)

                client_gui.msg_entry.insert(0, "GUI integration test hello")
                client_gui._send_text()

                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    root.update()
                    console_text = server_gui.msg_console.get("1.0", tk.END)
                    if "GUI integration test hello" in console_text:
                        break
                    time.sleep(0.02)

                self.assertIn(
                    "GUI integration test hello",
                    server_gui.msg_console.get("1.0", tk.END),
                )

                client_gui._on_close()
                server_gui._on_close()
            finally:
                root.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
