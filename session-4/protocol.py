"""Application-level TCP framing and reliable file transfer protocol.

Wire format:
    [4-byte big-endian uint32 header_length][header_length bytes UTF-8 JSON]
    If type == "FILE": immediately followed by `size` raw payload bytes.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import threading
import uuid
from typing import Any, Callable, Dict, Optional

import config
import utils


class ProtocolError(Exception):
    """Raised when incoming data violates framing or schema rules."""


class ConnectionClosedError(Exception):
    """Raised when the remote peer closes the TCP connection unexpectedly."""


class IncompleteTransferError(ProtocolError):
    """Raised when a file stream terminates before all declared bytes arrive."""


class ChecksumMismatchError(ProtocolError):
    """Raised when the received file's SHA-256 digest does not match metadata."""


class TransferCancelledError(Exception):
    """Raised when a local caller cancels an in-progress transfer."""


ProgressCallback = Callable[[int, int], None]


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def send_all(sock: socket.socket, data: bytes) -> None:
    """Reliably transmit the entire `data` buffer over a TCP socket."""
    if not data:
        return
    sock.sendall(data)


def recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """Receive exactly `num_bytes` from `sock`, looping across partial reads.

    Never assumes a single `recv()` returns the complete message.
    Raises `ConnectionClosedError` on clean EOF before `num_bytes` are read.
    """
    if num_bytes < 0:
        raise ValueError(f"num_bytes must be non-negative, got {num_bytes}")
    if num_bytes == 0:
        return b""

    chunks = []
    remaining = num_bytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionClosedError(
                f"Connection closed with {remaining} of {num_bytes} bytes remaining."
            )
        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def send_message(sock: socket.socket, payload: Dict[str, Any]) -> None:
    """Serialize `payload` as length-prefixed UTF-8 JSON and send reliably."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(encoded) == 0 or len(encoded) > config.MAX_METADATA_SIZE:
        raise ProtocolError(
            f"Metadata size {len(encoded)} bytes exceeds limit ({config.MAX_METADATA_SIZE} bytes)."
        )
    prefix = struct.pack(config.HEADER_PREFIX_FORMAT, len(encoded))
    send_all(sock, prefix + encoded)


def recv_message(sock: socket.socket) -> Dict[str, Any]:
    """Read and validate one length-prefixed JSON control/metadata frame."""
    prefix = recv_exact(sock, config.HEADER_PREFIX_SIZE)
    (header_len,) = struct.unpack(config.HEADER_PREFIX_FORMAT, prefix)

    if header_len == 0 or header_len > config.MAX_METADATA_SIZE:
        raise ProtocolError(
            f"Invalid metadata length {header_len}; allowed 1..{config.MAX_METADATA_SIZE} bytes."
        )

    raw_json = recv_exact(sock, header_len)
    try:
        decoded = json.loads(raw_json.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON metadata header: {exc}") from exc

    if not isinstance(decoded, dict):
        raise ProtocolError("Metadata header must decode to a JSON object.")

    msg_type = decoded.get("type")
    if msg_type not in config.VALID_MSG_TYPES:
        raise ProtocolError(f"Unsupported message type: {msg_type!r}")

    return decoded


def make_text_message(message: str) -> Dict[str, Any]:
    """Build a TEXT message metadata dictionary."""
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Text message must be a non-empty string.")
    if len(message.encode("utf-8")) > config.MAX_TEXT_MESSAGE_LENGTH:
        raise ValueError(
            f"Text message exceeds {config.MAX_TEXT_MESSAGE_LENGTH} bytes."
        )
    return {
        "version": config.PROTOCOL_VERSION,
        "type": config.MSG_TYPE_TEXT,
        "message": message,
        "timestamp": _utc_iso(),
    }


def make_file_message(filename: str, size: int, sha256: str) -> Dict[str, Any]:
    """Build a FILE transfer header dictionary."""
    safe_name = utils.sanitize_filename(filename)
    if not isinstance(size, int) or size < 0 or size > config.MAX_FILE_SIZE:
        raise ValueError(f"Invalid file size: {size!r}")
    if not utils.is_valid_sha256(sha256):
        raise ValueError("Invalid SHA-256 checksum format.")
    return {
        "version": config.PROTOCOL_VERSION,
        "type": config.MSG_TYPE_FILE,
        "filename": safe_name,
        "size": size,
        "sha256": sha256.lower(),
        "timestamp": _utc_iso(),
    }


def make_ack_message(
    ref_type: str,
    message: str,
    **details: Any,
) -> Dict[str, Any]:
    """Build an ACK response dictionary."""
    payload: Dict[str, Any] = {
        "version": config.PROTOCOL_VERSION,
        "type": config.MSG_TYPE_ACK,
        "ref_type": ref_type,
        "status": "OK",
        "message": message,
        "timestamp": _utc_iso(),
    }
    payload.update(details)
    return payload


def make_error_message(code: str, message: str, **details: Any) -> Dict[str, Any]:
    """Build an ERROR response dictionary."""
    payload: Dict[str, Any] = {
        "version": config.PROTOCOL_VERSION,
        "type": config.MSG_TYPE_ERROR,
        "code": code,
        "message": message,
        "timestamp": _utc_iso(),
    }
    payload.update(details)
    return payload


def validate_file_header(header: Dict[str, Any]) -> tuple[str, int, str]:
    """Validate incoming FILE metadata and return `(safe_filename, size, sha256)`."""
    raw_name = header.get("filename")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ProtocolError("FILE metadata missing valid 'filename'.")
    safe_name = utils.sanitize_filename(raw_name)

    size = header.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ProtocolError(f"FILE metadata has invalid 'size': {size!r}")
    if size > config.MAX_FILE_SIZE:
        raise ProtocolError(
            f"File size {size} bytes exceeds server limit ({config.MAX_FILE_SIZE} bytes)."
        )

    sha256 = header.get("sha256")
    if not utils.is_valid_sha256(sha256):
        raise ProtocolError("FILE metadata missing valid 64-char hex 'sha256'.")

    return safe_name, size, sha256.lower()


def send_file_stream(
    sock: socket.socket,
    filepath: Path,
    progress_callback: Optional[ProgressCallback] = None,
    hash_progress_callback: Optional[ProgressCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[str, int, str]:
    """Send a file header followed by streamed 64 KB chunks over `sock`.

    Returns `(safe_filename, total_size, sha256_hex)` once all bytes are sent.
    Does not load the entire file into memory.
    """
    if not filepath.is_file():
        raise FileNotFoundError(f"File not found: {filepath}")

    total_size = filepath.stat().st_size
    if total_size > config.MAX_FILE_SIZE:
        raise ValueError(
            f"File size ({utils.format_bytes(total_size)}) exceeds maximum allowed "
            f"({utils.format_bytes(config.MAX_FILE_SIZE)})."
        )

    sha256_hex = utils.compute_sha256(
        filepath,
        chunk_size=config.CHUNK_SIZE,
        progress_callback=hash_progress_callback,
    )
    safe_name = utils.sanitize_filename(filepath.name)
    header = make_file_message(safe_name, total_size, sha256_hex)
    send_message(sock, header)

    sent_bytes = 0
    if progress_callback is not None:
        progress_callback(0, total_size)

    with open(filepath, "rb") as file_obj:
        while sent_bytes < total_size:
            if cancel_event is not None and cancel_event.is_set():
                raise TransferCancelledError("Transfer cancelled by user.")

            chunk = file_obj.read(config.CHUNK_SIZE)
            if not chunk:
                break
            send_all(sock, chunk)
            sent_bytes += len(chunk)
            if progress_callback is not None:
                progress_callback(sent_bytes, total_size)

    return safe_name, total_size, sha256_hex


def receive_file_stream(
    sock: socket.socket,
    header: Dict[str, Any],
    dest_dir: Path,
    progress_callback: Optional[ProgressCallback] = None,
) -> tuple[Path, int, str]:
    """Stream an incoming FILE payload to a temp file, verify SHA-256, and finalize.

    Incomplete or corrupted transfers are deleted immediately and never moved to
    their final destination filename.
    Returns `(saved_path, size_bytes, verified_sha256)`.
    """
    safe_name, expected_size, expected_sha256 = validate_file_header(header)
    dest_dir.mkdir(parents=True, exist_ok=True)
    temp_path = dest_dir / f".incoming_{uuid.uuid4().hex}.part"

    hasher = hashlib.sha256()
    received_bytes = 0

    if progress_callback is not None:
        progress_callback(0, expected_size)

    try:
        with open(temp_path, "wb") as temp_file:
            while received_bytes < expected_size:
                to_read = min(config.CHUNK_SIZE, expected_size - received_bytes)
                chunk = sock.recv(to_read)
                if not chunk:
                    raise IncompleteTransferError(
                        f"Client disconnected after {received_bytes} of {expected_size} bytes."
                    )
                temp_file.write(chunk)
                hasher.update(chunk)
                received_bytes += len(chunk)
                if progress_callback is not None:
                    progress_callback(received_bytes, expected_size)

        actual_sha256 = hasher.hexdigest().lower()
        if actual_sha256 != expected_sha256:
            raise ChecksumMismatchError(
                f"SHA-256 mismatch for {safe_name}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )

        final_path = utils.finalize_temp_file(temp_path, dest_dir, safe_name)
        return final_path, expected_size, actual_sha256

    except Exception:
        # Remove partial or corrupted temporary file on any failure.
        try:
            if temp_path.exists():
                os.remove(temp_path)
        except OSError:
            pass
        raise
