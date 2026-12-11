"""Utility functions for networking, safe file handling, hashing, and logging."""

import hashlib
import logging
import os
import re
import socket
import threading
from pathlib import Path
from typing import Callable, Optional

import config

_FILE_NAMING_LOCK = threading.Lock()
_LOGGER_LOCK = threading.Lock()
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


def ensure_directories() -> None:
    """Create required runtime directories if they do not exist."""
    config.RECEIVED_FILES_DIR.mkdir(parents=True, exist_ok=True)
    config.LOGS_DIR.mkdir(parents=True, exist_ok=True)


def get_local_ipv4() -> str:
    """Detect the machine's primary LAN IPv4 address without sending network traffic.

    Falls back to hostname resolution and finally 127.0.0.1 if offline.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # UDP connect() selects the outbound interface without transmitting packets.
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass

    return "127.0.0.1"


def validate_port(port_value: object) -> int:
    """Parse and validate a TCP port number in [MIN_PORT, MAX_PORT]."""
    try:
        port = int(str(port_value).strip())
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Invalid port number: {port_value!r}") from exc

    if not (config.MIN_PORT <= port <= config.MAX_PORT):
        raise ValueError(
            f"Port must be between {config.MIN_PORT} and {config.MAX_PORT}, got {port}."
        )
    return port


def sanitize_filename(raw_filename: str) -> str:
    """Sanitize an untrusted client filename to prevent traversal and invalid paths.

    Strips directory components (both POSIX '/' and Windows '\\'), control chars,
    forbidden Windows characters, and reserved device names.
    """
    if not isinstance(raw_filename, str):
        raise ValueError("Filename must be a string.")

    # Normalize backslashes to forward slashes so POSIX hosts also strip Windows paths.
    normalized = raw_filename.replace("\\", "/").strip()
    basename = normalized.split("/")[-1].strip()

    # Remove null bytes and control characters, replace OS-forbidden characters.
    basename = re.sub(r"[\x00-\x1f\x7f]", "", basename)
    basename = re.sub(r'[<>:"/\\|?*]', "_", basename)
    basename = basename.strip(" .")

    if not basename or basename in {".", ".."}:
        basename = "received_file"

    stem = Path(basename).stem
    if stem.upper() in _WINDOWS_RESERVED_NAMES:
        basename = f"file_{basename}"

    if len(basename) > config.MAX_FILENAME_LENGTH:
        suffix = Path(basename).suffix[:20]
        max_stem_len = max(1, config.MAX_FILENAME_LENGTH - len(suffix))
        basename = f"{Path(basename).stem[:max_stem_len]}{suffix}"

    return basename


def get_unique_filepath(directory: Path, filename: str) -> Path:
    """Return a non-colliding Path inside `directory` for `filename`.

    Uses a lock and O_CREAT|O_EXCL reservation via a placeholder? Here we compute
    and reserve or check atomically when renaming/creating; callers should hold
    the lock or use atomic move. We provide a helper that returns the path under
    `_FILE_NAMING_LOCK`.
    """
    directory.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename)
    parsed = Path(safe_name)
    stem = parsed.stem
    suffix = parsed.suffix

    with _FILE_NAMING_LOCK:
        candidate = directory / safe_name
        if not candidate.exists():
            return candidate

        counter = 1
        while True:
            candidate = directory / f"{stem} ({counter}){suffix}"
            if not candidate.exists():
                return candidate
            counter += 1


def finalize_temp_file(temp_path: Path, dest_dir: Path, requested_filename: str) -> Path:
    """Atomically move a verified temporary file into `dest_dir` with a unique name."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(requested_filename)
    parsed = Path(safe_name)
    stem = parsed.stem
    suffix = parsed.suffix

    with _FILE_NAMING_LOCK:
        candidate = dest_dir / safe_name
        counter = 1
        while candidate.exists():
            candidate = dest_dir / f"{stem} ({counter}){suffix}"
            counter += 1
        os.replace(temp_path, candidate)
        return candidate


def compute_sha256(
    filepath: Path,
    chunk_size: int = config.CHUNK_SIZE,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> str:
    """Compute hex SHA-256 digest of a file incrementally without loading it into RAM."""
    hasher = hashlib.sha256()
    total_size = filepath.stat().st_size
    processed = 0

    with open(filepath, "rb") as file_obj:
        while True:
            chunk = file_obj.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
            processed += len(chunk)
            if progress_callback is not None:
                progress_callback(processed, total_size)

    return hasher.hexdigest()


def is_valid_sha256(digest: object) -> bool:
    """Verify that `digest` is a 64-character hexadecimal string."""
    return isinstance(digest, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", digest))


def format_bytes(num_bytes: int) -> str:
    """Convert a byte count to a human-readable string (e.g. 12.40 MB)."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def setup_logger(name: str, log_filename: str) -> logging.Logger:
    """Configure and return a logger writing to `logs/<log_filename>` and console."""
    ensure_directories()
    with _LOGGER_LOCK:
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False

        if logger.handlers:
            return logger

        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = logging.FileHandler(config.LOGS_DIR / log_filename, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

        return logger
