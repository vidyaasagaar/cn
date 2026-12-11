"""Configuration constants for the TCP-Based Reliable File Transfer System."""

from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).resolve().parent
RECEIVED_FILES_DIR = BASE_DIR / "received_files"
LOGS_DIR = BASE_DIR / "logs"

# Network defaults
DEFAULT_HOST = "0.0.0.0"  # Bind to all interfaces so LAN clients can connect
DEFAULT_CLIENT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
MIN_PORT = 1024
MAX_PORT = 65535
LISTEN_BACKLOG = 10

# Framing & streaming parameters
HEADER_PREFIX_FORMAT = "!I"  # 4-byte unsigned integer, network byte order (big-endian)
HEADER_PREFIX_SIZE = 4
CHUNK_SIZE = 64 * 1024  # 64 KB chunks for low-RAM streaming

# Security & sanity limits
MAX_METADATA_SIZE = 64 * 1024        # 64 KB max JSON header size
MAX_TEXT_MESSAGE_LENGTH = 16 * 1024  # 16 KB max text message
MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024  # 2 GB max file size
MAX_FILENAME_LENGTH = 200

# Socket timeouts (seconds)
ACCEPT_TIMEOUT = 1.0      # Allows periodic shutdown checks
CONNECT_TIMEOUT = 10.0    # TCP handshake timeout
SOCKET_TIMEOUT = 30.0     # Read/write timeout during active transfers

# Application-level protocol constants
PROTOCOL_VERSION = "1.0"
MSG_TYPE_TEXT = "TEXT"
MSG_TYPE_FILE = "FILE"
MSG_TYPE_ACK = "ACK"
MSG_TYPE_ERROR = "ERROR"

VALID_MSG_TYPES = {MSG_TYPE_TEXT, MSG_TYPE_FILE, MSG_TYPE_ACK, MSG_TYPE_ERROR}
