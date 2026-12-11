# TCP-Based Reliable File Transfer System

A complete, multi-threaded **TCP Client-Server File Sharing Application** built with Python 3, raw TCP sockets (`socket`), `threading`, `hashlib` (SHA-256), `json`, and `tkinter`. Designed for reliable transfer of text messages and files across two computers on the same Wi-Fi / LAN network without third-party dependencies.

---

## 1. Project Overview

- **Server (`server.py`)**: Runs on the host computer. Auto-detects the LAN IPv4 address, listens on a configurable TCP port (default `5000`), accepts multiple concurrent clients using threads, displays incoming text messages, streams files in 64 KB chunks directly to disk, verifies SHA-256 integrity, and stores verified files in `received_files/`.
- **Client (`client.py`)**: Runs on the friend's computer (or localhost for testing). Connects to the server's LAN IPv4 and port, sends text messages, picks files via a file browser, streams chunks with a live progress bar, and verifies server `ACK` responses (including SHA-256 confirmation).
- **Shared Protocol (`protocol.py`)**: Implements length-prefixed JSON framing (`!I` 4-byte header length + UTF-8 JSON), `recv_exact()` / `send_all()`, chunked streaming, and atomic temp-file finalization.

### Project Structure

```text
tcp-file-sharing/
├── server.py           # Multithreaded TCP server engine + Tkinter Server GUI (+ --nogui CLI)
├── client.py           # Reliable TCP client engine + Tkinter Client GUI (+ --nogui CLI)
├── protocol.py         # Application-level TCP framing, recv_exact, chunk streaming, ACK/ERROR
├── utils.py            # LAN IPv4 detection, filename sanitization, SHA-256 hashing, logging
├── config.py           # Ports, timeouts, chunk size (64 KB), max limits, message types
├── test_system.py      # Automated unit & TCP loopback integration tests (12 tests)
├── requirements.txt    # Standard library only (Python 3.8+)
├── README.md           # Setup, firewall, testing, troubleshooting, and viva guide
├── received_files/     # Destination folder for verified files saved by the server
└── logs/               # Persistent server.log and client.log files
```

---

## 2. Architecture & Communication Flow

### High-Level Architecture

- **Networking vs. UI Separation**: `FileTransferServer` (`server.py`) and `FileTransferClient` (`client.py`) contain zero Tkinter imports. Background networking threads push structured events into a thread-safe `queue.Queue`, and the Tkinter main thread polls that queue every 100 ms (`root.after(100, ...)`). Both applications also support headless `--nogui` CLI mode.
- **Zero Full-File RAM Buffering**: Both SHA-256 computation (`utils.compute_sha256`) and network streaming (`protocol.send_file_stream` / `protocol.receive_file_stream`) read and write **64 KB (`65,536` bytes)** at a time.

### Application-Level Protocol Over TCP

TCP provides an **unstructured byte stream**, not discrete messages. To establish message boundaries, every control/metadata frame uses length-prefixed framing:

```text
+-------------------------------+----------------------------------------+
|  4 bytes (uint32 big-endian)  |     N bytes (UTF-8 JSON metadata)      |
|         header_length         |  {"version":"1.0","type":"...", ...}   |
+-------------------------------+----------------------------------------+
```

1. **TEXT Flow**:
   - Client sends `[4B len][JSON {"type": "TEXT", "message": "..."}]`.
   - Server validates, logs, displays the message, and replies with `ACK` (`ref_type: "TEXT"`).
2. **FILE Flow**:
   - Client streams the file locally to compute its SHA-256 digest and size.
   - Client sends `[4B len][JSON {"type": "FILE", "filename": "...", "size": N, "sha256": "..."}]`.
   - Client immediately streams `N` raw payload bytes in 64 KB chunks.
   - Server streams incoming bytes into a temporary `.incoming_<uuid>.part` file in `received_files/`, updating an incremental SHA-256 hasher as chunks arrive.
   - If the connection drops before `N` bytes arrive or the computed SHA-256 mismatches the header, the server deletes the `.part` file immediately and sends `ERROR` (if connected).
   - Only when all `N` bytes match the declared SHA-256 digest does the server atomically rename the temp file to a sanitized, non-overwriting filename (e.g., `report.txt`, `report (1).txt`) and send `ACK` containing `saved_as` and `sha256`.
   - Client verifies that the `ACK` matches the local SHA-256 before reporting success.

### Security & Reliability Controls

- **Path Traversal Prevention (`utils.sanitize_filename`)**: Strips directory prefixes (`../`, `C:\...`), replaces illegal characters (`<>:"/\|?*`), guards Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`LPT9`), and caps filename length.
- **No-Overwrite Policy (`utils.finalize_temp_file`)**: Protected by a threading lock; appends ` (1)`, ` (2)`, etc. if a filename already exists.
- **Bounds Enforcement**: Rejects headers larger than 64 KB (`MAX_METADATA_SIZE`) and files larger than 2 GB (`MAX_FILE_SIZE`).
- **Idle-Safe Timeouts**: The server uses `select.select(..., 1.0)` while waiting between frames so idle clients stay connected, and switches to a 30 s `SOCKET_TIMEOUT` once a frame or file transfer starts so stalled connections fail cleanly.

---

## 3. Setup & How to Run

### Prerequisites

- **Python 3.8 or higher** installed on both computers (verified on Python 3.10.6).
- **No `pip install` needed** — only Python standard library modules are used.
- Both laptops connected to the **same Wi-Fi / LAN network**.

### Step 1: Run the Server (My Computer)

```bash
cd tcp-file-sharing
python server.py
```

*(Optional headless CLI mode: `python server.py --nogui --port 5000`)*

1. Note the **Local LAN IPv4** shown in the top bar (for example, `192.168.1.25`).
2. Keep the port at `5000` (or enter any port `1024–65535`).
3. Click **Start Server**.

### Step 2: Run the Client (Friend's Computer)

Copy the `tcp-file-sharing/` folder to your friend's computer, then run:

```bash
cd tcp-file-sharing
python client.py
```

*(Optional headless CLI mode: `python client.py --nogui --host <SERVER_IP> --port 5000`)*

1. Enter the server's **LAN IPv4 address** in **Server IP**.
2. Enter the **Port** (`5000`).
3. Click **Connect** — the status indicator changes to `Connected (<IP>:5000)`.

---

## 4. Finding the Server IP Address on Windows

Although the server UI automatically detects and displays your LAN IPv4 address, you can also verify it manually:

1. Open **Command Prompt** or **PowerShell**.
2. Run:
   ```powershell
   ipconfig
   ```
3. Look under **Wireless LAN adapter Wi-Fi** (or **Ethernet adapter**) for **IPv4 Address**, e.g.:
   ```text
   IPv4 Address. . . . . . . . . . . : 192.168.1.25
   ```
4. Share that `IPv4 Address` with the client computer. *(Do not share `127.0.0.1` — that only refers to the local machine itself.)*

---

## 5. Configuring Windows Firewall

On Windows, inbound TCP connections on custom ports (like `5000`) are blocked by default unless allowed:

### Option A: Windows Defender Firewall Prompt
When you click **Start Server** for the first time, Windows may pop up a **Windows Security Alert**. Check **Private networks** (your home/college Wi-Fi) and click **Allow access**.

### Option B: Allow Port 5000 via PowerShell (Administrator)
Run PowerShell **as Administrator** on the Server computer:

```powershell
New-NetFirewallRule -DisplayName "TCP File Sharing Server (Port 5000)" `
  -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Private
```

To remove the rule after your lab demo:

```powershell
Remove-NetFirewallRule -DisplayName "TCP File Sharing Server (Port 5000)"
```

> **Note for College/Public Wi-Fi**: Make sure your Wi-Fi network profile in Windows Settings is set to **Private** (not Public), or temporarily allow the rule on `Private,Public` during lab testing. Also note that some campus Wi-Fi networks enable **AP / Client Isolation**, which blocks laptop-to-laptop traffic—if that happens, connect both laptops to a phone mobile hotspot.

---

## 6. Testing Procedure (Tests 1–8)

### Automated Verification Suite

Run all 12 built-in unit, security, concurrency, and GUI smoke tests locally:

```bash
cd tcp-file-sharing
python -m unittest test_system.py -v
```

### Manual Lab Demonstration Checklist (Two Computers on Wi-Fi)

| Test | Action | Expected Result |
| :--- | :--- | :--- |
| **Test 1: Start Server** | Launch `python server.py` and click **Start Server**. | Status shows `Listening on <LAN_IP>:5000`. |
| **Test 2: Connect Client** | On friend's laptop, launch `python client.py`, enter server IP & `5000`, click **Connect**. | Client shows `Connected`; server lists client IP and port under **Connected Clients**. |
| **Test 3: Text Message** | Type a message in Client and click **Send Message**. | Server displays message in console; Client history logs `ACK Verified`. |
| **Test 4: Small `.txt` File** | Select a `.txt` file via **Choose File...** and click **Send File**. | Progress hits `100%`; file appears in `received_files/`; both sides show identical SHA-256. |
| **Test 5: Large File (>= 10 MB)** | Create or pick a >= 10 MB file (e.g., `fsutil file createnew test12mb.bin 12582912` on Windows) and send it. | Progress bar updates smoothly in 64 KB chunks; RAM stays low; server verifies & saves file. |
| **Test 6: Verify SHA-256** | Run `certutil -hashfile <file> SHA256` on both computers (or compare UI checksums). | Both SHA-256 hashes match character-for-character. |
| **Test 7: Disconnect Mid-Transfer** | Start sending a large file and click **Cancel** (or disable Wi-Fi / close Client) mid-way. | Server logs `Incomplete transfer`, deletes temporary `.part` file, and does **not** save a corrupt file in `received_files/`. |
| **Test 8: Reconnect & Transfer** | Click **Connect** again on Client and send another file. | Connection re-establishes cleanly and the new file transfers with `ACK Verified`. |

---

## 7. Common Errors & Troubleshooting

| Symptom | Cause | Solution |
| :--- | :--- | :--- |
| `WinError 10061` / Connection refused | Server not started, wrong port, or wrong IP. | Confirm server says `Listening on ...` and client IP/port match exactly. |
| Connection times out (`timed out`) | Windows Firewall blocking port `5000`, or campus Wi-Fi Client Isolation. | Add inbound firewall rule for TCP `5000`, or connect both laptops to a mobile hotspot. |
| `WinError 10048` (Address already in use) | Another process or previous server instance is using port `5000`. | Wait a few seconds or choose another port (e.g., `5050`). |
| Server shows `127.0.0.1` instead of LAN IP | Laptop is not connected to Wi-Fi/Ethernet. | Connect to Wi-Fi before starting the server and verify with `ipconfig`. |
| Transfer rejected (`CHECKSUM_MISMATCH`) | File modified on disk while reading or corrupted stream. | Retry transfer; check `logs/server.log` and `logs/client.log`. |

---

## 8. TCP Concepts Explained (For Academic Viva)

1. **TCP 3-Way Handshake (`SYN` -> `SYN-ACK` -> `ACK`)**:
   Triggered automatically by the OS kernel when the client calls `sock.connect((ip, port))` and the server calls `sock.accept()`. It establishes reliable full-duplex sequence numbers before any application data moves.
2. **Stream-Oriented vs. Message-Oriented Protocols**:
   Unlike UDP datagrams, TCP treats data as a continuous stream of bytes. A single `send()` of 500 bytes might arrive as two `recv()` calls of 200 and 300 bytes (or two messages merged into one `recv()`). That is why `protocol.py` implements a **4-byte big-endian length prefix (`!I`)** and **`recv_exact(sock, n)`**, looping until all `n` bytes are collected.
3. **`send()` vs. `sendall()`**:
   `socket.send()` may transmit fewer bytes than requested when kernel send buffers are full. `protocol.send_all()` uses `sock.sendall()`, guaranteeing all bytes are queued or an exception is raised.
4. **`SO_REUSEADDR`**:
   Configured on the listening socket so the server can quickly restart and rebind to port `5000` even if previous connections are in the TCP `TIME_WAIT` state.
5. **Multithreaded Concurrency**:
   The server dedicates an accept loop thread (`ServerAcceptThread`) and spawns a separate daemon thread (`Client-C-001`, `Client-C-002`, ...) per connected client, allowing multiple clients to upload simultaneously without blocking each other or freezing the Tkinter GUI.
6. **TCP Checksum vs. Application SHA-256**:
   TCP's built-in 16-bit checksum only detects basic bit flips on individual segments in transit—it cannot detect disk read errors, truncated streams before connection drop, or application-level corruption. Computing **SHA-256** end-to-end ensures cryptographic certainty that the saved file on disk is bit-for-bit identical to the sender's file.
7. **Graceful Teardown & Half-Open Detection**:
   `shutdown(SHUT_RDWR)` + `close()` initiates TCP's 4-way `FIN` teardown. If a client crashes mid-transfer, `recv()` returns `b""` (EOF) before the declared `size` bytes arrive, enabling the server to reject and delete the partial `.part` file.
