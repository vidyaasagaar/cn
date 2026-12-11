# Computer Networks (CN)

Coursework, study notes, and socket programming labs for Computer Networks, organized by session folders and Git branches (`main`, `session-1`, `session-2`).

## Sessions

| Session | Topic | Folder | Branch |
| --- | --- | --- | --- |
| **Session 1** | Network Hardware & Connectivity Troubleshooting (`.docx` notes) | [session-1/](session-1/) | `session-1` |
| **Session 2** | UDP/TCP DNS Client-Server Socket Application | [session-2/](session-2/) | `session-2` |
| **Session 4** | TCP-Based Reliable File Transfer System | [session-4/](session-4/) | `main` |

## Branch Structure

- `main` — Full repository containing all sessions.
- `session-1` — Session 1 network hardware & troubleshooting study notes (`.docx`).
- `session-2` — Session 2 Python UDP/TCP DNS client-server application, screenshots, and tests.

## Quick Run — Session 2 (DNS Client-Server)

```bash
cd session-2
python dns_server.py
```

In a second terminal:

```bash
cd session-2
python dns_client.py
```

Run tests:

```bash
cd session-2
python -m unittest discover -v
```

## Quick Run — Session 4 (TCP Reliable File Transfer)

```bash
cd session-4
python server.py
```

In a second terminal (or on the client computer):

```bash
cd session-4
python client.py
```

Run tests:

```bash
cd session-4
python -m unittest test_system.py -v
```
