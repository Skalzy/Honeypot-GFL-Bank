# SSH Honeypot with Live Threat Dashboard

A medium-interaction SSH honeypot written in Python, with a live dashboard that shows what attackers try.

## Components

| File | What it does |
|------|--------------|
| `honey.py` | The honeypot: a fake SSH server (port 2222), a fake HTTP server (8080) and a fake MySQL listener (3306) |
| `da.py` | A matplotlib dashboard that reads the honeypot's SQLite database live, with geo/ISP enrichment of attacker IPs |

## Features

- Accepts any SSH login and records the username and password
- Emulates a bash shell with a per-session in-memory filesystem (`ls`, `cd`, `cat`, `mkdir`, `rm`, `cp`, `mv`, `echo`, `history`, `>`/`>>` redirection, `;` and `&&` chains)
- Fake `wget`/`curl` downloads and script execution
- An interactive fake MariaDB console with decoy databases and tables
- Handles `ssh host 'command'` exec requests, which most bots use
- Realistic terminal input: pasted commands, arrow keys, Ctrl-C and Ctrl-D
- HTTP and MySQL banner decoys that log port scans and HTTP request lines
- Everything is logged to `honeypot.db` (SQLite) and `honeypot_activity.log`

## Usage

```bash
pip install -r requirements.txt
python honey.py   # start the honeypot
python da.py      # in a second terminal: open the dashboard
```

An RSA host key (`server.key`) is generated on first run.

By default the honeypot listens on `127.0.0.1` only. To catch real traffic, set `HOST = '0.0.0.0'` and run it on an isolated VM or VPS, never on a machine you care about.

## Disclaimer

This project is for security research and education. All credentials, keys and records inside the decoy are fake.
