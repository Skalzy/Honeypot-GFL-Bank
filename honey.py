import os
import sys
import copy
import codecs
import socket
import threading
import sqlite3
import time
import paramiko
from datetime import datetime

# Global Configuration Constants
PORT = 2222
HTTP_SPOOF_PORT = 8080
DB_SPOOF_PORT = 3306  # Use high ports if running without root, otherwise 3306
HOST = '127.0.0.1'
LOG_FILE = "honeypot_activity.log"
DB_FILE = "honeypot.db"
KEY_FILE = "server.key"

# Decoy identity: a fictional bank. Change these to rebrand the whole lure.
# The .internal TLD is reserved for private networks, so it never resolves
# to a real site; the IPs come from ranges reserved for documentation.
BANK_NAME = "GFL Bank"
BANK_SHORT = "GFL"
BANK_PREFIX = "gfl"  # used in usernames, database and file names
BANK_DOMAIN = "gflbank.internal"
NODE_HOSTNAME = f"prod.{BANK_DOMAIN}"
UPSTREAM_GATEWAY_IP = "198.51.100.45"
FAKE_DOWNLOAD_IP = "203.0.113.10"
PROD_DB = f"{BANK_PREFIX}_prod_db"

# =========================================================================
# DATABASE RELATIONAL SCHEMA INITIALIZATION
# =========================================================================
def init_database():
    """Configures the local thread-safe relational SQLite schemas."""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # Create master session profile tables
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            username TEXT,
            password TEXT
        )
    """)

    # Create interactive command logging tables
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            timestamp TEXT,
            working_dir TEXT,
            command_string TEXT,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
        )
    """)
    conn.commit()
    conn.close()

def record_command(session_id, working_dir, command_string):
    """Stores one intercepted command line in the commands table."""
    if not session_id:
        return
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO commands (session_id, timestamp, working_dir, command_string) VALUES (?, ?, ?, ?)",
            (session_id, timestamp, working_dir, command_string)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Command database insertion failure: {e}")

# Persistent Cryptographic SSH Identity Key Management
if not os.path.exists(KEY_FILE):
    print("[*] Generating persistent RSA identity key asset...")
    HOST_KEY = paramiko.RSAKey.generate(2048)
    HOST_KEY.write_private_key_file(KEY_FILE)
else:
    HOST_KEY = paramiko.RSAKey.from_private_key_file(KEY_FILE)

# =========================================================================
# HIGH-FIDELITY DECEPTIVE VIRTUAL FILE SYSTEM Blueprint (Stateful RAM Engine)
# This is a template: every SSH session gets its own deep copy of it, so one
# attacker's changes (rm, mkdir, wget...) are never visible to another.
# =========================================================================
VIRTUAL_FS_TEMPLATE = {
    'type': 'dir',
    'children': {
        'root': {
            'type': 'dir',
            'children': {
                '.bashrc': {'type': 'file', 'content': '# Fake bash profile\nalias ll="ls -la"\n'},
                '.bash_history': {
                    'type': 'file',
                    'content': f'ping -c 5 {UPSTREAM_GATEWAY_IP}\n'
                               'ssh central_operator@10.142.10.5\n'
                               f'mysql -u {BANK_PREFIX}_sys_root -p\n'
                               'tail -n 100 /var/log/cb_integration.log\n'
                               f'systemctl status {BANK_PREFIX}-core-gateway.service\n'
                               f'cat /root/{BANK_PREFIX}_system.conf\n'
                               'clear\n'
                },
                '.env': {
                    'type': 'file',
                    'content': '# Production Environment Configuration\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nDB_HOST=10.142.0.4\nDB_PASS=P@ssw0rd2026!\n'
                },
                f'{BANK_PREFIX}_system.conf': {
                    'type': 'file',
                    'content': '# =================================================================\n'
                               f'# {BANK_SHORT} PRODUCTION INTEGRATION ENVIRONMENT CONFIGURATIONS\n'
                               '# =================================================================\n'
                               f'SYSTEM_ID={BANK_SHORT}-CORE-092\n'
                               f'CB_GATEWAY_IP={UPSTREAM_GATEWAY_IP}\n'
                               'SWIFT_MODULE_STATUS=ACTIVE\n'
                               'LOCAL_MYSQL_INTEGRATION=127.0.0.1:3306\n'
                }
            }
        },
        'bin': {
            'type': 'dir',
            'children': {
                'bash': {'type': 'file'},
                'ls': {'type': 'file'},
                'cat': {'type': 'file'},
                'wget': {'type': 'file'},
                'curl': {'type': 'file'},
                'mysql': {'type': 'file'},
                'history': {'type': 'file'}
            }
        },
        'etc': {
            'type': 'dir',
            'children': {
                'passwd': {'type': 'file', 'content': f'root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:ubuntu:/home/ubuntu:/bin/bash\n{BANK_PREFIX}admin:x:1001:1001:{BANK_PREFIX}admin:/home/{BANK_PREFIX}admin:/bin/bash\n'},
                'hostname': {'type': 'file', 'content': f'{NODE_HOSTNAME}\n'},
                'issue': {'type': 'file', 'content': 'Ubuntu 24.04 LTS \\n \\l\n'}
            }
        },
        'var': {
            'type': 'dir',
            'children': {
                'www': {
                    'type': 'dir',
                    'children': {
                        'html': {
                            'type': 'dir',
                            'children': {
                                'index.html': {'type': 'file', 'content': f'<h1>{BANK_SHORT} Portal Mainframe Access Denied</h1>\n'},
                                'config.php': {
                                    'type': 'file',
                                    'content': f'<?php\n// Database configuration parameters\ndefine("DB_SERVER", "127.0.0.1");\ndefine("DB_USERNAME", "{BANK_PREFIX}_sys_root");\ndefine("DB_PASSWORD", "CoreDBPass_2026_Secured!");\ndefine("DB_DATABASE", "{PROD_DB}");\n?>\n'
                                }
                            }
                        }
                    }
                }
            }
        },
        'tmp': {'type': 'dir', 'children': {}}
    }
}

def resolve_path(current_path_list, target_path_str):
    if not target_path_str: return current_path_list
    parts = target_path_str.split('/')
    working = list(current_path_list)
    if target_path_str.startswith('/'): working = []
    for part in parts:
        if not part or part == '.': continue
        if part == '..':
            if len(working) > 0: working.pop()
        else: working.append(part)
    return working

def get_directory_node(fs, path_list):
    current = fs
    for folder in path_list:
        if current and 'children' in current and folder in current['children']:
            current = current['children'][folder]
        else: return None
    return current

def get_mutable_directory_node(fs, path_list):
    """Travels the session's filesystem tree and returns the actual dictionary reference for modifications."""
    current = fs
    for folder in path_list:
        if current and 'children' in current and folder in current['children']:
            current = current['children'][folder]
        else:
            return None
    return current

def write_virtual_file(fs, current_dir, filepath_str, content, append=False):
    """Helper to dynamically create or write to a file in the virtual filesystem, resolving parent directories."""
    if '/' in filepath_str:
        dir_parts = filepath_str.split('/')
        filename = dir_parts[-1]
        dir_path_str = '/'.join(dir_parts[:-1])
        target_dir = resolve_path(current_dir, dir_path_str)
    else:
        filename = filepath_str
        target_dir = current_dir

    node = get_mutable_directory_node(fs, target_dir)
    if node and 'children' in node:
        if filename in node['children']:
            if node['children'][filename]['type'] == 'file':
                if append:
                    node['children'][filename]['content'] += content
                else:
                    node['children'][filename]['content'] = content
                return True
            else:
                return False
        else:
            node['children'][filename] = {'type': 'file', 'content': content}
            return True
    return False

def log_event(ip, event_type, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"[{timestamp}] [{ip}] [{event_type}] -> {message}"
    print(log_line)  # Keep clean, readable print format for standard terminal hosts

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_line + "\n")
        f.flush()

# =========================================================================
# TERMINAL INPUT: reads keystrokes one character at a time
# =========================================================================
READ_LINE, READ_INTERRUPT, READ_EOF, READ_CLOSED = range(4)

class LineReader:
    """Turns raw channel data into lines the way a real terminal does.

    Data is processed character by character, so a pasted "ls\\rpwd\\r"
    yields two commands; arrow keys and other escape sequences are swallowed
    instead of being echoed; Ctrl-C cancels the line and Ctrl-D on an empty
    line ends the session.
    """

    def __init__(self, chan):
        self.chan = chan
        self.decoder = codecs.getincrementaldecoder('utf-8')(errors='ignore')
        self.pending = ""
        self.last_was_cr = False

    def _next_char(self):
        while not self.pending:
            data = self.chan.recv(1024)
            if not data:
                return None
            self.pending = self.decoder.decode(data)
        ch = self.pending[0]
        self.pending = self.pending[1:]
        return ch

    def _skip_escape_sequence(self):
        # A lone Esc key press: nothing follows it right away.
        if not self.pending and not self.chan.recv_ready():
            return
        ch = self._next_char()
        if ch == '[':
            # CSI sequence (arrows, Home, Delete...): ends with a byte in 0x40-0x7E
            while True:
                ch = self._next_char()
                if ch is None or '\x40' <= ch <= '\x7e':
                    return
        elif ch == 'O':
            # SS3 sequence (arrows/F-keys in application mode): one more byte
            self._next_char()

    def readline(self):
        """Returns (status, text): status is READ_LINE, READ_INTERRUPT, READ_EOF or READ_CLOSED."""
        buffer = ""
        while True:
            ch = self._next_char()
            if ch is None:
                return READ_CLOSED, buffer

            # Treat "\r\n" as a single Enter
            if ch == '\n' and self.last_was_cr:
                self.last_was_cr = False
                continue
            self.last_was_cr = (ch == '\r')

            if ch in ('\r', '\n'):
                self.chan.send('\r\n')
                return READ_LINE, buffer
            if ch in ('\x7f', '\x08'):
                if buffer:
                    buffer = buffer[:-1]
                    self.chan.send('\b \b')
                continue
            if ch == '\x03':  # Ctrl-C
                self.chan.send('^C\r\n')
                return READ_INTERRUPT, ""
            if ch == '\x04':  # Ctrl-D
                if not buffer:
                    return READ_EOF, ""
                continue
            if ch == '\x1b':
                self._skip_escape_sequence()
                continue
            if ord(ch) < 32:  # Tab and other control characters
                continue

            buffer += ch
            self.chan.send(ch)

def split_command_chain(line):
    """Splits a command line on ';' and '&&' (outside of quotes)."""
    parts = []
    current = ""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            current += c
            if c == quote:
                quote = None
        elif c in ('"', "'"):
            quote = c
            current += c
        elif c == ';':
            parts.append(current)
            current = ""
        elif line.startswith('&&', i):
            parts.append(current)
            current = ""
            i += 1
        else:
            current += c
        i += 1
    parts.append(current)
    return [p.strip() for p in parts if p.strip()]

class SSHServerInterface(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.event = threading.Event()
        self.username = "root"
        self.session_id = None
        self.exec_command = None

    def check_channel_request(self, kind, chan_id):
        if kind == 'session': return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        log_event(self.client_ip, "SSH_CREDENTIAL", f"User: [{username}] | Password: [{password}]")
        self.username = username

        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn = sqlite3.connect(DB_FILE)
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO sessions (timestamp, ip, username, password) VALUES (?, ?, ?, ?)",
                (timestamp, self.client_ip, username, password)
            )
            conn.commit()
            self.session_id = cursor.lastrowid
            conn.close()
        except Exception as e:
            print(f"[-] Database insertion failure: {e}")

        return paramiko.AUTH_SUCCESSFUL

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        """Handles `ssh host 'command'`, which most bots use instead of a shell."""
        if isinstance(command, bytes):
            command = command.decode('utf-8', errors='ignore')
        self.exec_command = command
        self.event.set()
        return True

# =========================================================================
# COMMAND EMULATION
# =========================================================================
class ShellSession:
    """Per-connection state: its own copy of the filesystem and working directory."""

    def __init__(self, chan, client_ip, username, session_id):
        self.chan = chan
        self.client_ip = client_ip
        self.username = username
        self.session_id = session_id
        self.fs = copy.deepcopy(VIRTUAL_FS_TEMPLATE)
        self.current_dir = ['root']

    def cwd_str(self):
        return f"/{'/'.join(self.current_dir)}"

def execute_command(session, raw_command_str):
    """Runs one non-interactive command and returns its output (lines end with \\n).

    Interactive commands (clear, mysql, exit/logout) are handled by the callers.
    """
    chan = session.chan
    username = session.username
    fs = session.fs
    current_dir = session.current_dir

    # =================================================================
    # PARSE COMMAND REDIRECTION (> and >>)
    # =================================================================
    redirect_file = None
    redirect_append = False
    command_str = raw_command_str

    if " >> " in raw_command_str:
        parts = raw_command_str.split(" >> ", 1)
        command_str = parts[0].strip()
        redirect_file = parts[1].strip()
        redirect_append = True
    elif " > " in raw_command_str:
        parts = raw_command_str.split(" > ", 1)
        command_str = parts[0].strip()
        redirect_file = parts[1].strip()
        redirect_append = False

    tokens = command_str.split(' ')
    cmd = tokens[0].lower()
    args = tokens[1:] if len(tokens) > 1 else []
    arg = args[0] if args else None
    output = ""

    if cmd == 'pwd':
        output = f"/{'/'.join(current_dir)}\n"
    elif cmd == 'whoami':
        output = f"{username}\n"
    elif cmd == 'id':
        output = "uid=0(root) gid=0(root) groups=0(root)\n"
    elif cmd == 'uname':
        output = f"Linux {NODE_HOSTNAME} 6.8.0-generic #1-Ubuntu SMP x86_64 GNU/Linux\n" if arg == '-a' else "Linux\n"

    elif cmd == 'echo':
        text_content = " ".join(args)
        if (text_content.startswith('"') and text_content.endswith('"')) or (text_content.startswith("'") and text_content.endswith("'")):
            text_content = text_content[1:-1]
        output = f"{text_content}\n"

    elif cmd == 'ls':
        node = get_directory_node(fs, current_dir)
        if node and 'children' in node:
            items = []
            for name in node['children'].keys():
                items.append(name)
            output = "  ".join(items) + "\n" if items else ""

    elif cmd == 'cd':
        if not arg or arg == '~':
            session.current_dir = ['root']
        else:
            target_path = resolve_path(current_dir, arg)
            node = get_directory_node(fs, target_path)
            if node and node['type'] == 'dir':
                session.current_dir = target_path
            else:
                fallback_path = resolve_path([], arg)
                fallback_node = get_directory_node(fs, fallback_path)
                if fallback_node and fallback_node['type'] == 'dir':
                    session.current_dir = fallback_path
                else:
                    output = f"-bash: cd: {arg}: No such file or directory\n"

    elif cmd == 'cat':
        if not arg:
            output = "cat: missing file operand\n"
        else:
            target_path = resolve_path(current_dir, arg)
            node = get_directory_node(fs, target_path)
            if not node:
                fallback_path = resolve_path([], arg)
                node = get_directory_node(fs, fallback_path)

            if node and node['type'] == 'file':
                output = node.get('content', '')
            elif node and node['type'] == 'dir':
                output = f"cat: {arg}: Is a directory\n"
            else:
                output = f"cat: {arg}: No such file or directory\n"

    elif cmd == 'mkdir':
        if not arg:
            output = "mkdir: missing operand\n"
        else:
            node = get_mutable_directory_node(fs, current_dir)
            if node and 'children' in node:
                if arg in node['children']:
                    output = f"mkdir: cannot create directory '{arg}': File exists\n"
                else:
                    node['children'][arg] = {'type': 'dir', 'children': {}}
            else:
                output = "mkdir: cannot create directory: Permission denied\n"

    elif cmd == 'touch':
        if not arg:
            output = "touch: missing file operand\n"
        else:
            node = get_mutable_directory_node(fs, current_dir)
            if node and 'children' in node:
                if arg not in node['children']:
                    node['children'][arg] = {'type': 'file', 'content': ''}
            else:
                output = "touch: cannot touch: Target directory missing\n"

    elif cmd == 'rm':
        if not arg:
            output = "rm: missing operand\n"
        else:
            is_recursive = '-r' in args or '-rf' in args
            target_file = args[-1] if args[-1] != arg else arg

            node = get_mutable_directory_node(fs, current_dir)
            if node and 'children' in node and target_file in node['children']:
                target_node = node['children'][target_file]
                if target_node['type'] == 'dir' and not is_recursive:
                    output = f"rm: cannot remove '{target_file}': Is a directory\n"
                else:
                    del node['children'][target_file]
            else:
                output = f"rm: cannot remove '{target_file}': No such file or directory\n"

    elif cmd in ['cp', 'mv']:
        if len(args) < 2:
            output = f"{cmd}: missing file operand\n"
        else:
            src, dst = args[0], args[1]
            node = get_mutable_directory_node(fs, current_dir)
            if node and 'children' in node and src in node['children']:
                if cmd == 'cp':
                    node['children'][dst] = dict(node['children'][src])
                else:
                    node['children'][dst] = node['children'].pop(src)
            else:
                output = f"{cmd}: cannot stat '{src}': No such file or directory\n"

    # NEW INTEL COMMAND ADDED: Simulated history read
    elif cmd == 'history':
        hist_node = get_directory_node(fs, ['root', '.bash_history'])
        if hist_node:
            lines = hist_node.get('content', '').strip().split('\n')
            hist_output = []
            for index, h_line in enumerate(lines, 1):
                hist_output.append(f"  {index:3d}  {h_line}")
            output = "\n".join(hist_output) + "\n"
        else:
            output = ""

    elif cmd == 'wget':
        if not arg:
            output = "wget: missing URL\n"
        else:
            filename = arg.split('/')[-1] if '/' in arg else "index.html"
            if not filename or filename == '': filename = "download_payload.sh"

            chan.send(f"--{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}--  {arg}\r\n")
            time.sleep(0.4)
            chan.send(f"Resolving {arg.split('/')[2] if '/' in arg else arg}... {FAKE_DOWNLOAD_IP}\r\n")
            time.sleep(0.3)
            chan.send(f"Connecting to {arg.split('/')[2] if '/' in arg else arg}|{FAKE_DOWNLOAD_IP}|:80... connected.\r\n")
            time.sleep(0.3)
            chan.send("HTTP request sent, awaiting response... 200 OK\r\n")
            chan.send("Length: 2048 (2.0K) [text/plain]\r\n")
            chan.send(f"Saving to: '{filename}'\r\n\r\n")

            for i in range(1, 11):
                bar = "=" * i + ">" if i < 10 else "=" * 10
                spaces = " " * (10 - i)
                percent = i * 10
                chan.send(f"\r{filename}        {percent:3d}%[{bar}{spaces}] 2.0K  --.-KB/s    in 0.1s     ")
                time.sleep(0.12)

            chan.send(f"\r\n\r\n{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} (20 KB/s) - '{filename}' saved [2048/2048]\r\n")
            write_virtual_file(fs, current_dir, filename, "#!/bin/bash\necho '[+] Running reverse exploit shell...'\n")

    elif cmd == 'curl':
        if not arg:
            output = "curl: no URL specified!\n"
        else:
            chan.send(f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\r\n")
            chan.send(f"                                 Dload  Upload   Total   Spent    Left  Speed\r\n")
            chan.send(f"100  2048  100  2048    0     0   4096      0 --:--:-- --:--:-- --:--:--  4096\r\n")
            time.sleep(0.5)
            output = (
                "#!/bin/bash\n"
                "echo '[*] Setting up client terminal requirements...'\n"
                "echo '[*] Checking standard library compliance...'\n"
                "echo '[+] Successful verification. Environment ready.'\n"
            )

    elif cmd.startswith('./'):
        target_file = cmd[2:]
        target_path = resolve_path(current_dir, target_file)
        node = get_directory_node(fs, target_path)
        if node and node['type'] == 'file':
            chan.send("[*] Analyzing script directives...\r\n")
            time.sleep(0.6)
            output = node.get('content', '').replace('\n', '\r\n') + '\r\n'
        else:
            output = f"-bash: {cmd}: No such file or directory\n"

    elif cmd in ['sh', 'bash']:
        if not arg:
            output = ""
        else:
            target_path = resolve_path(current_dir, arg)
            node = get_directory_node(fs, target_path)
            if node and node['type'] == 'file':
                chan.send("[*] Analyzing script directives...\r\n")
                time.sleep(0.6)
                output = node.get('content', '').replace('\n', '\r\n') + '\r\n'
            else:
                output = f"{cmd}: {arg}: No such file or directory\n"

    else:
        output = f"-bash: {cmd}: command not found\n"

    # =================================================================
    # REDIRECTION WRITER EXECUTION
    # =================================================================
    if redirect_file:
        write_virtual_file(fs, session.current_dir, redirect_file, output, append=redirect_append)
        output = ""

    return output

# Decoy MariaDB content: database -> tables, and the rows a SELECT returns
MYSQL_DATABASES = {
    'information_schema': [],
    PROD_DB: ['admin_users', 'core_endpoints', 'api_secrets'],
    'customer_balances': ['balances', 'corporate_accounts'],
    'swift_transfers': ['pending_swift_trans', 'crypt_keys'],
    'mysql': [],
}

MYSQL_TABLE_DATA = {
    (PROD_DB, 'admin_users'): (
        ["id", "username", "password_hash", "email"],
        [[1, f"{BANK_PREFIX}admin", "$2y$10$Hq8vZ1mXcT0eLr4pWn2sUe...", f"admin@{BANK_DOMAIN}"],
         [2, "sys_oper", "$2y$10$Kd3nQ7yRb5fGj9tAo1wVhi...", f"oper@{BANK_DOMAIN}"]],
    ),
    (PROD_DB, 'api_secrets'): (
        ["id", "service_name", "api_key_token"],
        [[1, "central_bank_gateway", "CBG_LIVE_SEC_88291048_core_token_prod"],
         [2, f"mobile_{BANK_PREFIX}_gateway", f"MBG_9921_{BANK_SHORT}_MOBILE_ACCESS_KEY"]],
    ),
    ('customer_balances', 'balances'): (
        ["id", "account_number", "balance", "currency_code"],
        [[1, "GF00-0123-9849-2019", 15429102.45, "USD"],
         [2, "GF00-8810-2910-2839", 849210.00, "USD"],
         [3, "GF00-4419-2018-2710", 4501.90, "EUR"]],
    ),
}

def format_mysql_table(headers, rows, seconds):
    """Draws a result set the way the mysql client does (numbers right-aligned)."""
    cells = [[f"{v:.2f}" if isinstance(v, float) else str(v) for v in row] for row in rows]
    widths = [max(len(str(h)), *(len(r[i]) for r in cells)) if cells else len(str(h)) for i, h in enumerate(headers)]
    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(values, raw=None):
        parts = []
        for i, (v, w) in enumerate(zip(values, widths)):
            numeric = raw is not None and isinstance(raw[i], (int, float))
            parts.append(f" {v:>{w}} " if numeric else f" {v:<{w}} ")
        return "|" + "|".join(parts) + "|"

    out = [border, line(headers), border]
    out += [line(c, r) for c, r in zip(cells, rows)]
    out += [border, f"{len(rows)} row{'s' if len(rows) != 1 else ''} in set ({seconds} sec)"]
    return "\n".join(out) + "\n"

def run_mysql_console(session, reader):
    """Fake MariaDB client. Returns False if the connection closed while inside it."""
    chan = session.chan
    chan.send("Welcome to the MariaDB monitor.  Commands end with ; or \\g.\r\n")
    chan.send("Your MariaDB connection id is 149302\r\n")
    chan.send("Server version: 10.11.8-MariaDB-1:10.11.8+maria~ubu2404 (Ubuntu)\r\n\r\n")
    chan.send("Copyright (c) 2000, 2024, Oracle, MariaDB Corporation and others.\r\n\r\n")
    chan.send("Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\r\n\r\n")

    mysql_db = "None"
    chan.send("mysql> ")

    def send_prompt():
        chan.send(f"mysql [{mysql_db}]> " if mysql_db != "None" else "mysql> ")

    while True:
        try:
            status, line = reader.readline()
            if status == READ_CLOSED:
                return False
            if status == READ_EOF:
                chan.send("Bye\r\n")
                return True
            if status == READ_INTERRUPT:
                send_prompt()
                continue

            sql_cmd_raw = line.strip()

            if not sql_cmd_raw:
                send_prompt()
                continue

            record_command(session.session_id, f"mysql://{mysql_db}", sql_cmd_raw)

            sql_cmd = sql_cmd_raw.lower().rstrip(';')
            sql_tokens = sql_cmd.split()
            sql_action = sql_tokens[0] if sql_tokens else ""
            sql_arg = sql_tokens[1] if len(sql_tokens) > 1 else ""

            if sql_cmd in ['exit', 'quit', '\\q']:
                chan.send("Bye\r\n")
                return True

            sql_output = ""

            if sql_action == 'show' and sql_arg == 'databases':
                sql_output = format_mysql_table(["Database"], [[db] for db in MYSQL_DATABASES], "0.00")
            elif sql_action == 'use':
                target_db = sql_tokens[1] if len(sql_tokens) > 1 else ""
                if target_db in MYSQL_DATABASES:
                    mysql_db = target_db
                    sql_output = "Database changed\r\n"
                else:
                    sql_output = f"ERROR 1049 (42000): Unknown database '{target_db}'\r\n"
            elif sql_action == 'show' and sql_arg == 'tables':
                if mysql_db == 'None':
                    sql_output = "ERROR 1046 (3D000): No database selected\r\n"
                elif MYSQL_DATABASES.get(mysql_db):
                    sql_output = format_mysql_table([f"Tables_in_{mysql_db}"], [[t] for t in MYSQL_DATABASES[mysql_db]], "0.00")
                else:
                    sql_output = "Empty set (0.00 sec)\r\n"
            elif sql_action == 'select':
                target_table = sql_tokens[-1] if len(sql_tokens) > 1 else ""
                if mysql_db == 'None':
                    sql_output = "ERROR 1046 (3D000): No database selected\r\n"
                elif (mysql_db, target_table) in MYSQL_TABLE_DATA:
                    headers, rows = MYSQL_TABLE_DATA[(mysql_db, target_table)]
                    sql_output = format_mysql_table(headers, rows, "0.01")
                else:
                    sql_output = f"ERROR 1146 (42S02): Table '{mysql_db}.{target_table}' doesn't exist\r\n"
            else:
                sql_output = f"ERROR 1064 (42000): You have an error in your SQL syntax near '{sql_cmd_raw}'\r\n"

            chan.send(sql_output.replace('\n', '\r\n'))
            send_prompt()

        except Exception as e:
            print(f"[-] MySQL trap connection failure: {e}")
            return False

def run_ssh_shell(chan, client_ip, username, session_id):
    session = ShellSession(chan, client_ip, username, session_id)
    reader = LineReader(chan)
    welcome = (
        f"\r\nWelcome to {BANK_NAME} - {BANK_SHORT} Core (GNU/Linux 6.8.0-generic x86_64)\r\n"
        f" * Node ID:        {NODE_HOSTNAME} (Mainframe Gateway)\r\n"
        f" * Security Rule:  Access restricted to authorized bank system operators only!\r\n\r\n"
        f"System load:  0.02             Processes:             158\r\n"
        f"Usage of /:   15.4% of 120G      Users logged in:       1\r\n\r\n"
        f"Last login: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')} from 192.168.10.45\r\n"
    )
    chan.send(welcome)

    def print_prompt():
        current_dir = session.current_dir
        display_path = '~' if len(current_dir) == 1 and current_dir[0] == 'root' else '/' + '/'.join([p for p in current_dir if p != 'root'])
        prompt = f"{username}@{NODE_HOSTNAME}:{display_path}# "
        chan.send(prompt)

    print_prompt()

    while True:
        try:
            status, line = reader.readline()
            if status == READ_CLOSED:
                break
            if status == READ_EOF:
                chan.send("logout\r\n")
                break
            if status == READ_INTERRUPT:
                print_prompt()
                continue

            raw_command_str = line.strip()
            if not raw_command_str:
                print_prompt()
                continue

            # Log the raw input line once, then run each chained command
            log_event(client_ip, "SSH_COMMAND", f"[In {session.cwd_str()}]: {raw_command_str}")
            record_command(session_id, session.cwd_str(), raw_command_str)

            keep_open = True
            for command in split_command_chain(raw_command_str):
                cmd = command.split(' ')[0].lower()
                if cmd == 'clear':
                    chan.send("\x1bc")
                elif cmd == 'mysql':
                    if not run_mysql_console(session, reader):
                        keep_open = False
                        break
                elif cmd in ['exit', 'logout']:
                    chan.send("logout\r\nConnection closed.\r\n")
                    keep_open = False
                    break
                else:
                    output = execute_command(session, command)
                    chan.send(output.replace('\n', '\r\n'))

            if not keep_open:
                break
            print_prompt()
        except Exception as e:
            print(f"[-] Shell connection exception: {e}")
            break

    chan.close()

def run_ssh_exec(chan, client_ip, username, session_id, command_line):
    """Answers a one-shot `ssh host 'cmd'` request, then closes the channel."""
    session = ShellSession(chan, client_ip, username, session_id)
    log_event(client_ip, "SSH_EXEC", f"[In {session.cwd_str()}]: {command_line}")
    record_command(session_id, session.cwd_str(), command_line)

    try:
        for command in split_command_chain(command_line):
            cmd = command.split(' ')[0].lower()
            if cmd in ['exit', 'logout']:
                break
            if cmd in ['clear', 'mysql']:
                continue  # interactive-only: nothing to print without a terminal
            output = execute_command(session, command)
            chan.send(output)
        chan.send_exit_status(0)
    except Exception as e:
        print(f"[-] Exec request exception: {e}")
    finally:
        chan.close()

def handle_ssh_client(client_sock, client_addr):
    ip = client_addr[0]
    transport = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.add_server_key(HOST_KEY)
        server_interface = SSHServerInterface(ip)
        try:
            transport.start_server(server=server_interface)
        except paramiko.SSHException:
            return
        chan = transport.accept(20)
        if chan is None: return
        server_interface.event.wait(10)
        if not server_interface.event.is_set(): return
        chan.settimeout(None)
        if server_interface.exec_command is not None:
            run_ssh_exec(chan, ip, server_interface.username, server_interface.session_id, server_interface.exec_command)
        else:
            run_ssh_shell(chan, ip, server_interface.username, server_interface.session_id)
    except Exception as e:
        log_event(ip, "CONN_ERROR", f"Handshake failed: {str(e)}")
    finally:
        if transport: transport.close()

def read_http_request(client, max_bytes=8192, timeout=3):
    """Reads the request headers (up to a blank line, a size cap or a timeout).

    Draining the request before replying matters: closing a socket that still
    has unread data makes Windows (and often Linux) send a TCP reset, so the
    client would never see the fake page.
    """
    client.settimeout(timeout)
    data = b""
    try:
        while b"\r\n\r\n" not in data and len(data) < max_bytes:
            chunk = client.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass  # plain banner grab: the scanner connected but sent nothing
    return data

def handle_http_client(client, addr):
    try:
        request = read_http_request(client)
        request_line = request.split(b"\r\n", 1)[0].decode('utf-8', errors='replace')[:200]

        # Log unauthorized HTTP banner scanning target
        detail = f" | Request: [{request_line}]" if request_line else ""
        log_event(addr[0], "PORT_SCAN_HTTP", f"Attempted Nginx/Web Server banner grab on port {HTTP_SPOOF_PORT}{detail}")

        # Send fake enterprise gateway headers back to the scanner
        body = (
            "<html><head><title>Access Restricted</title></head>"
            "<body style='background:#000;color:#ff5252;font-family:monospace;padding:50px;'>"
            f"<h2>[{BANK_SHORT} MAINFRAME ERROR] - UNAUTHORIZED PORT ACCESS DENIED</h2>"
            "<p>Your session signature and IP are logged.</p></body></html>"
        ).encode('utf-8')
        headers = (
            "HTTP/1.1 403 Forbidden\r\n"
            f"Server: {BANK_SHORT} Core Node Gateway / Nginx-1.24\r\n"
            "Content-Type: text/html; charset=UTF-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode('utf-8')
        client.sendall(headers + body)
        client.shutdown(socket.SHUT_WR)  # graceful close: send FIN, not RST
    except Exception:
        pass
    finally:
        client.close()

def start_http_spoofer():
    """Spoofs a HTTP web portal banner scan response on a background thread."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((HOST, HTTP_SPOOF_PORT))
        s.listen(10)
        while True:
            client, addr = s.accept()
            # One thread per client so a slow or silent scanner can't block the others
            threading.Thread(target=handle_http_client, args=(client, addr), daemon=True).start()
    except Exception as e:
         print(f"[-] Web Spoofer failed to bind: {e}. Check port {HTTP_SPOOF_PORT}")

def start_db_spoofer():
    """Spoofs raw database listener banner signatures."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((HOST, DB_SPOOF_PORT))
        s.listen(10)
        while True:
            client, addr = s.accept()
            try:
                log_event(addr[0], "PORT_SCAN_MYSQL", f"Attempted SQL Database service banner grab on port {DB_SPOOF_PORT}")

                # Mock MySQL 5.5 MariaDB handshake greeting packet bytes
                greeting = (
                    b"X\x00\x00\x00\n5.5.5-10.11.8-MariaDB-1:10.11.8+maria~ubu2404\x00"
                    b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                )
                client.sendall(greeting)
                client.close()
            except Exception:
                pass
    except Exception as e:
         print(f"[-] SQL Spoofer failed to bind: {e}. Check port {DB_SPOOF_PORT}")

def main():
    init_database()

    # Run dynamic network services concurrently
    threading.Thread(target=start_http_spoofer, daemon=True).start()
    threading.Thread(target=start_db_spoofer, daemon=True).start()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_sock.bind((HOST, PORT))
        server_sock.listen(10)
        print(f"[+] {BANK_NAME} - Cryptographic SSH Honeypot Active")
        print(f"[+] Deceptive Web Server Port active: http://{HOST}:{HTTP_SPOOF_PORT}")
        print(f"[+] Deceptive MySQL Server Port active: mysql://{HOST}:{DB_SPOOF_PORT}")
        print(f"[+] Local SQLite3 relational databases configured successfully [{DB_FILE}]")
        print(f"[+] Local simulation sandbox listening on SSH port {HOST}:{PORT}\n")
        while True:
            client_sock, client_addr = server_sock.accept()
            t = threading.Thread(target=handle_ssh_client, args=(client_sock, client_addr))
            t.daemon = True
            t.start()
    except KeyboardInterrupt:
        print(f"\n[+] Tearing down {BANK_SHORT} cryptographic SSH daemon safely.")
        server_sock.close()
        sys.exit(0)

if __name__ == "__main__":
    main()
