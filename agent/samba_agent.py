#!/usr/bin/env python3
"""
Samba Web Host Agent (Zero-Dependency Unix Domain Socket Daemon)

Runs natively on the Linux host as a systemd service.
Accepts structured commands exclusively via a local Unix domain socket
from the sterilized samba-web Docker container.

Enforces strict whitelisting of binaries AND argument-level validation
to prevent privilege escalation, system account tampering, or arbitrary
command execution.
"""

import os
import re
import sys
import json
import socket
import signal
import subprocess
import logging

LOG_FORMAT = "[%(asctime)s] [%(levelname)s] [SambaAgent] %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
logger = logging.getLogger("SambaAgent")

SOCKET_PATH = os.environ.get("SAMBA_AGENT_SOCKET", "/run/samba-agent/samba-agent.sock")
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MiB

ALLOWED_BINARIES = {
    "pdbedit",
    "id",
    "groupadd",
    "gpasswd",
    "smbpasswd",
    "usermod",
    "useradd",
    "getfacl",
    "stat",
    "getent",
    "find",
    "smbstatus",
    "kill",
    "test",
}

RESERVED_USERS = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "systemd-network", "systemd-resolve", "systemd-timesync",
    "syslog", "messagebus", "_apt", "sshd", "postfix", "postgres", "mysql",
    "redis", "docker", "ubuntu", "debian", "admin", "administrator",
}

RESERVED_GROUPS = {
    "root", "daemon", "bin", "sys", "adm", "tty", "disk", "lp", "mail",
    "news", "uucp", "man", "proxy", "kmem", "dialout", "fax", "voice",
    "cdrom", "floppy", "tape", "sudo", "audio", "dip", "www-data", "backup",
    "operator", "list", "irc", "src", "gnats", "shadow", "utmp", "video",
    "sasl", "plugdev", "staff", "games", "users", "nogroup", "systemd-journal",
    "crontab", "netdev", "docker", "wheel", "kvm", "libvirt", "lxd", "ssh",
}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$")
GROUPNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
FULLNAME_RE = re.compile(r"^[a-zA-Zа-яА-ЯёЁ0-9\s._-]{1,64}$")
NT_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$")
ALLOWED_KILL_SIGNALS = {"-TERM", "-15", "-KILL", "-9"}


def _is_valid_user(value):
    return isinstance(value, str) and bool(USERNAME_RE.match(value)) and value.lower() not in RESERVED_USERS


def _is_valid_group(value):
    return isinstance(value, str) and bool(GROUPNAME_RE.match(value)) and value.lower() not in RESERVED_GROUPS


def _is_valid_fullname(value):
    return isinstance(value, str) and bool(FULLNAME_RE.match(value))


def _is_safe_abs_path(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 4096:
        return False
    if "\x00" in value or "\n" in value or "\r" in value:
        return False
    parts = value.split("/")
    if ".." in parts:
        return False
    return True


def is_pid_smbd(pid_str):
    """Checks if the given PID actually belongs to an smbd process (fail-closed)."""
    try:
        if not isinstance(pid_str, str) or not pid_str.isdigit():
            return False
        pid = int(pid_str)
        if pid <= 1:
            return False

        comm_path = f"/proc/{pid}/comm"
        if os.path.exists(comm_path):
            with open(comm_path, "r", encoding="utf-8", errors="ignore") as f:
                comm = f.read().strip()
                if comm == "smbd":
                    return True

        cmdline_path = f"/proc/{pid}/cmdline"
        if os.path.exists(cmdline_path):
            with open(cmdline_path, "rb") as f:
                raw = f.read()
                argv0 = raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                if os.path.basename(argv0) == "smbd":
                    return True

        return False
    except Exception as e:
        logger.warning(f"Error checking PID {pid_str}: {e}")
        return False


def validate_command(cmd):
    """
    Validates that the command uses an allowed binary and strictly conforms
    to the argument contract for that binary.
    Returns (cleaned_cmd, error_message).
    """
    if not isinstance(cmd, list) or not cmd:
        return None, "Command must be a non-empty list of arguments"

    for arg in cmd:
        if not isinstance(arg, str):
            return None, "All command arguments must be strings"
        if "\x00" in arg or "\r" in arg or "\n" in arg:
            return None, "Control characters are not permitted in command arguments"

    base_cmd = list(cmd)
    if base_cmd[0] == "sudo":
        base_cmd = base_cmd[1:]

    if not base_cmd:
        return None, "Empty command after stripping sudo"

    binary_token = base_cmd[0]
    if ".." in binary_token:
        return None, "Invalid binary path"

    binary = os.path.basename(binary_token)
    if binary not in ALLOWED_BINARIES:
        return None, f"Binary '{binary}' is not permitted by agent whitelist"

    # Normalize to bare binary name so PATH controls execution safely
    base_cmd[0] = binary
    args = base_cmd[1:]

    if binary == "kill":
        if not args:
            return None, "kill requires a target PID"
        idx = 0
        if args[0].startswith("-"):
            if args[0] not in ALLOWED_KILL_SIGNALS:
                return None, f"Signal '{args[0]}' is not permitted for kill"
            idx = 1
        pid_args = args[idx:]
        if not pid_args:
            return None, "kill requires at least one positive PID"
        for p in pid_args:
            if not p.isdigit() or int(p) <= 1:
                return None, f"Invalid PID '{p}' for kill"
            if not is_pid_smbd(p):
                return None, f"Permission denied: kill is only permitted for smbd processes (PID {p} is not smbd)"
        return base_cmd, None

    if binary == "find":
        # Strictly allow only: find <abs_path> -mindepth <int> -maxdepth <int> -type d
        if len(args) != 7:
            return None, "find arguments do not match allowed directory scan pattern"
        target_path, a1, min_d, a2, max_d, a3, t_val = args
        if not _is_safe_abs_path(target_path):
            return None, "Invalid target path for find"
        if a1 != "-mindepth" or a2 != "-maxdepth" or a3 != "-type" or t_val != "d":
            return None, "Only read-only directory depth scan is permitted for find"
        if not (min_d.isdigit() and max_d.isdigit() and int(min_d) <= 10 and int(max_d) <= 10):
            return None, "Invalid depth bounds for find"
        return base_cmd, None

    if binary == "groupadd":
        if len(args) != 2 or args[0] != "-f" or not _is_valid_group(args[1]):
            return None, "groupadd requires '-f <valid_group>'"
        return base_cmd, None

    if binary == "gpasswd":
        if len(args) != 3 or args[0] not in ("-a", "-d"):
            return None, "gpasswd requires '-a|-d <user> <group>'"
        if not _is_valid_user(args[1]) or not _is_valid_group(args[2]):
            return None, "Invalid or reserved user/group for gpasswd"
        return base_cmd, None

    if binary == "useradd":
        # useradd -m -s /usr/sbin/nologin <user> [-c <fullname>]
        if len(args) == 4:
            if args[0] != "-m" or args[1] != "-s" or args[2] != "/usr/sbin/nologin" or not _is_valid_user(args[3]):
                return None, "Invalid useradd arguments"
            return base_cmd, None
        if len(args) == 6:
            if (
                args[0] != "-m"
                or args[1] != "-s"
                or args[2] != "/usr/sbin/nologin"
                or not _is_valid_user(args[3])
                or args[4] != "-c"
                or not _is_valid_fullname(args[5])
            ):
                return None, "Invalid useradd arguments"
            return base_cmd, None
        return None, "Unsupported useradd argument format"

    if binary == "usermod":
        # usermod -c <fullname> <user> OR usermod -l <new_user> -c <fullname> <old_user>
        if len(args) == 3 and args[0] == "-c":
            if not _is_valid_fullname(args[1]) or not _is_valid_user(args[2]):
                return None, "Invalid or reserved user/fullname for usermod"
            return base_cmd, None
        if len(args) == 5 and args[0] == "-l" and args[2] == "-c":
            if not _is_valid_user(args[1]) or not _is_valid_fullname(args[3]) or not _is_valid_user(args[4]):
                return None, "Invalid or reserved arguments for usermod rename"
            return base_cmd, None
        return None, "Unsupported usermod arguments"

    if binary == "smbpasswd":
        # smbpasswd -a -s <user> OR smbpasswd -d <user> OR smbpasswd -e <user>
        if len(args) == 3 and args[0] == "-a" and args[1] == "-s" and _is_valid_user(args[2]):
            return base_cmd, None
        if len(args) == 2 and args[0] in ("-d", "-e") and _is_valid_user(args[1]):
            return base_cmd, None
        return None, "Invalid or reserved user/flags for smbpasswd"

    if binary == "pdbedit":
        if args == ["-L", "-v"]:
            return base_cmd, None
        if len(args) == 3 and args[0] in ("-w", "-x") and args[1] == "-u" and _is_valid_user(args[2]):
            return base_cmd, None
        if len(args) == 5 and args[0] == "-r" and args[1] == "-u" and _is_valid_user(args[2]) and args[3] == "-f" and _is_valid_fullname(args[4]):
            return base_cmd, None
        if len(args) == 4 and args[0] == "-r" and args[1] == "-u" and _is_valid_user(args[2]) and args[3].startswith("--set-nt-hash="):
            nt_hash = args[3].split("=", 1)[1]
            if NT_HASH_RE.match(nt_hash):
                return base_cmd, None
        return None, "Unsupported or unsafe pdbedit arguments"

    if binary == "id":
        if len(args) == 1 and _is_valid_user(args[0]):
            return base_cmd, None
        if len(args) == 2 and args[0] == "-Gn" and _is_valid_user(args[1]):
            return base_cmd, None
        return None, "Invalid arguments for id"

    if binary == "getent":
        if len(args) == 2 and args[0] == "group" and _is_valid_group(args[1]):
            return base_cmd, None
        return None, "Invalid arguments for getent"

    if binary == "getfacl":
        if len(args) < 3 or args[0] != "-p" or args[1] != "-E":
            return None, "getfacl requires '-p -E <abs_path>...'"
        for p in args[2:]:
            if not _is_safe_abs_path(p):
                return None, f"Invalid path for getfacl: {p}"
        return base_cmd, None

    if binary == "stat":
        if len(args) == 3 and args[0] == "-c" and args[1] == "%G" and _is_safe_abs_path(args[2]):
            return base_cmd, None
        return None, "Invalid arguments for stat"

    if binary == "smbstatus":
        if args == ["-p"]:
            return base_cmd, None
        return None, "Only 'smbstatus -p' is permitted"

    if binary == "test":
        if len(args) == 2 and args[0] == "-e" and _is_safe_abs_path(args[1]):
            return base_cmd, None
        return None, "Only 'test -e <abs_path>' is permitted"

    return None, f"No validator defined for '{binary}'"


def handle_request(req):
    """Processes a single JSON RPC request."""
    if not isinstance(req, dict):
        return {"success": False, "error": "Request must be a JSON object"}

    action = req.get("action")

    if action == "ping":
        return {"success": True, "pong": True, "version": "1.1.0"}

    if action == "path_exists":
        path = req.get("path")
        if not _is_safe_abs_path(path):
            return {"success": False, "error": "Invalid path"}
        return {"success": True, "exists": os.path.exists(path)}

    if action == "run_command":
        cmd = req.get("cmd")
        valid_cmd, err = validate_command(cmd)
        if err:
            logger.warning(f"Rejected command request: {cmd} -> {err}")
            return {"success": False, "error": err}

        capture_output = bool(req.get("capture_output", True))
        text = bool(req.get("text", True))
        stdin_input = req.get("input", None)
        if stdin_input is not None and not isinstance(stdin_input, str):
            return {"success": False, "error": "Invalid stdin input"}
        check = bool(req.get("check", False))

        try:
            res = subprocess.run(
                valid_cmd,
                input=stdin_input,
                capture_output=capture_output,
                text=text,
                check=check,
                timeout=30,
            )
            return {
                "success": True,
                "returncode": res.returncode,
                "stdout": res.stdout if capture_output else "",
                "stderr": res.stderr if capture_output else "",
            }
        except subprocess.CalledProcessError as e:
            return {
                "success": False,
                "returncode": e.returncode,
                "stdout": e.stdout if hasattr(e, "stdout") and e.stdout else "",
                "stderr": e.stderr if hasattr(e, "stderr") and e.stderr else str(e),
                "error": str(e),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    return {"success": False, "error": f"Unknown action '{action}'"}


def run_server():
    socket_dir = os.path.dirname(SOCKET_PATH)
    if socket_dir and not os.path.exists(socket_dir):
        os.makedirs(socket_dir, mode=0o755, exist_ok=True)

    if os.path.exists(SOCKET_PATH):
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(SOCKET_PATH)

    socket_mode_str = os.environ.get("SAMBA_AGENT_SOCKET_MODE", "0660" if os.environ.get("SAMBA_AGENT_SOCKET_GID") else "0666")
    try:
        socket_mode = int(socket_mode_str, 8)
    except ValueError:
        socket_mode = 0o660

    gid_str = os.environ.get("SAMBA_AGENT_SOCKET_GID")
    if gid_str and gid_str.isdigit():
        try:
            os.chown(SOCKET_PATH, -1, int(gid_str))
        except OSError as e:
            logger.warning(f"Could not chown socket to GID {gid_str}: {e}")

    os.chmod(SOCKET_PATH, socket_mode)
    if socket_mode & 0o002:
        logger.warning("Socket is world-writable (0666). Consider setting SAMBA_AGENT_SOCKET_GID and SAMBA_AGENT_SOCKET_MODE=0660.")

    server_sock.listen(16)
    logger.info(f"Samba Host Agent started. Listening on Unix socket: {SOCKET_PATH} (mode {oct(socket_mode)})")

    def cleanup(*args):
        logger.info("Stopping Samba Host Agent...")
        try:
            server_sock.close()
            if os.path.exists(SOCKET_PATH):
                os.unlink(SOCKET_PATH)
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, cleanup)
    signal.signal(signal.SIGINT, cleanup)

    while True:
        try:
            client_sock, _ = server_sock.accept()
            try:
                client_sock.settimeout(30.0)
                buffer = ""
                while True:
                    chunk = client_sock.recv(4096).decode("utf-8", errors="ignore")
                    if not chunk:
                        break
                    buffer += chunk
                    if len(buffer.encode("utf-8")) > MAX_REQUEST_BYTES:
                        resp = {"success": False, "error": "Request exceeds maximum allowed size"}
                        client_sock.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        break
                    if "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        line = line.strip()
                        if line:
                            try:
                                req = json.loads(line)
                                resp = handle_request(req)
                            except Exception as ex:
                                resp = {"success": False, "error": f"Invalid JSON or handler error: {ex}"}

                            client_sock.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except Exception as e:
                logger.error(f"Client connection error: {e}")
            finally:
                client_sock.close()
        except Exception as e:
            logger.error(f"Server accept error: {e}")


if __name__ == "__main__":
    run_server()
