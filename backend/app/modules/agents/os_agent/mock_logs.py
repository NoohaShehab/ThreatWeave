"""Mock Linux OS telemetry for local development and tests.

The scenarios intentionally cover:

1. ``failed_brute_force``: SSH password guessing with no successful login.
2. ``brute_force_to_sudo``: successful login after brute force, followed by
   local sudo activity whose events have ``source_ip=None``, finance export
   access, and cron persistence.
3. ``web_rce``: a web service account spawning a shell, discovery commands,
   ``/etc/shadow`` access, a dropped web shell, and log tampering.
4. ``benign_publickey``: a standalone legitimate public-key login with no
   follow-on impact.
5. ``orphaned_logs``: a session with no preceding authentication record,
   representing incomplete or rotated logs.

Every record uses the full OS event schema. Optional fields are explicitly
``None`` when the telemetry source does not provide them.
"""

from __future__ import annotations

from datetime import datetime


SCENARIO_FAILED_BRUTE_FORCE = "failed_brute_force"
SCENARIO_BRUTE_FORCE_TO_SUDO = "brute_force_to_sudo"
SCENARIO_WEB_RCE = "web_rce"
SCENARIO_BENIGN_PUBLICKEY = "benign_publickey"
SCENARIO_ORPHANED_LOGS = "orphaned_logs"

SCENARIO_SOURCE_IPS = {
    SCENARIO_FAILED_BRUTE_FORCE: "203.0.113.50",
    SCENARIO_BRUTE_FORCE_TO_SUDO: "198.51.100.23",
    SCENARIO_WEB_RCE: "203.0.113.91",
    SCENARIO_BENIGN_PUBLICKEY: "192.0.2.77",
    SCENARIO_ORPHANED_LOGS: "192.0.2.88",
}

SCENARIO_HOSTS = {
    SCENARIO_FAILED_BRUTE_FORCE: "linux-server-01",
    SCENARIO_BRUTE_FORCE_TO_SUDO: "linux-server-01",
    SCENARIO_WEB_RCE: "web-prod-02",
    SCENARIO_BENIGN_PUBLICKEY: "linux-server-01",
    SCENARIO_ORPHANED_LOGS: "linux-server-01",
}


def _syslog_time(timestamp: str) -> str:
    moment = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

    return moment.strftime("%b %d %H:%M:%S")


def _event(
    event_id: str,
    timestamp: str,
    host: str,
    event_type: str,
    raw_message: str,
    **fields: object,
) -> dict:
    event = {
        "event_id": event_id,
        "timestamp": timestamp,
        "host": host,
        "source_ip": None,
        "dest_ip": None,
        "dest_port": None,
        "username": None,
        "uid": None,
        "euid": None,
        "session_id": None,
        "pid": None,
        "ppid": None,
        "process_name": None,
        "command_line": None,
        "target_path": None,
        "event_type": event_type,
        "raw_message": raw_message,
    }

    event.update(fields)

    return event


# ---------------------------------------------------------------------------
# Scenario 1: failed SSH brute force, no successful login.
# ---------------------------------------------------------------------------

_BRUTE_FORCE_ATTEMPTS = (
    ("OS-BF-001", "2026-11-20T10:00:01Z", "root", 1201, 51234, False),
    ("OS-BF-002", "2026-11-20T10:00:14Z", "admin", 1202, 51240, True),
    ("OS-BF-003", "2026-11-20T10:00:29Z", "oracle", 1203, 51246, True),
    ("OS-BF-004", "2026-11-20T10:00:45Z", "postgres", 1204, 51252, True),
    ("OS-BF-005", "2026-11-20T10:01:02Z", "test", 1205, 51258, True),
    ("OS-BF-006", "2026-11-20T10:01:21Z", "ubuntu", 1206, 51264, True),
    ("OS-BF-007", "2026-11-20T10:01:48Z", "root", 1207, 51270, False),
    ("OS-BF-008", "2026-11-20T10:02:10Z", "admin", 1208, 51276, True),
)

FAILED_BRUTE_FORCE_LOGS = [
    _event(
        event_id=event_id,
        timestamp=timestamp,
        host="linux-server-01",
        event_type="failed_password",
        raw_message=(
            f"{_syslog_time(timestamp)} linux-server-01 sshd[{pid}]: "
            f"Failed password for "
            f"{'invalid user ' if invalid_user else ''}{username} "
            f"from 203.0.113.50 port {port} ssh2"
        ),
        source_ip="203.0.113.50",
        dest_ip="192.0.2.20",
        dest_port=22,
        username=username,
        pid=pid,
    )
    for event_id, timestamp, username, pid, port, invalid_user in (
        _BRUTE_FORCE_ATTEMPTS
    )
]


# ---------------------------------------------------------------------------
# Scenario 2: brute force -> accepted password -> local sudo -> data access
# and cron persistence. Post-login events deliberately have source_ip=None.
# ---------------------------------------------------------------------------

_BRUTE_FORCE_TO_SUDO_SOURCE_IP = "198.51.100.23"
_BRUTE_FORCE_TO_SUDO_HOST = "linux-server-01"
_BRUTE_FORCE_TO_SUDO_SESSION = "sshd-2301"

BRUTE_FORCE_TO_SUDO_LOGS = [
    _event(
        event_id="OS-PS-001",
        timestamp="2026-11-20T10:10:02Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="failed_password",
        raw_message=(
            "Nov 20 10:10:02 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40110 ssh2"
        ),
        source_ip=_BRUTE_FORCE_TO_SUDO_SOURCE_IP,
        dest_ip="192.0.2.20",
        dest_port=22,
        username="deploy",
        pid=2301,
    ),
    _event(
        event_id="OS-PS-002",
        timestamp="2026-11-20T10:10:18Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="failed_password",
        raw_message=(
            "Nov 20 10:10:18 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40112 ssh2"
        ),
        source_ip=_BRUTE_FORCE_TO_SUDO_SOURCE_IP,
        dest_ip="192.0.2.20",
        dest_port=22,
        username="deploy",
        pid=2301,
    ),
    _event(
        event_id="OS-PS-003",
        timestamp="2026-11-20T10:11:05Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="failed_password",
        raw_message=(
            "Nov 20 10:11:05 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40120 ssh2"
        ),
        source_ip=_BRUTE_FORCE_TO_SUDO_SOURCE_IP,
        dest_ip="192.0.2.20",
        dest_port=22,
        username="deploy",
        pid=2301,
    ),
    _event(
        event_id="OS-PS-004",
        timestamp="2026-11-20T10:11:27Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="failed_password",
        raw_message=(
            "Nov 20 10:11:27 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40122 ssh2"
        ),
        source_ip=_BRUTE_FORCE_TO_SUDO_SOURCE_IP,
        dest_ip="192.0.2.20",
        dest_port=22,
        username="deploy",
        pid=2301,
    ),
    _event(
        event_id="OS-PS-005",
        timestamp="2026-11-20T10:11:45Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="accepted_password",
        raw_message=(
            "Nov 20 10:11:45 linux-server-01 sshd[2301]: "
            "Accepted password for deploy from 198.51.100.23 port 40124 ssh2"
        ),
        source_ip=_BRUTE_FORCE_TO_SUDO_SOURCE_IP,
        dest_ip="192.0.2.20",
        dest_port=22,
        username="deploy",
        uid=1001,
        euid=1001,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2301,
    ),
    _event(
        event_id="OS-PS-006",
        timestamp="2026-11-20T10:11:46Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="session_opened",
        raw_message=(
            "Nov 20 10:11:46 linux-server-01 sshd[2301]: "
            "pam_unix(sshd:session): session opened for user deploy by (uid=0)"
        ),
        username="deploy",
        uid=1001,
        euid=1001,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2301,
        ppid=1,
    ),
    _event(
        event_id="OS-PS-007",
        timestamp="2026-11-20T10:12:10Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="sudo_command",
        raw_message=(
            "Nov 20 10:12:10 linux-server-01 sudo:   deploy : "
            "TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/id"
        ),
        username="deploy",
        uid=1001,
        euid=0,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2310,
        ppid=2301,
        process_name="sudo",
        command_line="/usr/bin/id",
    ),
    _event(
        event_id="OS-PS-008",
        timestamp="2026-11-20T10:12:38Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="sudo_command",
        raw_message=(
            "Nov 20 10:12:38 linux-server-01 sudo:   deploy : "
            "TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/cat /srv/finance/exports/q4.csv"
        ),
        username="deploy",
        uid=1001,
        euid=0,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2311,
        ppid=2301,
        process_name="sudo",
        command_line="/usr/bin/cat /srv/finance/exports/q4.csv",
        target_path="/srv/finance/exports/q4.csv",
    ),
    _event(
        event_id="OS-PS-009",
        timestamp="2026-11-20T10:12:39Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="file_read",
        raw_message=(
            "Nov 20 10:12:39 linux-server-01 audit[2311]: "
            'type=SYSCALL syscall=openat success=yes '
            'exe="/usr/bin/cat" path="/srv/finance/exports/q4.csv"'
        ),
        username="deploy",
        uid=0,
        euid=0,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2311,
        ppid=2301,
        process_name="cat",
        command_line="/usr/bin/cat /srv/finance/exports/q4.csv",
        target_path="/srv/finance/exports/q4.csv",
    ),
    _event(
        event_id="OS-PS-010",
        timestamp="2026-11-20T10:13:05Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="cron_persistence",
        raw_message=(
            "Nov 20 10:13:05 linux-server-01 audit[2320]: "
            'type=EXECVE exe="/usr/bin/crontab" '
            'argv="/usr/bin/crontab /tmp/.finance-sync"'
        ),
        username="deploy",
        uid=1001,
        euid=0,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2320,
        ppid=2301,
        process_name="crontab",
        command_line="crontab /tmp/.finance-sync",
        target_path="/var/spool/cron/deploy",
    ),
    _event(
        event_id="OS-PS-011",
        timestamp="2026-11-20T10:13:07Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="file_write",
        raw_message=(
            "Nov 20 10:13:07 linux-server-01 audit[2320]: "
            'type=PATH path="/etc/cron.d/finance-sync" nametype=CREATE'
        ),
        username="deploy",
        uid=0,
        euid=0,
        session_id=_BRUTE_FORCE_TO_SUDO_SESSION,
        pid=2320,
        ppid=2301,
        process_name="crontab",
        command_line="crontab /tmp/.finance-sync",
        target_path="/etc/cron.d/finance-sync",
    ),
    _event(
        event_id="OS-PS-012",
        timestamp="2026-11-20T11:30:00Z",
        host=_BRUTE_FORCE_TO_SUDO_HOST,
        event_type="sudo_command",
        raw_message=(
            "Nov 20 11:30:00 linux-server-01 sudo:   deploy : "
            "TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/id"
        ),
        username="deploy",
        uid=1001,
        euid=0,
        session_id="sshd-2312",
        pid=2400,
        ppid=2399,
        process_name="sudo",
        command_line="/usr/bin/id",
    ),
]


# ---------------------------------------------------------------------------
# Scenario 3: web request execution -> OS shell -> discovery -> credential
# access -> web shell -> log tampering.
# ---------------------------------------------------------------------------

WEB_RCE_LOGS = [
    _event(
        event_id="OS-RCE-001",
        timestamp="2026-11-20T10:30:00Z",
        host="web-prod-02",
        event_type="process_start",
        raw_message=(
            "Nov 20 10:30:00 web-prod-02 audit[4001]: "
            'type=EXECVE exe="/usr/sbin/apache2" '
            'argv="/usr/sbin/apache2 -k start"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4001,
        ppid=1,
        process_name="apache2",
        command_line="/usr/sbin/apache2 -k start",
    ),
    _event(
        event_id="OS-RCE-002",
        timestamp="2026-11-20T10:30:01Z",
        host="web-prod-02",
        event_type="process_start",
        raw_message=(
            "Nov 20 10:30:01 web-prod-02 audit[4100]: "
            'type=EXECVE exe="/usr/sbin/php-fpm" '
            'argv="php-fpm: pool www"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4100,
        ppid=4001,
        process_name="php-fpm",
        command_line="php-fpm: pool www",
    ),
    _event(
        event_id="OS-RCE-003",
        timestamp="2026-11-20T10:30:05Z",
        host="web-prod-02",
        event_type="shell_spawn",
        raw_message=(
            "Nov 20 10:30:05 web-prod-02 audit[4120]: "
            'type=EXECVE exe="/bin/sh" argv="/bin/sh -c id"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4120,
        ppid=4100,
        process_name="sh",
        command_line="/bin/sh -c id",
    ),
    _event(
        event_id="OS-RCE-004",
        timestamp="2026-11-20T10:30:06Z",
        host="web-prod-02",
        event_type="discovery_command",
        raw_message=(
            "Nov 20 10:30:06 web-prod-02 audit[4121]: "
            'type=EXECVE exe="/usr/bin/id" argv="id"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4121,
        ppid=4120,
        process_name="id",
        command_line="id",
    ),
    _event(
        event_id="OS-RCE-005",
        timestamp="2026-11-20T10:30:09Z",
        host="web-prod-02",
        event_type="discovery_command",
        raw_message=(
            "Nov 20 10:30:09 web-prod-02 audit[4122]: "
            'type=EXECVE exe="/usr/bin/uname" argv="uname -a"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4122,
        ppid=4120,
        process_name="uname",
        command_line="uname -a",
    ),
    _event(
        event_id="OS-RCE-006",
        timestamp="2026-11-20T10:30:12Z",
        host="web-prod-02",
        event_type="discovery_command",
        raw_message=(
            "Nov 20 10:30:12 web-prod-02 audit[4123]: "
            'type=EXECVE exe="/usr/bin/whoami" argv="whoami"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4123,
        ppid=4120,
        process_name="whoami",
        command_line="whoami",
    ),
    _event(
        event_id="OS-RCE-007",
        timestamp="2026-11-20T10:30:40Z",
        host="web-prod-02",
        event_type="credential_access",
        raw_message=(
            "Nov 20 10:30:40 web-prod-02 audit[4130]: "
            'type=EXECVE exe="/usr/bin/cat" argv="cat /etc/shadow"'
        ),
        username="root",
        uid=0,
        euid=0,
        pid=4130,
        ppid=4120,
        process_name="cat",
        command_line="cat /etc/shadow",
        target_path="/etc/shadow",
    ),
    _event(
        event_id="OS-RCE-008",
        timestamp="2026-11-20T10:30:41Z",
        host="web-prod-02",
        event_type="file_read",
        raw_message=(
            "Nov 20 10:30:41 web-prod-02 audit[4130]: "
            'type=SYSCALL syscall=openat success=yes '
            'exe="/usr/bin/cat" path="/etc/shadow"'
        ),
        username="root",
        uid=0,
        euid=0,
        pid=4130,
        ppid=4120,
        process_name="cat",
        command_line="cat /etc/shadow",
        target_path="/etc/shadow",
    ),
    _event(
        event_id="OS-RCE-009",
        timestamp="2026-11-20T10:31:02Z",
        host="web-prod-02",
        event_type="file_write",
        raw_message=(
            "Nov 20 10:31:02 web-prod-02 audit[4140]: "
            'type=PATH path="/var/www/html/upload.php" nametype=CREATE'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4140,
        ppid=4120,
        process_name="sh",
        command_line="echo '<?php system($_GET[\"c\"]); ?>' > /var/www/html/upload.php",
        target_path="/var/www/html/upload.php",
    ),
    _event(
        event_id="OS-RCE-010",
        timestamp="2026-11-20T10:31:30Z",
        host="web-prod-02",
        event_type="log_tampering",
        raw_message=(
            "Nov 20 10:31:30 web-prod-02 audit[4150]: "
            'type=EXECVE exe="/usr/bin/shred" '
            'argv="shred -u /var/log/apache2/access.log"'
        ),
        username="www-data",
        uid=33,
        euid=33,
        pid=4150,
        ppid=4120,
        process_name="shred",
        command_line="shred -u /var/log/apache2/access.log",
        target_path="/var/log/apache2/access.log",
    ),
    _event(
        event_id="OS-RCE-011",
        timestamp="2026-11-20T10:31:40Z",
        host="web-prod-02",
        event_type="sudo_command",
        raw_message=(
            "Nov 20 10:31:40 web-prod-02 sudo:   www-data : "
            "TTY=unknown ; PWD=/var/www/html ; USER=root ; "
            "COMMAND=/bin/sh"
        ),
        username="www-data",
        uid=33,
        euid=0,
        pid=4155,
        ppid=4120,
        process_name="sudo",
        command_line="sudo -n /bin/sh",
    ),
]


# ---------------------------------------------------------------------------
# Scenario 4: standalone legitimate public-key login, no follow-on impact.
# ---------------------------------------------------------------------------

BENIGN_PUBLICKEY_LOGS = [
    _event(
        event_id="OS-BEN-001",
        timestamp="2026-11-20T10:20:05Z",
        host="linux-server-01",
        event_type="accepted_publickey",
        raw_message=(
            "Nov 20 10:20:05 linux-server-01 sshd[4242]: "
            "Accepted publickey for ops_admin from 192.0.2.77 port 60122 ssh2"
        ),
        source_ip="192.0.2.77",
        dest_ip="192.0.2.20",
        dest_port=22,
        username="ops_admin",
        uid=1000,
        euid=1000,
        session_id="sshd-4242",
        pid=4242,
    ),
    _event(
        event_id="OS-BEN-002",
        timestamp="2026-11-20T10:20:06Z",
        host="linux-server-01",
        event_type="session_opened",
        raw_message=(
            "Nov 20 10:20:06 linux-server-01 sshd[4242]: "
            "pam_unix(sshd:session): session opened for user ops_admin "
            "by (uid=0)"
        ),
        username="ops_admin",
        uid=1000,
        euid=1000,
        session_id="sshd-4242",
        pid=4242,
        ppid=1,
    ),
    _event(
        event_id="OS-BEN-003",
        timestamp="2026-11-20T10:35:00Z",
        host="linux-server-01",
        event_type="session_closed",
        raw_message=(
            "Nov 20 10:35:00 linux-server-01 sshd[4242]: "
            "pam_unix(sshd:session): session closed for user ops_admin"
        ),
        username="ops_admin",
        uid=1000,
        euid=1000,
        session_id="sshd-4242",
        pid=4242,
        ppid=1,
    ),
]


# ---------------------------------------------------------------------------
# Scenario 5: orphaned session with no preceding authentication record.
# ---------------------------------------------------------------------------

ORPHANED_LOGS = [
    _event(
        event_id="OS-ORP-001",
        timestamp="2026-11-20T10:40:00Z",
        host="linux-server-01",
        event_type="session_opened",
        raw_message=(
            "Nov 20 10:40:00 linux-server-01 sshd[5150]: "
            "pam_unix(sshd:session): session opened for user svc_backup "
            "by (uid=0)"
        ),
        source_ip="192.0.2.88",
        dest_ip="192.0.2.20",
        dest_port=22,
        username="svc_backup",
        uid=1001,
        euid=1001,
        session_id="sshd-5150",
        pid=5150,
        ppid=1,
    ),
    _event(
        event_id="OS-ORP-002",
        timestamp="2026-11-20T10:45:00Z",
        host="linux-server-01",
        event_type="session_closed",
        raw_message=(
            "Nov 20 10:45:00 linux-server-01 sshd[5150]: "
            "pam_unix(sshd:session): session closed for user svc_backup"
        ),
        username="svc_backup",
        uid=1001,
        euid=1001,
        session_id="sshd-5150",
        pid=5150,
        ppid=1,
    ),
]


MOCK_OS_LOGS = [
    *FAILED_BRUTE_FORCE_LOGS,
    *BRUTE_FORCE_TO_SUDO_LOGS,
    *WEB_RCE_LOGS,
    *BENIGN_PUBLICKEY_LOGS,
    *ORPHANED_LOGS,
]
