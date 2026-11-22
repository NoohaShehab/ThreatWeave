"""Mock Linux SSH authentication logs for local development and tests.

The three scenarios intentionally cover:

1. A failed SSH brute-force attempt with no successful login.
2. A probable compromise: failed attempts, an accepted password, and
   post-login sudo activity.
3. Insufficient evidence: an orphaned session event with the preceding
   authentication records missing.

Each record contains the fields required by the authentication agent:
``event_id``, ``timestamp``, ``source_ip``, ``username``, ``event_type``,
and ``raw_message``.
"""

from __future__ import annotations

SCENARIO_FAILED_BRUTE_FORCE = "failed_brute_force"
SCENARIO_CONFIRMED_COMPROMISE = "confirmed_compromise"
SCENARIO_INSUFFICIENT_EVIDENCE = "insufficient_evidence"

SCENARIO_SOURCE_IPS = {
    SCENARIO_FAILED_BRUTE_FORCE: "203.0.113.50",
    SCENARIO_CONFIRMED_COMPROMISE: "198.51.100.23",
    SCENARIO_INSUFFICIENT_EVIDENCE: "192.0.2.77",
}

FAILED_BRUTE_FORCE_LOGS = [
    {
        "event_id": "auth-bf-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "203.0.113.50",
        "username": "root",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:00:01 linux-server-01 sshd[1201]: "
            "Failed password for root from 203.0.113.50 port 51234 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-002",
        "timestamp": "2026-11-20T10:00:14Z",
        "source_ip": "203.0.113.50",
        "username": "admin",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:00:14 linux-server-01 sshd[1202]: "
            "Failed password for invalid user admin from "
            "203.0.113.50 port 51240 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-003",
        "timestamp": "2026-11-20T10:00:29Z",
        "source_ip": "203.0.113.50",
        "username": "oracle",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:00:29 linux-server-01 sshd[1203]: "
            "Failed password for invalid user oracle from "
            "203.0.113.50 port 51246 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-004",
        "timestamp": "2026-11-20T10:00:45Z",
        "source_ip": "203.0.113.50",
        "username": "postgres",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:00:45 linux-server-01 sshd[1204]: "
            "Failed password for invalid user postgres from "
            "203.0.113.50 port 51252 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-005",
        "timestamp": "2026-11-20T10:01:02Z",
        "source_ip": "203.0.113.50",
        "username": "test",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:01:02 linux-server-01 sshd[1205]: "
            "Failed password for invalid user test from "
            "203.0.113.50 port 51258 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-006",
        "timestamp": "2026-11-20T10:01:21Z",
        "source_ip": "203.0.113.50",
        "username": "ubuntu",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:01:21 linux-server-01 sshd[1206]: "
            "Failed password for invalid user ubuntu from "
            "203.0.113.50 port 51264 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-007",
        "timestamp": "2026-11-20T10:01:48Z",
        "source_ip": "203.0.113.50",
        "username": "root",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:01:48 linux-server-01 sshd[1207]: "
            "Failed password for root from 203.0.113.50 port 51270 ssh2"
        ),
    },
    {
        "event_id": "auth-bf-008",
        "timestamp": "2026-11-20T10:02:10Z",
        "source_ip": "203.0.113.50",
        "username": "admin",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:02:10 linux-server-01 sshd[1208]: "
            "Failed password for invalid user admin from "
            "203.0.113.50 port 51276 ssh2"
        ),
    },
]


CONFIRMED_COMPROMISE_LOGS = [
    {
        "event_id": "auth-cmp-001",
        "timestamp": "2026-11-20T10:10:02Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:10:02 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40110 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-002",
        "timestamp": "2026-11-20T10:10:18Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:10:18 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40112 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-003",
        "timestamp": "2026-11-20T10:10:41Z",
        "source_ip": "198.51.100.23",
        "username": "admin",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:10:41 linux-server-01 sshd[2302]: "
            "Failed password for invalid user admin from "
            "198.51.100.23 port 40116 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-004",
        "timestamp": "2026-11-20T10:11:05Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:11:05 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40120 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-005",
        "timestamp": "2026-11-20T10:11:27Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "failed_password",
        "raw_message": (
            "Nov 20 10:11:27 linux-server-01 sshd[2301]: "
            "Failed password for deploy from 198.51.100.23 port 40122 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-006",
        "timestamp": "2026-11-20T10:11:45Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "accepted_password",
        "raw_message": (
            "Nov 20 10:11:45 linux-server-01 sshd[2301]: "
            "Accepted password for deploy from 198.51.100.23 port 40124 ssh2"
        ),
    },
    {
        "event_id": "auth-cmp-007",
        "timestamp": "2026-11-20T10:11:46Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "session_opened",
        "raw_message": (
            "Nov 20 10:11:46 linux-server-01 sshd[2301]: "
            "pam_unix(sshd:session): session opened for user deploy "
            "by (uid=0)"
        ),
    },
    {
        "event_id": "auth-cmp-008",
        "timestamp": "2026-11-20T10:12:10Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "sudo_command",
        "raw_message": (
            "Nov 20 10:12:10 linux-server-01 sudo:   deploy : "
            "TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/id"
        ),
    },
    {
        "event_id": "auth-cmp-009",
        "timestamp": "2026-11-20T10:12:38Z",
        "source_ip": "198.51.100.23",
        "username": "deploy",
        "event_type": "sudo_command",
        "raw_message": (
            "Nov 20 10:12:38 linux-server-01 sudo:   deploy : "
            "TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/cat /etc/shadow"
        ),
    },
]


INSUFFICIENT_EVIDENCE_LOGS = [
    {
        "event_id": "auth-ins-001",
        "timestamp": "2026-11-20T10:20:05Z",
        "source_ip": "192.0.2.77",
        "username": "svc_backup",
        "event_type": "session_opened",
        "raw_message": (
            "Nov 20 10:20:05 linux-server-01 sshd[4242]: "
            "pam_unix(sshd:session): session opened for user svc_backup "
            "by (uid=0)"
        ),
    },
]


MOCK_AUTH_LOGS = [
    *FAILED_BRUTE_FORCE_LOGS,
    *CONFIRMED_COMPROMISE_LOGS,
    *INSUFFICIENT_EVIDENCE_LOGS,
]
