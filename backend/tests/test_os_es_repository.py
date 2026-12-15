"""Unit tests for the Elasticsearch-backed OS log repository."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from app.modules.agents.os_agent import agent as agent_module
from app.modules.agents.os_agent import es_repository as es_module
from app.modules.agents.os_agent.es_repository import (
    ElasticsearchOSLogRepository,
)
from app.modules.agents.os_agent.mock_logs import MOCK_OS_LOGS
from app.modules.agents.os_agent.repository import MockOSLogRepository


START_TIME = datetime(2026, 12, 13, 9, 55, tzinfo=timezone.utc)
END_TIME = datetime(2026, 12, 13, 10, 35, tzinfo=timezone.utc)


class FakeElasticsearchClient:
    """Minimal stand-in for the shared ElasticsearchClient."""

    def __init__(self, hits=None, default_indices=None):
        self.hits = list(hits or [])
        self.default_indices = list(default_indices or [])
        self.calls = []

    def search(self, query, indices=None):
        self.calls.append({"query": query, "indices": indices})
        return {
            "hits": {
                "total": {"value": len(self.hits), "relation": "eq"},
                "hits": self.hits,
            }
        }


def make_repo(hits=None, **kwargs) -> ElasticsearchOSLogRepository:
    client = kwargs.pop("client", None) or FakeElasticsearchClient(hits)
    kwargs.setdefault("indices", ["logs-debian-default"])
    kwargs.setdefault("post_login_window_minutes", 30)
    kwargs.setdefault("default_limit", 50)
    return ElasticsearchOSLogRepository(client=client, **kwargs)


def filter_blob(query: dict) -> str:
    return json.dumps(query["query"]["bool"]["filter"])


# ---------------------------------------------------------------------------
# Live-sample fixtures
# ---------------------------------------------------------------------------


def ssh_hit() -> dict:
    return {
        "_id": "evt-ssh-4349",
        "_index": "logs-debian-default",
        "_source": {
            "@timestamp": "2026-12-13T10:00:02Z",
            "host": {"name": "fs-srv-01", "hostname": "FS-SRV-01"},
            "source": {"ip": "100.109.153.126", "port": 61211},
            "user": {"name": "web-server", "id": "0"},
            "process": {"pid": 4349},
            "log_source": "ssh",
            "systemd": {"unit": "ssh.service"},
            "input": {"type": "journald"},
            "event": {
                "action": "ssh_login",
                "category": ["authentication"],
                "type": ["start"],
                "outcome": "success",
            },
            "log": {"syslog": {"appname": "sshd-session"}},
            "journald": {"process": {"name": "sshd-session"}},
            "message": (
                "Accepted password for web-server from 100.109.153.126 "
                "port 61211 ssh2"
            ),
        },
    }


def audit_hit(
    record_type: str,
    *,
    pid: str = "4349",
    ppid: str = "1",
    uid: str = "1000",
    euid: str = "0",
    ses: str | None = "12",
    comm: str = "sudo",
    exe: str = "/usr/bin/sudo",
    acct: str = "web-server",
    name: str | None = None,
    op: str = "",
) -> dict:
    log = {
        "record_type": record_type,
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "euid": euid,
        "auid": "1000",
        "comm": comm,
        "exe": exe,
        "acct": acct,
        "op": op,
        "result": "success",
    }

    if ses is not None:
        log["ses"] = ses
    if name is not None:
        log["name"] = name

    return {
        "_id": f"evt-audit-{record_type}",
        "_index": "logs-debian-default",
        "_source": {
            "@timestamp": "2026-12-13T10:00:05Z",
            "host": {"name": "fs-srv-01", "hostname": "FS-SRV-01"},
            "log": {"file": {"path": "/var/log/audit/audit.log"}},
            "auditd": {"log": log},
            "message": (
                'type=%s msg=audit(1765612805.123:42): '
                '\u001dUID="1000" AUID="1000" SYSCALL=execve'
            )
            % record_type,
        },
    }


def sysmon_hit() -> dict:
    message = (
        "<Event><System><EventID>1</EventID></System><EventData>"
        '<Data Name="ProcessId">5001</Data>'
        '<Data Name="ParentProcessId">1414</Data>'
        '<Data Name="Image">/usr/bin/curl</Data>'
        '<Data Name="CommandLine">curl http://10.0.0.5/x.sh</Data>'
        '<Data Name="User">root</Data>'
        '<Data Name="TerminalSessionId">7</Data>'
        '<Data Name="SourceIp">10.0.0.9</Data>'
        '<Data Name="DestinationIp">10.0.0.5</Data>'
        '<Data Name="DestinationPort">22</Data>'
        "</EventData></Event>"
    )

    return {
        "_id": "evt-sysmon-5001",
        "_index": "logs-debian-default",
        "_source": {
            "@timestamp": "2026-12-13T10:00:10Z",
            "host": {"name": "fs-srv-01", "hostname": "FS-SRV-01"},
            "log_source": "sysmon",
            "input": {"type": "journald"},
            # Filebeat reports the sysmon daemon PID here.
            "process": {"pid": 1412},
            "sysmon": {
                "event_id": "1",
                "image": "/usr/bin/curl",
                "command_line": "curl http://10.0.0.5/x.sh",
                "user": "root",
            },
            "event": {"category": ["process"], "type": ["start"], "code": "1"},
            "message": message,
        },
    }


def sysmon_file_hit(event_id: int, *, target_filename: str | None = None) -> dict:
    data = (
        f'<Data Name="TargetFilename">{target_filename}</Data>'
        if target_filename
        else ""
    )
    message = (
        f"<Event><System><EventID>{event_id}</EventID></System>"
        f"<EventData>{data}</EventData></Event>"
    )

    return {
        "_id": f"evt-sysmon-{event_id}",
        "_index": "logs-debian-default",
        "_source": {
            "@timestamp": "2026-12-13T10:00:12Z",
            "host": {"name": "fs-srv-01", "hostname": "FS-SRV-01"},
            "log_source": "sysmon",
            "sysmon": {"event_id": str(event_id), "image": "/usr/bin/touch"},
            "message": message,
        },
    }


# ---------------------------------------------------------------------------
# Query construction
# ---------------------------------------------------------------------------


def test_query_is_case_safe_and_excludes_non_os_telemetry() -> None:
    client = FakeElasticsearchClient()
    repo = make_repo(client=client)

    repo.get_auth_and_account_events(
        username="web-server",
        source_ip="100.109.153.126",
        host="FS-SRV-01",
        start_time=START_TIME,
        end_time=END_TIME,
    )

    assert len(client.calls) == 1
    query = client.calls[0]["query"]
    assert client.calls[0]["indices"] == ["logs-debian-default"]

    assert query["sort"] == [{"@timestamp": "asc"}]
    assert query["_source"] == es_module.ES_OS_SOURCE_FIELDS

    filters = filter_blob(query)
    assert "host.name" in filters
    assert "host.hostname" in filters
    # Case-safe variants: original, lower and upper.
    assert "FS-SRV-01" in filters
    assert "fs-srv-01" in filters
    assert "source.ip" in filters
    assert "100.109.153.126" in filters

    must_not = json.dumps(query["query"]["bool"]["must_not"])
    assert "apache_access" in must_not
    assert "modsecurity" in must_not
    assert "zeek" in must_not
    assert "event.dataset" in must_not
    assert "log_source.keyword" not in json.dumps(query)


def test_fetch_size_and_auditd_noise_are_excluded() -> None:
    assert es_module.FETCH_SIZE == 1000

    client = FakeElasticsearchClient()
    repo = make_repo(client=client)

    repo.get_auth_and_account_events(
        host="fs-srv-01", start_time=START_TIME, end_time=END_TIME
    )

    query = client.calls[0]["query"]
    assert query["size"] == 1000

    must_not = json.dumps(query["query"]["bool"]["must_not"])
    for record_type in ("CRED_DISP", "CRED_ACQ", "USER_ACCT"):
        assert record_type in must_not


def test_auth_query_narrows_to_auth_telemetry_without_source_ip() -> None:
    client = FakeElasticsearchClient()
    repo = make_repo(client=client)

    repo.get_auth_and_account_events(
        host="fs-srv-01", start_time=START_TIME, end_time=END_TIME
    )
    narrowed = json.dumps(client.calls[0]["query"]["query"]["bool"]["filter"])
    assert "authentication" in narrowed
    assert "ssh.service" in narrowed
    assert "USER_AUTH" in narrowed
    assert "USER_CHAUTHTOK" in narrowed

    repo.get_auth_and_account_events(
        source_ip="100.109.153.126",
        start_time=START_TIME,
        end_time=END_TIME,
    )
    with_ip = json.dumps(client.calls[1]["query"]["query"]["bool"]["filter"])
    assert "100.109.153.126" in with_ip
    assert "authentication" not in with_ip


def test_indices_initialisation_from_argument_and_env(monkeypatch) -> None:
    client = FakeElasticsearchClient()

    repo = make_repo(client=client, indices=["logs-a", "logs-b"])
    repo.get_auth_and_account_events(start_time=START_TIME, end_time=END_TIME)
    assert client.calls[0]["indices"] == ["logs-a", "logs-b"]

    monkeypatch.setenv("ES_OS_INDICES", "logs-debian-default")
    env_client = FakeElasticsearchClient(default_indices=["ignored-index"])
    env_repo = make_repo(client=env_client, indices=None)
    env_repo.get_auth_and_account_events(
        start_time=START_TIME, end_time=END_TIME
    )
    assert env_client.calls[0]["indices"] == ["logs-debian-default"]


# ---------------------------------------------------------------------------
# SSH journald logs
# ---------------------------------------------------------------------------


def test_ssh_accepted_password_normalization() -> None:
    repo = make_repo([ssh_hit()])

    events = repo.get_auth_and_account_events(
        username="web-server",
        host="FS-SRV-01",
        start_time=START_TIME,
        end_time=END_TIME,
    )

    assert len(events) == 1
    event = events[0]
    assert event["event_id"] == "evt-ssh-4349"
    assert event["event_type"] == "accepted_password"
    assert event["username"] == "web-server"
    assert event["source_ip"] == "100.109.153.126"
    assert event["host"] == "fs-srv-01"
    assert event["pid"] == 4349
    assert event["session_id"] == "sshd-4349"
    assert event["process_name"] == "sshd-session"
    assert set(event) == set(es_module.OS_EVENT_FIELDS)


def test_flattened_dotted_source_is_supported() -> None:
    hit = {
        "_id": "evt-flat",
        "_index": "logs-debian-default",
        "_source": {
            "@timestamp": "2026-12-13T10:00:02Z",
            "host.name": "fs-srv-01",
            "host.hostname": "FS-SRV-01",
            "log_source": "ssh",
            "source.ip": "100.109.153.126",
            "user.name": "web-server",
            "process.pid": "4349",
            "log.syslog.appname": "sshd-session",
            "message": (
                "Accepted password for web-server from 100.109.153.126 "
                "port 61211 ssh2"
            ),
        },
    }

    event = make_repo()._normalize_es_hit(hit)

    assert event is not None
    assert event["host"] == "fs-srv-01"
    assert event["pid"] == 4349
    assert event["session_id"] == "sshd-4349"
    assert event["event_type"] == "accepted_password"


# ---------------------------------------------------------------------------
# Auditd logs (no log_source, case-different host, string fields)
# ---------------------------------------------------------------------------


def test_auditd_string_fields_are_cast_for_real_events() -> None:
    event = make_repo()._normalize_es_hit(audit_hit("USER_CMD"))

    assert event is not None
    assert event["event_type"] == "sudo_command"
    assert event["host"] == "fs-srv-01"
    assert event["pid"] == 4349
    assert event["ppid"] == 1
    assert event["uid"] == 1000
    assert event["euid"] == 0
    assert event["session_id"] == "12"
    assert event["username"] == "web-server"


def test_routine_cron_audit_noise_is_not_persistence() -> None:
    repo = make_repo()

    cred_disp = audit_hit("CRED_DISP", comm="cron", exe="/usr/sbin/cron")
    cred_acq = audit_hit("CRED_ACQ", comm="cron", exe="/usr/sbin/cron")
    syscall = audit_hit(
        "SYSCALL", comm="cron", exe="/usr/sbin/cron", ses=None
    )

    assert repo._normalize_es_hit(cred_disp) is None
    assert repo._normalize_es_hit(cred_acq) is None
    assert repo._normalize_es_hit(syscall) is None

    # And a file-persistence query must not surface them as cron_persistence.
    repo = make_repo([cred_disp, cred_acq, syscall])
    events = repo.get_file_persistence_and_evasion_events(
        host="fs-srv-01", start_time=START_TIME, end_time=END_TIME
    )
    assert all(e["event_type"] != "cron_persistence" for e in events)


def test_auditd_path_write_to_cron_is_persistence() -> None:
    event = make_repo()._normalize_es_hit(
        audit_hit(
            "PATH",
            op="create",
            comm="vim",
            exe="/usr/bin/vim",
            name="/etc/cron.d/backdoor",
        )
    )

    assert event is not None
    assert event["event_type"] == "cron_persistence"
    assert event["target_path"] == "/etc/cron.d/backdoor"


def test_shadow_access_is_credential_access_not_discovery() -> None:
    assert (
        es_module._classify_process("cat", "cat /etc/shadow")
        == "credential_access"
    )
    assert (
        es_module._classify_process("cat", "cat /etc/gshadow")
        == "credential_access"
    )
    assert (
        es_module._classify_process("cat", "cat /etc/passwd")
        == "discovery_command"
    )


def test_auditd_prefers_cmd_over_exe_for_command_line() -> None:
    hit = audit_hit("EXECVE", comm="cat", exe="/bin/cat")
    hit["_source"]["auditd"]["log"]["cmd"] = "cat /etc/shadow"

    event = make_repo()._normalize_es_hit(hit)

    assert event is not None
    assert event["command_line"] == "cat /etc/shadow"
    assert event["event_type"] == "credential_access"


def test_auditd_setuid_exec_and_privilege_change() -> None:
    repo = make_repo()

    suid = repo._normalize_es_hit(
        audit_hit(
            "EXECVE",
            uid="1000",
            euid="0",
            comm="passwd",
            exe="/usr/bin/passwd",
        )
    )
    assert suid is not None
    assert suid["event_type"] == "suid_exec"

    escalated = repo._normalize_es_hit(
        audit_hit(
            "NETFILTER_CFG",
            uid="1000",
            euid="0",
            comm="iptables",
            exe="/usr/sbin/iptables",
        )
    )
    assert escalated is not None
    assert escalated["event_type"] == "privilege_change"


# ---------------------------------------------------------------------------
# Linux-Sysmon logs
# ---------------------------------------------------------------------------


def test_sysmon_xml_pid_wins_over_daemon_pid() -> None:
    repo = make_repo([sysmon_hit()])

    events = repo.get_process_lineage_events(
        host="fs-srv-01", start_time=START_TIME, end_time=END_TIME
    )

    assert len(events) == 1
    event = events[0]
    assert event["pid"] == 5001
    assert event["ppid"] == 1414
    assert event["pid"] != 1412
    assert event["process_name"] == "curl"
    assert event["command_line"] == "curl http://10.0.0.5/x.sh"
    assert event["username"] == "root"
    assert event["session_id"] == "7"
    assert event["source_ip"] == "10.0.0.9"
    assert event["dest_ip"] == "10.0.0.5"
    assert event["dest_port"] == 22
    assert event["event_type"] in {"process_start", "process_exec"}


def test_sysmon_file_events_route_through_path_classification() -> None:
    repo = make_repo()

    cron = repo._normalize_es_hit(
        sysmon_file_hit(11, target_filename="/etc/cron.d/backdoor")
    )
    assert cron is not None
    assert cron["event_type"] == "cron_persistence"

    tamper = repo._normalize_es_hit(
        sysmon_file_hit(11, target_filename="/var/log/auth.log")
    )
    assert tamper is not None
    assert tamper["event_type"] == "log_tampering"

    deleted = repo._normalize_es_hit(
        sysmon_file_hit(23, target_filename="/tmp/dropper.sh")
    )
    assert deleted is not None
    assert deleted["event_type"] == "file_delete"

    plain = repo._normalize_es_hit(sysmon_file_hit(11))
    assert plain is not None
    assert plain["event_type"] == "file_write"


# ---------------------------------------------------------------------------
# Post-login correlation
# ---------------------------------------------------------------------------


def test_post_login_correlation_does_not_filter_source_ip() -> None:
    sudo = audit_hit("USER_CMD", pid="600", ppid="4349", ses="12")
    client = FakeElasticsearchClient([ssh_hit(), sudo])
    repo = make_repo(client=client)

    events = repo.get_post_login_and_privesc_events(
        username="web-server",
        host="FS-SRV-01",
        start_time=START_TIME,
        end_time=END_TIME,
    )

    assert any(e["event_type"] == "sudo_command" for e in events)

    query = client.calls[0]["query"]
    assert "source.ip" not in filter_blob(query)
    # The projection may still request the field, but no filter may use it.
    assert query["_source"] == es_module.ES_OS_SOURCE_FIELDS


def test_service_spawned_privesc_fallback() -> None:
    nginx = audit_hit(
        "EXECVE",
        pid="200",
        ppid="1",
        uid="33",
        euid="33",
        ses=None,
        comm="nginx",
        exe="/usr/sbin/nginx",
        acct="www-data",
    )
    sudo = audit_hit(
        "USER_CMD",
        pid="500",
        ppid="200",
        uid="33",
        euid="0",
        ses=None,
        comm="sudo",
        exe="/usr/bin/sudo",
        acct="www-data",
    )
    repo = make_repo([nginx, sudo])

    events = repo.get_post_login_and_privesc_events(
        username="www-data",
        host="fs-srv-01",
        start_time=START_TIME,
        end_time=END_TIME,
    )

    assert any(e["event_type"] == "sudo_command" for e in events)


# ---------------------------------------------------------------------------
# Default repository selection
# ---------------------------------------------------------------------------


class DummyElasticRepository:
    instances: list["DummyElasticRepository"] = []

    def __init__(self) -> None:
        DummyElasticRepository.instances.append(self)


def test_build_default_uses_mock_when_backend_is_mock(monkeypatch) -> None:
    monkeypatch.setenv("OS_LOG_BACKEND", "mock")

    repo = agent_module.build_default_os_repository()

    assert isinstance(repo, MockOSLogRepository)
    assert repo._logs == list(MOCK_OS_LOGS)


def test_build_default_uses_elasticsearch_when_explicit(monkeypatch) -> None:
    DummyElasticRepository.instances = []
    monkeypatch.setattr(
        agent_module, "ElasticsearchOSLogRepository", DummyElasticRepository
    )
    monkeypatch.setattr(agent_module, "_DEFAULT_OS_REPOSITORY", None)
    monkeypatch.setenv("OS_LOG_BACKEND", "elasticsearch")

    first = agent_module.build_default_os_repository()
    second = agent_module.build_default_os_repository()

    assert first is second
    assert len(DummyElasticRepository.instances) == 1


def test_build_default_uses_elasticsearch_when_configured(monkeypatch) -> None:
    DummyElasticRepository.instances = []
    monkeypatch.setattr(
        agent_module, "ElasticsearchOSLogRepository", DummyElasticRepository
    )
    monkeypatch.setattr(agent_module, "_DEFAULT_OS_REPOSITORY", None)
    monkeypatch.delenv("OS_LOG_BACKEND", raising=False)
    monkeypatch.setenv("ES_URL", "https://example.invalid:9200")
    monkeypatch.setenv("ES_READONLY_API_KEY", "key")

    repo = agent_module.build_default_os_repository()

    assert isinstance(repo, DummyElasticRepository)


def test_build_default_falls_back_to_mock(monkeypatch) -> None:
    monkeypatch.delenv("OS_LOG_BACKEND", raising=False)
    monkeypatch.delenv("ES_URL", raising=False)
    monkeypatch.delenv("ES_READONLY_API_KEY", raising=False)
    monkeypatch.setattr(agent_module, "_DEFAULT_OS_REPOSITORY", None)

    repo = agent_module.build_default_os_repository()

    assert isinstance(repo, MockOSLogRepository)