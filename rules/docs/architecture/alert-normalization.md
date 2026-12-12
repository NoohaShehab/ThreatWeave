# Alert Normalization and Schema Contract

The Alert Normalizer bridges Kibana Security Detection Engine alerts in `.alerts-security.alerts-default` with the Backend API contract without modifying the Backend schema or endpoints.

---

## 1. Backend `AlertSchema` Contract

Defined in [normalizer/schema.py](../../normalizer/schema.py) as an exact mirror of `backend/app/schemas/alerts.py`:

```python
from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field, IPvAnyAddress

class Source(BaseModel):
    ip: IPvAnyAddress

class Target(BaseModel):
    ip: IPvAnyAddress | None = None
    asset: str | None = None

class AlertSchema(BaseModel):
    alert_id: str
    rule_id: str
    rule_type: str
    alert_type: str
    severity: str
    timestamp: datetime
    source: Source
    target: Target
    evidence: list[Any] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
```

---

## 2. Normalization Rules & Field Mapping

Implemented in [normalizer/normalizer.py](../../normalizer/normalizer.py):

| `AlertSchema` Field | Behavior |
|---|---|
| `alert_id` | Deterministic SHA-256 digest (`sig-<24hex>` for Sigma, `cst-<24hex>` for Custom) computed from `rule_type \| rule_id \| data_stream \| source_ip \| YYYY-MM-DDTHH:MM \| sorted(refs)` for deduplication. |
| `rule_id` | Original Sigma UUID (e.g., `5513deaf-f49a-46c2-a6c8-3f111b5cb453`) for Sigma detections; stable catalog ID (e.g., `N-01-debian`, `W-04`) for custom detections. |
| `rule_type` | `"sigma"` for Sigma-derived alerts (even though Kibana displays `Custom Query Rule`); `"custom"` for custom rules. |
| `alert_type` | Normalized lowercase identifier (e.g., `sig_w_01`, `n_01_debian`), or `ssrf_classification` (`confirmed_ssrf_correlated` / `unconfirmed_ssrf_attempt`) for `W-04`. |
| `severity` | Normalized via `SEVERITY_MAP`: `informational`/`info` → `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`. |
| `timestamp` | Parsed and normalized to UTC (`datetime` with `timezone.utc`). |
| `source.ip` | Mandatory `IPvAnyAddress`. Extracted in order from `source.ip`, `auditd.log.addr`, `correlated_source_ip`, or `SSH_IP_RE` regex (`from <ip> port <port>` in `message`) for event rules; or from `src_ip` / `source.ip` on ES\|QL aggregate rules. |
| `target.ip` | Extracted from `destination.ip`, `auditd.log.laddr`, `dst_ip`, or resolved from `ASSET_IP_INVENTORY` (`fs-srv-01` → `100.73.235.62`, `web-server` → `100.90.215.105`). |
| `target.asset` | Resolved from `host.name` or `observer.name`. |
| `evidence` | Up to 10 compact references containing `data_stream`, `index`, `doc_id`, `timestamp`, plus optional `event_dataset`, `log_source`, `zeek_uid` (`zeek.session_id`), `modsecurity_tx_id`, truncated `url_original` (200 chars), and `http_method`. Raw request bodies/secrets are omitted. |
| `details` | Preserves `rule_title`, `description`, `tags`, extracted `mitre_techniques`, `data_stream`, `matched_fields` / aggregation metrics (`distinct_ports`, `http_ssrf_hits`, `outbound_zeek_hits`, `ssrf_classification`, etc.). |

---

## 3. Mandatory `source.ip` Guardrail & Quarantine

`Source.ip` is strictly required by `AlertSchema`. The normalizer **never** fabricates placeholder IPs (such as `0.0.0.0` or `127.0.0.1`).

```mermaid
flowchart LR
    A[Kibana Alert Document] --> B{Valid IPv4/IPv6<br/>source.ip extracted?}
    B -- Yes --> C[Construct AlertSchema<br/>Validate with Pydantic]
    C --> D[Normalized Alert Output]
    B -- No --> E[Raise MissingSourceIPError]
    E --> F[Quarantine Record<br/>rule_id, alert_id, reason]
```

- When `_valid_ip()` returns `None` (rejecting empty values, `"-"`, `"?"`, `"unknown"`, or invalid strings), `normalize_event_detection()` and `normalize_aggregate_detection()` raise `MissingSourceIPError`.
- [audit_all_55_results.py](../../scripts/audit_all_55_results.py) catches `MissingSourceIPError` and records the alert in `quarantined_alerts` for review.
- **Why 12 historical alerts were quarantined in Phase 5:** Before Phase 5 ES\|QL aliasing (`EVAL src_ip = source.ip.keyword`), Kibana's `siem.esqlRule` dropped `.keyword`-suffixed `source.ip.keyword` fields when writing `.alerts-security.alerts-default`, and the pre-hardening `W-04` grouped only by `host.name`. After applying `EVAL src_ip = source.ip.keyword` and `MAX(req_src_ip)`, **0 new alerts** were quarantined in Phase 5 or Phase 6.

---

## 4. Unit Test Coverage

Verified in [normalizer/test_normalizer.py](../../normalizer/test_normalizer.py) (`4/4` tests passing):
- `test_sigma_web_sqli_real_evidence_no_secret_body_dump` — verifies `rule_type="sigma"`, Sigma UUID preservation, `modsecurity_tx_id`, and exclusion of sensitive POST body strings.
- `test_custom_network_port_scan` — verifies `rule_type="custom"`, metric preservation, and `AlertSchema` compliance.
- `test_ssh_message_ip_extraction` — verifies regex extraction of `source.ip` from raw `sshd` `message`.
- `test_missing_source_ip_never_fabricated` — verifies `MissingSourceIPError` is raised when no genuine IP exists.
