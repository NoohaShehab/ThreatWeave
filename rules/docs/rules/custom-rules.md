# Custom Rules Overview (27 Targets / 21 Use Cases)

Custom detection rules cover behavioral, threshold-based, correlation, and ModSecurity request-body detections that cannot be expressed as single-event upstream Sigma rules. They are defined in `scripts/prepare_custom_rules.py` and exported to `rules/custom/{network,web,host}/*.json`.

---

## 1. Use-Case to Target Mapping

| Domain | Use Cases | Targets | Kibana Rule Types |
|---|---|---|---|
| Network (`rules/custom/network/`) | `N-01`–`N-05` (5) | 9 (`N-01..03, N-05` split per DS + `N-04-horizontal`) | 9 `ES|QL Rule` |
| Web (`rules/custom/web/`) | `W-01`–`W-07` (7) | 7 (`W-01`..`W-07`) | 4 `Custom Query Rule` + 3 `ES|QL Rule` |
| Host (`rules/custom/host/`) | `H-01`–`H-09` (9) | 11 (`H-01..02` split per DS + `H-03`..`H-09`) | 4 `ES|QL Rule` + 7 `Custom Query Rule` |
| **Total** | **21** | **27** | **16 `ES|QL Rule` + 11 `Custom Query Rule`** |

---

## 2. Key Engineering Patterns

1. **Data-Stream-Specific ES\|QL Queries:** `N-01..03`, `N-05`, `H-01`, and `H-02` are split into `-debian` and `-webserver` variants so each query uses exact Data Stream field types (`source.ip` vs `source.ip.keyword`, `CIDR_MATCH()` vs `LIKE` on `logs-webserver-default`).
2. **ES\|QL `src_ip` Aliasing:** In Kibana 9.5.7, `siem.esqlRule` drops `.keyword`-suffixed grouping fields (such as `source.ip.keyword`) when writing to `.alerts-security.alerts-default`. Phase 5 introduced `EVAL src_ip = source.ip.keyword` (and `MAX(req_src_ip)` in `W-04`) so `source.ip` is preserved for Pydantic `AlertSchema` normalization.
3. **Observer Scoping (`N-04-horizontal`):** Because both Debian VMs sit on a shared bridged network segment, `N-04-horizontal` scopes explicitly to `observer.name == "fs-srv-01"` to prevent VMware promiscuous-mode double-counting.
4. **DVWA-Accurate Thresholds (`W-06`):** DVWA returns HTTP `302` for both failed and valid logins on `/dvwa/login.php`; `W-06` therefore counts `>=5` `POST` attempts per `src_ip` within `6m` rather than filtering on HTTP `200`/`401`/`403`.
5. **Artifact Sync Note:** `catalog/detection_catalog.json` retains the pre-Phase-5 `query`/`description` strings on `N-01..03-webserver`, `W-04`, `W-06`, and `W-07` from initial catalog generation; the authoritative live-deployed queries are in `rules/custom/*/*.json` and documented in [network-rules.md](network-rules.md) and [web-rules.md](web-rules.md).
