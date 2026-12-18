# AI Investigation Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Pipeline:** `ARQ Worker` → `LangGraph Orchestrator` → `Web / Network / OS Agents` → `Correlator Agent`

---

## 1. Observed Investigation Quality (`INV-8710e28df8` → `INC-0002`)
* **Alert Context & Retrieval:** Correctly ingested `cst-fd527a1bb47d251b6dd7abc4` (`n_04_horizontal`, `10.223.12.212` → `fs-srv-01`).
* **Evidence-Backed Reasoning:** Identified UDP/41641 across 3 internal IPs (`192.168.100.130`, `192.168.220.137`, `192.168.100.129`) over `0.11s` with Zeek states `S0`/`SF`, and recognized UDP/41641 as IANA WireGuard/Tailscale overlay traffic.
* **Restraint Against Unsupported Claims:**
  * Did **NOT** claim confirmed exploitation, root access, or lateral movement.
  * Network Agent (`confidence: 0.58`) explicitly stated the pattern *"does not establish scanning or malicious intent"*.
  * OS Agent returned `inconclusive` (`confidence: 0.0`) when Linux host telemetry was absent in the window.
  * Web Agent was appropriately skipped.

---

## 2. Gaps Identified
* **Simulation Awareness:** Because `labels.simulation` is not propagated through `AlertSchema` into investigation state, AI agents cannot automatically tag simulated vs live alerts unless `labels.simulation` appears inside `evidence` payloads.
* **Sequential Throughput:** `ARQ_MAX_JOBS=1` limits concurrent AI investigations to 1 at a time (~40–90s per alert).
