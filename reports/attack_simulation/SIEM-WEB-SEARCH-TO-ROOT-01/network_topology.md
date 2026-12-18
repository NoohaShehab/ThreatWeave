# Network Topology — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Generated (UTC):** `2026-12-18T00:42:00Z`  
**Evidence Basis:** Interface enumeration (`ip -br addr`, `Get-NetIPAddress`), ICMP reachability from `kali`, and TCP checks from `DESKTOP-8UDV0N9`.

---

## 1. Network Segments

1. **LAN / Bridged Lab Segment (`192.168.100.0/24`):**
   * `192.168.100.3` — `DESKTOP-8UDV0N9` (Windows SIEM host, Wi-Fi)
   * `192.168.100.128` — `kali` (`eth0`, Attacker Machine)
   * `192.168.100.129` — `FS-SRV-01` (`ens33`, Linux Server 2)
   * `192.168.100.130` — `web-server` (`ens33`, Linux Server 1)
2. **Secondary VM Segment (`192.168.220.0/24`):**
   * `192.168.220.138` — `kali` (`eth1`)
   * `192.168.220.137` — `FS-SRV-01` (`ens37`)
   * `192.168.220.136` — `web-server` (`ens37`)
3. **Tailscale Overlay (`100.64.0.0/10`):**
   * `100.109.153.126` — `DESKTOP-8UDV0N9` (Elasticsearch/Kibana host)
   * `100.90.215.105` — `web-server` (`tailscale0`)
   * `100.73.235.62` — `FS-SRV-01` (`tailscale0`)
   * `100.123.184.55` — Live ThreatWeave Backend (`:8080`) & Frontend (`:5173`)
   * `100.119.107.99` — Stale/unreachable IP in `.env` `SIEM_ALERT_INGEST_URL`

---

## 2. Topology & Data Flow Diagram

```mermaid
flowchart LR
    ATK["Attacker: kali<br/>192.168.100.128"] -->|"HTTP :80 / SSH :22"| WEB["Linux Server 1: web-server<br/>192.168.100.130 / 100.90.215.105<br/>Apache+DVWA, Auditd, Zeek, Sysmon, Filebeat"]
    WEB <-->|"SSH / Cross-Host"| FS["Linux Server 2: FS-SRV-01<br/>192.168.100.129 / 100.73.235.62<br/>SSHD, Auditd, Zeek, Sysmon, Filebeat"]
    WEB -->|"Filebeat -> ES :9200"| SIEM["Windows SIEM: DESKTOP-8UDV0N9<br/>100.109.153.126<br/>ES 9.5.7 + Kibana 9.5.7"]
    FS -->|"Filebeat -> ES :9200"| SIEM
    SIEM -->|"alert_forwarder.py (PID 25300)<br/>CURRENTLY BROKEN: -> 100.119.107.99:8080"| STALE["Unreachable IP<br/>100.119.107.99:8080"]
    SIEM -.->|"Intended / Previous Target (2026-12-16)"| APP["ThreatWeave Backend & UI<br/>100.123.184.55:8080 / :5173"]
```

---

## 3. Reachability Matrix (Observed)

| Source | Destination | Result |
|---|---|---|
| `DESKTOP-8UDV0N9` | `192.168.100.128:22` (`kali`) | Reachable (`SSH` OK) |
| `DESKTOP-8UDV0N9` | `100.90.215.105:22` (`web-server`) | Reachable (`SSH` OK) |
| `DESKTOP-8UDV0N9` | `100.73.235.62:22` (`FS-SRV-01`) | Reachable (`SSH` OK) |
| `DESKTOP-8UDV0N9` | `100.123.184.55:8080` & `:5173` | Reachable (`HTTP 200` `/health`) |
| `DESKTOP-8UDV0N9` | `100.119.107.99:8080` | **Timeout / Unreachable** |
| `kali` | `100.90.215.105` (`web-server`) | Reachable (`ICMP` OK) |
| `kali` | `100.73.235.62` (`FS-SRV-01`) | Reachable (`ICMP` OK) |
| `kali` | `100.109.153.126` (`DESKTOP-8UDV0N9`) | Reachable (`ICMP` OK) |

*Note:* Both `web-server` and `FS-SRV-01` share the `192.168.100.0/24` bridged LAN, so Zeek sensors on both hosts observe broadcast/multicast and DNS traffic on the segment (documented in `rules/docs/validation/known-limitations.md`).
