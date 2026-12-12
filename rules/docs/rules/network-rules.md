# Network Detection Rules (21 Targets)

This page documents all **21 deployed Network Detection targets**: **12 Sigma-derived Zeek DNS targets** (`SIG-N-01`–`SIG-N-06` across both servers) and **9 Custom Zeek connection targets** (`N-01`–`N-05`).

---

## Part A: Sigma DNS Rules (`SIG-N-01` – `SIG-N-06`, 12 Targets)

### 1. `SIG-N-01` — DNS Query to External Service Interaction Domains

- **Original Sigma UUID:** `aff715fa-4dd5-497a-8db3-910bea555566` (`rules/sigma/upstream/net_dns_external_service_interaction_domains.yml`)
- **Rule Type / Kibana Type:** `Sigma` (`rule_type="sigma"`) / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `high` / `73` / `T1190`, `T1595`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-01-fs-srv-01-aff715fa` | `0856de3d-4817-46a5-82b3-06a2cbebb473` | `logs-debian-default` | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `web-server` | `sig-n-01-web-server-aff715fa` | `bcad5da8-650a-4d7e-ab88-4c35ba281edd` | `logs-webserver-default` | Live Positive Validated | 32 | Pydantic PASS (32/32) |

**Technical Explanation:**
1. **Behavior Detected:** Out-of-band application security testing (OAST) and blind callback DNS lookups (e.g., `*.oastify.com`, `*.interact.sh`, `*.burpcollaborator.net`, `*.canarytokens.com`, `*.dnslog.cn`).
2. **Telemetry:** Zeek `zeek.dns` logs (`event.dataset` / `event.dataset.keyword`, `dns.question.name`).
3. **Query Logic:** Matches `event.dataset:zeek.dns` with suffix wildcards on `dns.question.name`, excluding benign `*polling.oastify.com*`.
4. **Alert Condition:** Any matching DNS query within the 6m look-back window.
5. **Limitations:** Detects only DNS lookups visible on monitored Zeek interfaces; shared bridged NICs observe traffic sent to either VM.
6. **Evidence:** Controlled `nslookup probe-test.oastify.com` produced 32 alerts on each Data Stream (`0` FPs on `example.com`).

<details>
<summary>Compiled Queries (`sig-n-01-fs-srv-01-aff715fa` & `sig-n-01-web-server-aff715fa`)</summary>

```lucene
# logs-debian-default
event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (((dns.question.name:(*.burpcollaborator.net OR *.canarytokens.com OR *.ceye.io OR *.ddns.1443.eu.org OR *.ddns.bypass.eu.org OR *.ddns.xn\-\-gg8h.eu.org OR *.digimg.store OR *.dns.su18.org OR *.dnshook.site OR *.dnslog.cn OR *.dnslog.ink OR *.gobygo.net OR *.instances.httpworkbench.com OR *.interact.sh OR *.log.dnslog.pp.ua OR *.log.dnslog.qzz.io OR *.log.dnslogs.dpdns.org OR *.log.javaweb.org OR *.log.nat.cloudns.ph OR *.oast.fun OR *.oast.live OR *.oast.me OR *.oast.online OR *.oast.pro OR *.oast.site OR *.oastify.com OR *.p8.lol OR *.requestbin.net OR *.requestrepo.com)) OR dns.question.name:requestrepo.com) AND (NOT dns.question.name:*polling.oastify.com*)))

# logs-webserver-default
event.dataset.keyword:zeek.dns AND (event.dataset.keyword:zeek.dns AND (event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (((dns.question.name:(*.burpcollaborator.net OR *.canarytokens.com OR *.ceye.io OR *.ddns.1443.eu.org OR *.ddns.bypass.eu.org OR *.ddns.xn\-\-gg8h.eu.org OR *.digimg.store OR *.dns.su18.org OR *.dnshook.site OR *.dnslog.cn OR *.dnslog.ink OR *.gobygo.net OR *.instances.httpworkbench.com OR *.interact.sh OR *.log.dnslog.pp.ua OR *.log.dnslog.qzz.io OR *.log.dnslogs.dpdns.org OR *.log.javaweb.org OR *.log.nat.cloudns.ph OR *.oast.fun OR *.oast.live OR *.oast.me OR *.oast.online OR *.oast.pro OR *.oast.site OR *.oastify.com OR *.p8.lol OR *.requestbin.net OR *.requestrepo.com)) OR dns.question.name:requestrepo.com) AND (NOT dns.question.name:*polling.oastify.com*)))))
```

</details>

---

### 2. `SIG-N-02` — DNS Events Related To Mining Pools

- **Original Sigma UUID:** `bf74135c-18e8-4a72-a926-0e4f47888c19` (`rules/sigma/upstream/zeek_dns_mining_pools.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `low` / `21` / `T1569`, `T1496`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-02-fs-srv-01-bf74135c` | `768e3d14-3690-4054-a178-639aa79b71c1` | `logs-debian-default` | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `web-server` | `sig-n-02-web-server-bf74135c` | `83904089-c7ed-4f08-9e81-0eb5a6b19ef8` | `logs-webserver-default` | Live Positive Validated | 32 | Pydantic PASS (32/32) |

**Technical Explanation:**
1. **Behavior:** Cryptojacking / mining pool DNS resolution (e.g., `*supportxmr.com`, `*nanopool.org`, `*minexmr.com`).
2. **Telemetry:** `zeek.dns` (`dns.question.name`, `dns.resolved_ip`, `zeek.dns.rejected`).
3. **Query Logic:** Matches known mining-pool suffixes while excluding sinkholed (`127.0.0.1`, `0.0.0.0`) or rejected queries.
4. **Alert Condition:** Non-sinkholed, non-rejected DNS query matching the mining pool list.
5. **Limitations:** Relies on static domain list; encrypted DoH traffic bypasses Zeek DNS inspection.
6. **Evidence:** Controlled `nslookup pool.supportxmr.com` generated 32 alerts per host (`0` FPs on `example.com`).

<details>
<summary>Compiled Queries (`sig-n-02-fs-srv-01-bf74135c` & `sig-n-02-web-server-bf74135c`)</summary>

```lucene
# logs-debian-default
event.dataset:zeek.dns AND (event.dataset:zeek.dns AND ((dns.question.name:(*monerohash.com OR *do\-dear.com OR *xmrminerpro.com OR *secumine.net OR *xmrpool.com OR *minexmr.org OR *hashanywhere.com OR *xmrget.com OR *mininglottery.eu OR *minergate.com OR *moriaxmr.com OR *multipooler.com OR *moneropools.com OR *xmrpool.eu OR *coolmining.club OR *supportxmr.com OR *minexmr.com OR *hashvault.pro OR *xmrpool.net OR *crypto\-pool.fr OR *xmr.pt OR *miner.rocks OR *walpool.com OR *herominers.com OR *gntl.co.uk OR *semipool.com OR *coinfoundry.org OR *cryptoknight.cc OR *fairhash.org OR *baikalmine.com OR *tubepool.xyz OR *fairpool.xyz OR *asiapool.io OR *coinpoolit.webhop.me OR *nanopool.org OR *moneropool.com OR *miner.center OR *prohash.net OR *poolto.be OR *cryptoescrow.eu OR *monerominers.net OR *cryptonotepool.org OR *extrmepool.org OR *webcoin.me OR *kippo.eu OR *hashinvest.ws OR *monero.farm OR *linux\-repository\-updates.com OR *1gh.com OR *dwarfpool.com OR *hash\-to\-coins.com OR *pool\-proxy.com OR *hashfor.cash OR *fairpool.cloud OR *litecoinpool.org OR *mineshaft.ml OR *abcxyz.stream OR *moneropool.ru OR *cryptonotepool.org.uk OR *extremepool.org OR *extremehash.com OR *hashinvest.net OR *unipool.pro OR *crypto\-pools.org OR *monero.net OR *backup\-pool.com OR *mooo.com OR *freeyy.me OR *cryptonight.net OR *shscrypto.net)) AND (NOT ((dns.resolved_ip:(127.0.0.1 OR 0.0.0.0)) OR zeek.dns.rejected:true))))

# logs-webserver-default
event.dataset.keyword:zeek.dns AND (event.dataset.keyword:zeek.dns AND (event.dataset:zeek.dns AND (event.dataset:zeek.dns AND ((dns.question.name:(*monerohash.com OR *do\-dear.com OR *xmrminerpro.com OR *secumine.net OR *xmrpool.com OR *minexmr.org OR *hashanywhere.com OR *xmrget.com OR *mininglottery.eu OR *minergate.com OR *moriaxmr.com OR *multipooler.com OR *moneropools.com OR *xmrpool.eu OR *coolmining.club OR *supportxmr.com OR *minexmr.com OR *hashvault.pro OR *xmrpool.net OR *crypto\-pool.fr OR *xmr.pt OR *miner.rocks OR *walpool.com OR *herominers.com OR *gntl.co.uk OR *semipool.com OR *coinfoundry.org OR *cryptoknight.cc OR *fairhash.org OR *baikalmine.com OR *tubepool.xyz OR *fairpool.xyz OR *asiapool.io OR *coinpoolit.webhop.me OR *nanopool.org OR *moneropool.com OR *miner.center OR *prohash.net OR *poolto.be OR *cryptoescrow.eu OR *monerominers.net OR *cryptonotepool.org OR *extrmepool.org OR *webcoin.me OR *kippo.eu OR *hashinvest.ws OR *monero.farm OR *linux\-repository\-updates.com OR *1gh.com OR *dwarfpool.com OR *hash\-to\-coins.com OR *pool\-proxy.com OR *hashfor.cash OR *fairpool.cloud OR *litecoinpool.org OR *mineshaft.ml OR *abcxyz.stream OR *moneropool.ru OR *cryptonotepool.org.uk OR *extremepool.org OR *extremehash.com OR *hashinvest.net OR *unipool.pro OR *crypto\-pools.org OR *monero.net OR *backup\-pool.com OR *mooo.com OR *freeyy.me OR *cryptonight.net OR *shscrypto.net)) AND (NOT ((dns.resolved_ip:(127.0.0.1 OR 0.0.0.0)) OR zeek.dns.rejected:true))))))
```

</details>

---

### 3. `SIG-N-03` — DNS TOR Proxies

- **Original Sigma UUID:** `a8322756-015c-42e7-afb1-436e85ed3ff5` (`rules/sigma/upstream/zeek_dns_torproxy.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1048`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-03-fs-srv-01-a8322756` | `30405332-bab5-470f-b34f-af5f5641caf4` | `logs-debian-default` | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `web-server` | `sig-n-03-web-server-a8322756` | `176c0e68-0717-43f8-b38d-122e058fb873` | `logs-webserver-default` | Live Positive Validated | 33 | Pydantic PASS (33/33) |

**Technical Explanation:**
1. **Behavior:** DNS lookups to `.onion` or Tor2Web proxy domains (`*.onion`, `*.tor2web.*`, `*.hiddenservice.net`).
2. **Telemetry:** `zeek.dns` (`dns.question.name`).
3. **Query Logic:** Matches Tor proxy suffixes on `dns.question.name` within `zeek.dns`.
4. **Alert Condition:** Any DNS query resolving a Tor/Tor2Web suffix.
5. **Limitations:** Native Tor clients resolve `.onion` internally without public DNS; detects clearnet Tor2Web gateways or misconfigured resolvers.
6. **Evidence:** `nslookup exampletest.onion` produced 32 alerts on `fs-srv-01` and 33 on `web-server`.

<details>
<summary>Compiled Queries (`sig-n-03-fs-srv-01-a8322756` & `sig-n-03-web-server-a8322756`)</summary>

```lucene
# logs-debian-default
event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (dns.question.name:(*.hiddenservice.net OR *.onion.ca OR *.onion.cab OR *.onion.casa OR *.onion.city OR *.onion.direct OR *.onion.dog OR *.onion.glass OR *.onion.gq OR *.onion.guide OR *.onion.in.net OR *.onion.ink OR *.onion.it OR *.onion.link OR *.onion.lt OR *.onion.lu OR *.onion.ly OR *.onion.mn OR *.onion.network OR *.onion.nu OR *.onion.pet OR *.onion.plus OR *.onion.pt OR *.onion.pw OR *.onion.rip OR *.onion.sh OR *.onion.si OR *.onion.to OR *.onion.top OR *.onion.ws OR *.onion OR *.s1.tor\-gateways.de OR *.s2.tor\-gateways.de OR *.s3.tor\-gateways.de OR *.s4.tor\-gateways.de OR *.s5.tor\-gateways.de OR *.t2w.pw OR *.tor2web.ae.org OR *.tor2web.blutmagie.de OR *.tor2web.com OR *.tor2web.fi OR *.tor2web.io OR *.tor2web.org OR *.tor2web.xyz OR *.torlink.co)))

# logs-webserver-default
event.dataset.keyword:zeek.dns AND (event.dataset.keyword:zeek.dns AND (event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (dns.question.name:(*.hiddenservice.net OR *.onion.ca OR *.onion.cab OR *.onion.casa OR *.onion.city OR *.onion.direct OR *.onion.dog OR *.onion.glass OR *.onion.gq OR *.onion.guide OR *.onion.in.net OR *.onion.ink OR *.onion.it OR *.onion.link OR *.onion.lt OR *.onion.lu OR *.onion.ly OR *.onion.mn OR *.onion.network OR *.onion.nu OR *.onion.pet OR *.onion.plus OR *.onion.pt OR *.onion.pw OR *.onion.rip OR *.onion.sh OR *.onion.si OR *.onion.to OR *.onion.top OR *.onion.ws OR *.onion OR *.s1.tor\-gateways.de OR *.s2.tor\-gateways.de OR *.s3.tor\-gateways.de OR *.s4.tor\-gateways.de OR *.s5.tor\-gateways.de OR *.t2w.pw OR *.tor2web.ae.org OR *.tor2web.blutmagie.de OR *.tor2web.com OR *.tor2web.fi OR *.tor2web.io OR *.tor2web.org OR *.tor2web.xyz OR *.torlink.co)))))
```

</details>

---

### 4. `SIG-N-04` — DNS Query to Wildcard DNS Services - Network

- **Original Sigma UUID:** `139ddcb3-ba90-4407-b0b1-1838131ce8e7` (`rules/sigma/upstream/net_dns_wildcard_dns_service.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1071`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-04-fs-srv-01-139ddcb3` | `c84694c0-fe04-4014-95c6-47b0e5f1ef49` | `logs-debian-default` | Live Positive Validated | 40 | Pydantic PASS (40/40) |
| `web-server` | `sig-n-04-web-server-139ddcb3` | `662de5cc-db79-4720-b787-d64f94498d1a` | `logs-webserver-default` | Live Positive Validated | 28 | Pydantic PASS (28/28) |

**Technical Explanation:**
1. **Behavior:** Queries to IP-embedding wildcard DNS services (`*.nip.io`, `*.sslip.io`, `*.1u.ms`, `*.backname.io`, `*.traefik.me`, `*.xip.io`).
2. **Telemetry:** `zeek.dns` (`dns.question.name` / `dns.question.name.keyword`).
3. **Query Logic:** Matches wildcard DNS suffixes; `zeek_webserver.yml` maps `query` to `.keyword` on `logs-webserver-default` so leading-dot wildcards match `text`-mapped fields.
4. **Alert Condition:** Any DNS query ending in one of the 6 wildcard DNS suffixes.
5. **Limitations:** Legitimate local dev/Kubernetes setups using `nip.io`/`sslip.io` may trigger alerts.
6. **Evidence:** `nslookup 127.0.0.1.nip.io` generated 40 alerts on `fs-srv-01` and 28 on `web-server` after fixing `SigmaCollection` mutation isolation.

<details>
<summary>Compiled Queries (`sig-n-04-fs-srv-01-139ddcb3` & `sig-n-04-web-server-139ddcb3`)</summary>

```lucene
# logs-debian-default
event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (dns.question.name:(*.1u.ms OR *.backname.io OR *.nip.io OR *.sslip.io OR *.traefik.me OR *.xip.io)))

# logs-webserver-default
event.dataset.keyword:zeek.dns AND (event.dataset.keyword:zeek.dns AND (event.dataset:zeek.dns AND (event.dataset:zeek.dns AND (dns.question.name:(*.1u.ms OR *.backname.io OR *.nip.io OR *.sslip.io OR *.traefik.me OR *.xip.io)))))
```

</details>

---

### 5. `SIG-N-05` — Telegram Bot API Request

- **Original Sigma UUID:** `c64c5175-5189-431b-a55e-6d9882158251` (`rules/sigma/upstream/net_dns_susp_telegram_api.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1102`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-05-fs-srv-01-c64c5175` | `f490d2f3-3b29-4911-a096-1ef045722765` | `logs-debian-default` | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `web-server` | `sig-n-05-web-server-c64c5175` | `16ade36f-5a88-41aa-9009-bfc0b1e341c6` | `logs-webserver-default` | Live Positive Validated | 24 | Pydantic PASS (24/24) |

**Technical Explanation:**
1. **Behavior:** DNS lookups to `api.telegram.org`, commonly abused for bot-based C2 or data exfiltration.
2. **Telemetry:** `zeek.dns` (`dns.question.name`).
3. **Query Logic:** Exact match on `dns.question.name:api.telegram.org` scoped to `zeek.dns`.
4. **Alert Condition:** Any DNS query for `api.telegram.org`.
5. **Limitations:** Authorized Telegram integrations on monitored hosts would trigger this rule.
6. **Evidence:** `nslookup api.telegram.org` generated 24 alerts on each server (`0` FPs on `example.com`).

---

### 6. `SIG-N-06` — New Kind of Network (NKN) Detection

- **Original Sigma UUID:** `fa7703d6-0ee8-4949-889c-48c84bc15b6f` (`rules/sigma/upstream/zeek_dns_nkn.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `low` / `21` / `-`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `sig-n-06-fs-srv-01-fa7703d6` | `3761ee9e-3afe-4e62-a8c2-01343b0263da` | `logs-debian-default` | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `web-server` | `sig-n-06-web-server-fa7703d6` | `335fbb5d-3a4f-4cda-838e-9e1a6850bf90` | `logs-webserver-default` | Live Positive Validated | 24 | Pydantic PASS (24/24) |

**Technical Explanation:**
1. **Behavior:** DNS lookups to NKN blockchain seed nodes (`*seed*` and `*.nkn.org*`), used by decentralized P2P C2 channels.
2. **Telemetry:** `zeek.dns` (`dns.question.name`).
3. **Query Logic:** Requires both `*seed*` and `*.nkn.org*` in `dns.question.name`.
4. **Alert Condition:** Any matching NKN seed DNS query.
5. **Limitations:** Specific to NKN seed naming convention.
6. **Evidence:** `nslookup mainnet-seed-0001.nkn.org` generated 24 alerts per server.

---

## Part B: Custom Network Rules (`N-01` – `N-05`, 9 Targets)

### 7. `N-01` — TCP Vertical Port Scan (`N-01-debian`, `N-01-webserver`)

- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1046`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `N-01-debian` | `1e4efec8-c0dc-4c08-af7c-77d757f3779e` | `logs-debian-default` | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `web-server` | `N-01-webserver` | `3a9c0134-88ab-4433-a1f6-8eeb8ac5679d` | `logs-webserver-default` | Live Positive Validated | 8 | Pydantic PASS post-hardening (6/8; 2 pre-hardening quarantined) |

**Technical Explanation:**
1. **Behavior:** Single source probing `>=10` distinct TCP destination ports on one host within 6 minutes.
2. **Telemetry:** `zeek.connection` (`network.transport`, `zeek.connection.state`, `destination.port`, `source.ip`, `destination.ip`, `observer.name`).
3. **Query Logic:** Filters TCP connections in failed/unanswered states (`REJ`, `S0`, `RSTOS0`, `SH`), scopes by `observer.name`, aliases `src_ip = source.ip.keyword` on `web-server`, and aggregates `COUNT_DISTINCT(destination.port) >= 10`.
4. **Alert Condition:** `distinct_ports >= 10` per `(src_ip, dst_ip, observer)`.
5. **Limitations:** Pure `SF` scans against open ports are not counted here (covered by `N-05`).
6. **Evidence:** Controlled 12-port TCP probe (`18001–18012`) triggered 8 alerts per host (`0` FPs on normal HTTP/SSH).

```sql
-- N-01-debian
FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND network.transport == "tcp" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name == "fs-srv-01" | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 10

-- N-01-webserver
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND network.transport.keyword == "tcp" AND zeek.connection.state.keyword IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name.keyword == "web-server" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 10
```

---

### 8. `N-02` — UDP Vertical Port Scan (`N-02-debian`, `N-02-webserver`)

- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1046`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `N-02-debian` | `51b02265-3793-4a9f-9194-f61ad7c7b468` | `logs-debian-default` | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `web-server` | `N-02-webserver` | `c2da1afe-c6ce-40cf-b719-c787ddf19bb5` | `logs-webserver-default` | Live Positive Validated | 6 | Pydantic PASS post-hardening (4/6; 2 pre-hardening quarantined) |

**Technical Explanation:**
1. **Behavior:** Single source probing `>=6` distinct UDP ports in `S0` state within 6 minutes.
2. **Telemetry:** `zeek.connection` (`udp`, `S0`, `destination.port`, `destination.ip`).
3. **Query Logic:** Excludes common noisy UDP ports (`53, 67, 68, 123, 1900, 5351, 5353, 5355`) and multicast/broadcast CIDRs/prefixes (`224.*`, `239.*`, `ff02::*`).
4. **Alert Condition:** `distinct_ports >= 6`.
5. **Limitations:** `S0` on UDP indicates unanswered probes, not whether a port is open vs firewalled.
6. **Evidence:** Controlled 8-port UDP probe (`19001–19008`) generated 6 alerts per host.

```sql
-- N-02-debian
FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND network.transport == "udp" AND zeek.connection.state == "S0" AND observer.name == "fs-srv-01" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT CIDR_MATCH(destination.ip, "224.0.0.0/4", "ff00::/8", "255.255.255.255/32") | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_probes = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 6

-- N-02-webserver
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND network.transport.keyword == "udp" AND zeek.connection.state.keyword == "S0" AND observer.name.keyword == "web-server" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT destination.ip.keyword LIKE "224.*" AND NOT destination.ip.keyword LIKE "239.*" AND NOT destination.ip.keyword LIKE "ff02::*" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_probes = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 6
```

---

### 9. `N-03` — Slow Port Scan (`N-03-debian`, `N-03-webserver`)

- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1046`
- **Schedule / Look-back:** `15m` / `now-31m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `N-03-debian` | `495a4828-aeb3-4e83-92b5-ec3dc309e435` | `logs-debian-default` | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `web-server` | `N-03-webserver` | `dbbe7834-37da-4cb2-a242-8bcfa787b5a4` | `logs-webserver-default` | Live Positive Validated | 8 | Pydantic PASS post-hardening (4/8; 4 pre-hardening quarantined) |

**Technical Explanation:**
1. **Behavior:** Low-rate port scanning spread across a 31-minute window (`>=5` distinct ports in `REJ`/`S0`/`RSTOS0`/`SH`).
2. **Telemetry:** `zeek.connection`.
3. **Query Logic:** Same noise exclusions as `N-02`, evaluated across `NOW() - 31 minutes` on a 15m schedule.
4. **Alert Condition:** `distinct_ports >= 5`.
5. **Limitations:** Scans slower than 5 ports per 31 minutes evade this window.
6. **Evidence:** Verified live (`8` alerts per host).

```sql
-- N-03-debian
FROM logs-debian-default | WHERE @timestamp >= NOW() - 31 minutes | WHERE event.dataset == "zeek.connection" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name == "fs-srv-01" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT CIDR_MATCH(destination.ip, "224.0.0.0/4", "ff00::/8") | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 5

-- N-03-webserver
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 31 minutes | WHERE event.dataset.keyword == "zeek.connection" AND zeek.connection.state.keyword IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name.keyword == "web-server" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT destination.ip.keyword LIKE "224.*" AND NOT destination.ip.keyword LIKE "239.*" AND NOT destination.ip.keyword LIKE "ff02::*" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 5
```

---

### 10. `N-04` — Horizontal Port Scan Across Monitored Hosts (`N-04-horizontal`)

- **Rule ID / Kibana Rule ID:** `N-04-horizontal` / `c386f110-4130-4e53-ba61-c672919aa55c`
- **Data Stream:** `logs-debian-default` (scoped to `observer.name == "fs-srv-01"`)
- **Severity / Risk Score / MITRE ATT&CK:** `medium` / `47` / `T1046`
- **Schedule / Look-back:** `5m` / `now-6m`
- **Validation Status / Alerts / Normalizer:** `Live Positive Validated` / `89` alerts / `Pydantic PASS (89/89)`

**Technical Explanation:**
1. **Behavior:** One source probing the same `destination.port` across `>=2` monitored host IPs (`192.168.100.129`, `192.168.100.130`, `100.73.235.62`, `100.90.215.105`).
2. **Telemetry:** `zeek.connection` observed by `fs-srv-01`.
3. **Query Logic:** Excludes monitored server IPs as sources and noisy UDP ports `(53, 123, 5353)`, grouping `BY source.ip, destination.port, observer.name`.
4. **Alert Condition:** `distinct_targets >= 2`.
5. **Limitations:** Only sees hosts on segments visible to `fs-srv-01`'s interfaces.
6. **Evidence:** Controlled probe of port `8443` across both VMs triggered cleanly (`89/89` Pydantic PASS).

```sql
FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH", "SF") AND observer.name == "fs-srv-01" AND destination.ip IN ("192.168.100.129", "192.168.100.130", "100.73.235.62", "100.90.215.105") AND NOT destination.port IN (53, 123, 5353) AND NOT source.ip IN ("192.168.100.129", "192.168.100.130", "100.73.235.62", "100.90.215.105") | STATS distinct_targets = COUNT_DISTINCT(destination.ip), attempts = COUNT(*) BY source.ip, destination.port, observer.name | WHERE distinct_targets >= 2
```

---

### 11. `N-05` — Service Enumeration Activity (`N-05-debian`, `N-05-webserver`)

- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule`
- **Severity / Risk Score / MITRE ATT&CK:** `low` / `21` / `T1046`
- **Schedule / Look-back:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `N-05-debian` | `2b49dfd3-3bcd-4f55-9c4d-22c0bc179eba` | `logs-debian-default` | Negative Tested Only | 0 | Ready (0 live alerts) |
| `web-server` | `N-05-webserver` | `228eab5f-f341-4dba-92b6-969fa1e7543f` | `logs-webserver-default` | Negative Tested Only | 0 | Ready (0 live alerts) |

**Technical Explanation:**
1. **Behavior:** Multi-service reconnaissance across established/half-open connections (`SF`, `S1`, `SHR`, `RSTO`, `RSTR`) on registered ports `<10000`.
2. **Telemetry:** `zeek.connection` (`destination.port < 10000`, `network.protocol`).
3. **Query Logic:** Excludes `source.port == 9200` and server self-IPs; triggers on `distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)`.
4. **Alert Condition:** At least 3 distinct service ports with 2 identified protocols, or 4 distinct service ports.
5. **Limitations (Lab):** `fs-srv-01` only exposes port `22` (`ssh`) and `web-server` only exposes ports `22` (`ssh`) and `80` (`http`). Thresholds were intentionally preserved rather than lowered, so `N-05` produced `0` alerts.
6. **Evidence:** Verified syntax (`200 OK`) and zero false positives on routine SSH/HTTP traffic.

```sql
-- N-05-debian
FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND observer.name == "fs-srv-01" AND destination.ip IN ("192.168.100.129", "100.73.235.62") AND destination.port < 10000 AND source.port != 9200 AND zeek.connection.state IN ("SF", "S1", "SHR", "RSTO", "RSTR") AND NOT source.ip IN ("192.168.100.129", "100.73.235.62") | STATS distinct_ports = COUNT_DISTINCT(destination.port), services = COUNT_DISTINCT(network.protocol), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)

-- N-05-webserver
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND observer.name.keyword == "web-server" AND destination.ip.keyword IN ("192.168.100.130", "100.90.215.105") AND destination.port < 10000 AND source.port != 9200 AND zeek.connection.state.keyword IN ("SF", "S1", "SHR", "RSTO", "RSTR") AND NOT source.ip.keyword IN ("192.168.100.130", "100.90.215.105") | STATS distinct_ports = COUNT_DISTINCT(destination.port), services = COUNT_DISTINCT(network.protocol.keyword), total_conns = COUNT(*) BY source.ip.keyword, destination.ip.keyword, observer.name.keyword | WHERE distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)
```
