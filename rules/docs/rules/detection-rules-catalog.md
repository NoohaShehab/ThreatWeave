# Detection Rules Catalog — All 55 Deployed Targets

This catalog summarizes all **55 deployed detection targets** (`28` Sigma-derived targets from `19` upstream SigmaHQ rules + `27` custom targets across `21` behavioral use cases) in the Phase 6 verified state.

- **Deployed & Enabled in Kibana:** `55 / 55` (`status=succeeded`, `0` duplicates)
- **Live Positive Validated:** `34` (`18` Sigma + `16` Custom)
- **Historical Validated:** `5` (`SIG-H-01`, `H-02-debian`, `H-02-webserver`, `H-04`, `H-05`)
- **Negative Tested Only:** `16` (`14` Auth/Host targets + `2` `N-05` targets)
- **Authoritative Sources:** [catalog/detection_catalog.json](../../catalog/detection_catalog.json), [catalog/all_55_audit.json](../../catalog/all_55_audit.json), `rules/sigma/compiled/`, `rules/custom/`

---

## Detailed Rule Pages

- [Sigma Rules Reference](sigma-rules.md) — Upstream provenance, `pySigma` pipelines, and Kibana `Custom Query Rule` representation.
- [Custom Rules Overview](custom-rules.md) — ES\|QL vs Lucene design, observer scoping, and `src_ip` aliasing.
- [Network Detection Rules (21 Targets)](network-rules.md) — `SIG-N-01`–`SIG-N-06` (12) + `N-01`–`N-05` (9).
- [Web Application Detection Rules (13 Targets)](web-rules.md) — `SIG-W-01`–`SIG-W-06` (6) + `W-01`–`W-07` (7).
- [Host & Authentication Detection Rules (21 Targets)](host-rules.md) — `SIG-A-01`–`02` (4) + `SIG-H-01`–`05` (6) + `H-01`–`H-09` (11).

---

## Master 55-Target Coverage Matrix

| Catalog | Internal Rule ID | Source | Original Sigma UUID | Kibana Rule Type | Kibana Rule ID | Data Stream | Severity | Risk | ATT&CK | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---|---|---|---:|---|---|---:|---|
| `SIG-N-01` | `sig-n-01-fs-srv-01-aff715fa` | Sigma | `aff715fa-4dd5-497a-8db3-910bea555566` | Custom Query Rule | `0856de3d-4817-46a5-82b3-06a2cbebb473` | `logs-debian-default` | high | 73 | T1190, T1595 | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `SIG-N-01` | `sig-n-01-web-server-aff715fa` | Sigma | `aff715fa-4dd5-497a-8db3-910bea555566` | Custom Query Rule | `bcad5da8-650a-4d7e-ab88-4c35ba281edd` | `logs-webserver-default` | high | 73 | - | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `SIG-N-02` | `sig-n-02-fs-srv-01-bf74135c` | Sigma | `bf74135c-18e8-4a72-a926-0e4f47888c19` | Custom Query Rule | `768e3d14-3690-4054-a178-639aa79b71c1` | `logs-debian-default` | low | 21 | T1569, T1496 | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `SIG-N-02` | `sig-n-02-web-server-bf74135c` | Sigma | `bf74135c-18e8-4a72-a926-0e4f47888c19` | Custom Query Rule | `83904089-c7ed-4f08-9e81-0eb5a6b19ef8` | `logs-webserver-default` | low | 21 | - | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `SIG-N-03` | `sig-n-03-fs-srv-01-a8322756` | Sigma | `a8322756-015c-42e7-afb1-436e85ed3ff5` | Custom Query Rule | `30405332-bab5-470f-b34f-af5f5641caf4` | `logs-debian-default` | medium | 47 | T1048 | Live Positive Validated | 32 | Pydantic PASS (32/32) |
| `SIG-N-03` | `sig-n-03-web-server-a8322756` | Sigma | `a8322756-015c-42e7-afb1-436e85ed3ff5` | Custom Query Rule | `176c0e68-0717-43f8-b38d-122e058fb873` | `logs-webserver-default` | medium | 47 | - | Live Positive Validated | 33 | Pydantic PASS (33/33) |
| `SIG-N-04` | `sig-n-04-fs-srv-01-139ddcb3` | Sigma | `139ddcb3-ba90-4407-b0b1-1838131ce8e7` | Custom Query Rule | `c84694c0-fe04-4014-95c6-47b0e5f1ef49` | `logs-debian-default` | medium | 47 | T1071 | Live Positive Validated | 40 | Pydantic PASS (40/40) |
| `SIG-N-04` | `sig-n-04-web-server-139ddcb3` | Sigma | `139ddcb3-ba90-4407-b0b1-1838131ce8e7` | Custom Query Rule | `662de5cc-db79-4720-b787-d64f94498d1a` | `logs-webserver-default` | medium | 47 | - | Live Positive Validated | 28 | Pydantic PASS (28/28) |
| `SIG-N-05` | `sig-n-05-fs-srv-01-c64c5175` | Sigma | `c64c5175-5189-431b-a55e-6d9882158251` | Custom Query Rule | `f490d2f3-3b29-4911-a096-1ef045722765` | `logs-debian-default` | medium | 47 | T1102 | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `SIG-N-05` | `sig-n-05-web-server-c64c5175` | Sigma | `c64c5175-5189-431b-a55e-6d9882158251` | Custom Query Rule | `16ade36f-5a88-41aa-9009-bfc0b1e341c6` | `logs-webserver-default` | medium | 47 | - | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `SIG-N-06` | `sig-n-06-fs-srv-01-fa7703d6` | Sigma | `fa7703d6-0ee8-4949-889c-48c84bc15b6f` | Custom Query Rule | `3761ee9e-3afe-4e62-a8c2-01343b0263da` | `logs-debian-default` | low | 21 | - | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `SIG-N-06` | `sig-n-06-web-server-fa7703d6` | Sigma | `fa7703d6-0ee8-4949-889c-48c84bc15b6f` | Custom Query Rule | `335fbb5d-3a4f-4cda-838e-9e1a6850bf90` | `logs-webserver-default` | low | 21 | - | Live Positive Validated | 24 | Pydantic PASS (24/24) |
| `N-01` | `N-01-debian` | Custom | `-` | ES\|QL Rule | `1e4efec8-c0dc-4c08-af7c-77d757f3779e` | `logs-debian-default` | medium | 47 | T1046 | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `N-01` | `N-01-webserver` | Custom | `-` | ES\|QL Rule | `3a9c0134-88ab-4433-a1f6-8eeb8ac5679d` | `logs-webserver-default` | medium | 47 | T1046 | Live Positive Validated | 8 | Pydantic PASS post-hardening (6/8; 2 pre-hardening quarantined) |
| `N-02` | `N-02-debian` | Custom | `-` | ES\|QL Rule | `51b02265-3793-4a9f-9194-f61ad7c7b468` | `logs-debian-default` | medium | 47 | T1046 | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `N-02` | `N-02-webserver` | Custom | `-` | ES\|QL Rule | `c2da1afe-c6ce-40cf-b719-c787ddf19bb5` | `logs-webserver-default` | medium | 47 | T1046 | Live Positive Validated | 6 | Pydantic PASS post-hardening (4/6; 2 pre-hardening quarantined) |
| `N-03` | `N-03-debian` | Custom | `-` | ES\|QL Rule | `495a4828-aeb3-4e83-92b5-ec3dc309e435` | `logs-debian-default` | medium | 47 | T1046 | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `N-03` | `N-03-webserver` | Custom | `-` | ES\|QL Rule | `dbbe7834-37da-4cb2-a242-8bcfa787b5a4` | `logs-webserver-default` | medium | 47 | T1046 | Live Positive Validated | 8 | Pydantic PASS post-hardening (4/8; 4 pre-hardening quarantined) |
| `N-04` | `N-04-horizontal` | Custom | `-` | ES\|QL Rule | `c386f110-4130-4e53-ba61-c672919aa55c` | `logs-debian-default, logs-webserver-default` | medium | 47 | T1046 | Live Positive Validated | 89 | Pydantic PASS (89/89) |
| `N-05` | `N-05-debian` | Custom | `-` | ES\|QL Rule | `2b49dfd3-3bcd-4f55-9c4d-22c0bc179eba` | `logs-debian-default` | low | 21 | T1046 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `N-05` | `N-05-webserver` | Custom | `-` | ES\|QL Rule | `228eab5f-f341-4dba-92b6-969fa1e7543f` | `logs-webserver-default` | low | 21 | T1046 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-W-01` | `sig-w-01-web-server-5513deaf` | Sigma | `5513deaf-f49a-46c2-a6c8-3f111b5cb453` | Custom Query Rule | `cf36199e-1f2e-4fa3-b593-b8213b0b8a8b` | `logs-webserver-default` | high | 73 | T1190 | Live Positive Validated | 10 | Pydantic PASS (10/10) |
| `SIG-W-02` | `sig-w-02-web-server-65354b83` | Sigma | `65354b83-a2ea-4ea6-8414-3ab38be0d409` | Custom Query Rule | `24065691-842e-4b28-a9ac-94eedadbd01a` | `logs-webserver-default` | high | 73 | T1189 | Live Positive Validated | 10 | Pydantic PASS (10/10) |
| `SIG-W-03` | `sig-w-03-web-server-7745c2ea` | Sigma | `7745c2ea-24a5-4290-b680-04359cb84b35` | Custom Query Rule | `c68cd236-c34c-4a87-b9c4-0beee9901f01` | `logs-webserver-default` | medium | 47 | T1190 | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `SIG-W-04` | `sig-w-04-web-server-19aa4f58` | Sigma | `19aa4f58-94ca-45ff-bc34-92e533c0994a` | Custom Query Rule | `8fb33226-dd49-40f0-baf7-f4806e8c8bc2` | `logs-webserver-default` | medium | 47 | T1190 | Live Positive Validated | 8 | Pydantic PASS (8/8) |
| `SIG-W-05` | `sig-w-05-web-server-953d460b` | Sigma | `953d460b-f810-420a-97a2-cfca4c98e602` | Custom Query Rule | `4c4ca899-c21a-4adb-b79a-afec99e0bf7e` | `logs-webserver-default` | medium | 47 | T1083 | Live Positive Validated | 10 | Pydantic PASS (10/10) |
| `SIG-W-06` | `sig-w-06-web-server-ada3bc4f` | Sigma | `ada3bc4f-f0fd-42b9-ba91-e105e8af7342` | Custom Query Rule | `a02664ae-a484-4e5a-8064-1b2dfca7470a` | `logs-webserver-default` | high | 73 | T1221 | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `W-01` | `W-01` | Custom | `-` | Custom Query Rule | `37ab0e7e-b7f2-48a3-a37b-cd76da8f47aa` | `logs-webserver-default` | high | 73 | T1190 | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `W-02` | `W-02` | Custom | `-` | Custom Query Rule | `da94a199-e695-4576-85f7-195bd80151da` | `logs-webserver-default` | critical | 99 | T1059 | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `W-03` | `W-03` | Custom | `-` | Custom Query Rule | `56fabfa6-b0b3-475c-9635-b9c37854936c` | `logs-webserver-default` | high | 73 | T1190 | Live Positive Validated | 6 | Pydantic PASS (6/6) |
| `W-04` | `W-04` | Custom | `-` | ES\|QL Rule | `b2ede0a4-0744-4cbf-a15e-ef3fd51a438d` | `logs-webserver-default` | high | 73 | T1190 | Live Positive Validated | 5 | Pydantic PASS post-hardening (3/5; 2 pre-hardening quarantined) |
| `W-05` | `W-05` | Custom | `-` | Custom Query Rule | `0c86dd35-e028-48f9-9207-1ba6953942e7` | `logs-webserver-default` | high | 73 | T1190 | Live Positive Validated | 3 | Pydantic PASS (3/3) |
| `W-06` | `W-06` | Custom | `-` | ES\|QL Rule | `83e55e46-9399-414e-aae2-938d611588dc` | `logs-webserver-default` | medium | 47 | T1110 | Live Positive Validated | 3 | Pydantic PASS post-hardening (2/3; 1 pre-hardening quarantined) |
| `W-07` | `W-07` | Custom | `-` | ES\|QL Rule | `abb76de1-c459-4e30-9151-a72523d3e57e` | `logs-webserver-default` | medium | 47 | T1046 | Live Positive Validated | 3 | Pydantic PASS post-hardening (2/3; 1 pre-hardening quarantined) |
| `SIG-A-01` | `sig-a-01-fs-srv-01-e76b413a` | Sigma | `e76b413a-83d0-4b94-8e4c-85db4a5b8bdc` | Custom Query Rule | `d0dd9e4b-f438-4cc7-ad64-d9036116c021` | `logs-debian-default` | medium | 47 | T1190 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-A-01` | `sig-a-01-web-server-e76b413a` | Sigma | `e76b413a-83d0-4b94-8e4c-85db4a5b8bdc` | Custom Query Rule | `d714f8be-1cc7-42bc-9dd6-0898df525c0f` | `logs-webserver-default` | medium | 47 | - | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-A-02` | `sig-a-02-fs-srv-01-4c9d903d` | Sigma | `4c9d903d-4939-4094-ade0-3cb748f4d7da` | Custom Query Rule | `e4fe02bd-1dd6-4d5c-9073-4362d267c5b7` | `logs-debian-default` | medium | 47 | T1589 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-A-02` | `sig-a-02-web-server-4c9d903d` | Sigma | `4c9d903d-4939-4094-ade0-3cb748f4d7da` | Custom Query Rule | `35662c99-23d1-4499-a064-c217288a11f2` | `logs-webserver-default` | medium | 47 | - | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-H-01` | `sig-h-01-fs-srv-01-759d0d51` | Sigma | `759d0d51-bc99-4b5e-9add-8f5b2c8e7512` | Custom Query Rule | `ead44eb2-bef3-4874-8154-fc0bd0b37dfa` | `logs-debian-default` | medium | 47 | T1136 | Historical Validated | 0 | Ready (0 live alerts) |
| `SIG-H-02` | `sig-h-02-fs-srv-01-977ef627` | Sigma | `977ef627-4539-4875-adf4-ed8f780c4922` | Custom Query Rule | `d5c71f8f-e6f9-4a79-ab8f-b51caab866e5` | `logs-debian-default` | high | 73 | T1685 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-H-03` | `sig-h-03-fs-srv-01-1bac86ba` | Sigma | `1bac86ba-41aa-4f62-9d6b-405eac99b485` | Custom Query Rule | `e85213a2-8294-4fba-87fa-665ffb6a79b6` | `logs-debian-default` | medium | 47 | T1543 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-H-04` | `sig-h-04-fs-srv-01-4b3cb710` | Sigma | `4b3cb710-5e83-4715-8c45-8b2b5b3e5751` | Custom Query Rule | `5ba227bb-db0c-4aa8-b3a1-6577d64ff41e` | `logs-debian-default` | high | 73 | T1574 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-H-05` | `sig-h-05-fs-srv-01-0ac15ec3` | Sigma | `0ac15ec3-d24f-4246-aa2a-3077bb1cf90e` | Custom Query Rule | `f6b362ba-f992-46ea-b28d-2d454b2f0ec4` | `logs-debian-default` | high | 73 | T1136, T1098 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `SIG-H-05` | `sig-h-05-web-server-0ac15ec3` | Sigma | `0ac15ec3-d24f-4246-aa2a-3077bb1cf90e` | Custom Query Rule | `78eb48f0-7fc9-4f33-b748-e9eae71dda1c` | `logs-webserver-default` | high | 73 | - | Negative Tested Only | 0 | Ready (0 live alerts) |
| `H-01` | `H-01-debian` | Custom | `-` | ES\|QL Rule | `e412fc28-44aa-45d6-b3fd-954338357a3b` | `logs-debian-default` | high | 73 | T1110 | Live Positive Validated | 3 | Pydantic PASS (3/3) |
| `H-01` | `H-01-webserver` | Custom | `-` | ES\|QL Rule | `82fde35b-405c-4c05-bb93-b1a2ee088a52` | `logs-webserver-default` | high | 73 | T1110 | Live Positive Validated | 3 | Pydantic PASS (3/3) |
| `H-02` | `H-02-debian` | Custom | `-` | ES\|QL Rule | `ad14dba1-1cca-40ce-b27c-2aaa87fc2468` | `logs-debian-default` | high | 73 | T1110 | Historical Validated | 0 | Ready (0 live alerts) |
| `H-02` | `H-02-webserver` | Custom | `-` | ES\|QL Rule | `0e181bf1-e023-474a-8918-84a873c8585b` | `logs-webserver-default` | high | 73 | T1110 | Historical Validated | 0 | Ready (0 live alerts) |
| `H-03` | `H-03` | Custom | `-` | Custom Query Rule | `f222a3b4-e7e4-49ca-a55d-f9b260ae6e4a` | `logs-debian-default, logs-webserver-default` | high | 73 | T1548 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `H-04` | `H-04` | Custom | `-` | Custom Query Rule | `eeb01afb-4e68-4698-ad98-06f249c53663` | `logs-debian-default, logs-webserver-default` | high | 73 | T1136 | Historical Validated | 0 | Ready (0 live alerts) |
| `H-05` | `H-05` | Custom | `-` | Custom Query Rule | `cb0054e9-2415-4c4b-8170-cc5324092b3e` | `logs-debian-default, logs-webserver-default` | high | 73 | T1548 | Historical Validated | 0 | Ready (0 live alerts) |
| `H-06` | `H-06` | Custom | `-` | Custom Query Rule | `fa4fe90f-c959-4af2-9939-0e0a99ca3411` | `logs-debian-default, logs-webserver-default` | high | 73 | T1059 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `H-07` | `H-07` | Custom | `-` | Custom Query Rule | `3bb64c43-b77a-437a-a3ca-ef9148771de4` | `logs-debian-default, logs-webserver-default` | high | 73 | T1543 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `H-08` | `H-08` | Custom | `-` | Custom Query Rule | `265ba744-5851-42cc-a00b-ff367177991f` | `logs-debian-default, logs-webserver-default` | high | 73 | T1548 | Negative Tested Only | 0 | Ready (0 live alerts) |
| `H-09` | `H-09` | Custom | `-` | Custom Query Rule | `accf8ccc-374a-4b80-94a0-91106118682b` | `logs-debian-default, logs-webserver-default` | medium | 47 | T1562 | Negative Tested Only | 0 | Ready (0 live alerts) |
