# ThreatWeave — Software Testing Plan & Automated QA Report

**Prepared by:** Senior Software Quality Assurance & Test Automation Engineer  
**Date:** 2026-12-17 (Post-Pull Re-Verification, HEAD `4066834`)  
**Repository:** `ThreatWeave` (`d:\SOC_PROJECT\ThreatWeave`)  

---

## Phase 1: Test Plan, Scope & Test Bed

### 1. System & Architecture Summary
ThreatWeave is a multi-layered agentic AI SIEM (Security Information and Event Management) platform organized into four primary layers:
1. **Backend API & Core (`backend/app/api/v1/`, `backend/app/core/`, `backend/app/schemas/`):** FastAPI REST + SSE endpoints, configuration validation, PostgreSQL (`asyncpg`) pool management, Redis client, and Pydantic v2 contracts.
2. **Domain Services, Auth & Queue (`backend/app/modules/auth/`, `users/`, `queue/`, `persistence/`, `tool_management/`):** Bcrypt password hashing, HS256 JWT lifecycle, Redis-backed fixed-window login throttling, account RBAC/lifecycle guardrails, atomic Redis alert deduplication with ARQ job queueing, and SOC response tool safety guardrails.
3. **AI / Multi-Agent & Correlation Layer (`backend/app/modules/orchestration/`, `correlation/`, `agents/`):** LangGraph orchestration (`graph.py`, `routing.py`, `adapters.py`), specialized investigation agents (`web`, `network`, `os_agent`), rule/LLM-based incident correlation, and human-approved response planning/execution (`response/planner.py`, `response/agent.py`).
4. **Detection Rules & Frontend (`rules/`, `frontend/`):** Sigma/custom detection rules, ECS alert normalizer (`rules/normalizer/normalizer.py`), and a React 19 + TypeScript + Vite + Zustand SOC dashboard (`frontend/src/`).

### 2. Testing Scope

| Layer / Module | In Scope / Out of Scope | Selection Rationale |
| :--- | :--- | :--- |
| `app/modules/tool_management/guardrails.py` | **In Scope (Black-Box, White-Box, Coverage)** | Security-critical boundary preventing SSRF/loopback blocking, PID 0/1 broadcast kills, protected system account tampering, and shell command injection (`iptables` flush/chain deletion). |
| `app/modules/auth/security.py` | **In Scope (Black-Box, White-Box, Coverage)** | Core authentication boundary: bcrypt 72-byte UTF-8 enforcement, HS256 JWT signing/verification, expiration, and missing-claim rejection. |
| `app/modules/auth/throttle.py` | **In Scope (Mocking, Coverage)** | Brute-force protection (`LoginThrottle`) backed by Redis fixed-window counters. |
| `app/modules/users/service.py` | **In Scope (Decision Table, Mocking, Coverage)** | Account lifecycle & RBAC guardrails (`set_status` preventing self-suspension and last-active-admin lockout). |
| `app/modules/queue/ingestion.py` | **In Scope (Mocking, Coverage)** | Atomic Redis `SET NX` burst deduplication and ARQ job enqueueing/failure rollback. |
| `app/modules/agents/response/planner.py` | **In Scope (Decision Table, Coverage)** | Deterministic routing of approved SOC `ActionType`s to tool calls vs. advisory-only vs. LLM fallback. |
| `rules/normalizer/normalizer.py` & `frontend/` | **Baseline Verification** | Verified via existing normalizer pytest suite and `tsc --noEmit` TypeScript check. |
| Live PostgreSQL / Redis / Elasticsearch / LLM APIs | **Out of Scope (Isolated via Mocks)** | External stateful services and paid LLM endpoints are isolated in unit tests using `unittest.mock` (`AsyncMock`, `MagicMock`, `patch`). Live Postgres integration tests (`backend/tests/integration/`) are gated on `TEST_DATABASE_URL`. |

### 3. Test Bed & Tooling Mapping

- **Runtime Environment:** Windows (`win32`), Python `3.12.16` (managed via `uv 0.13.16` in `backend/.venv`), Node.js `v22.18.0` (`npm.cmd`).
- **Java-to-Python Tooling Mapping:**

| Course / Java Tool | Python Ecosystem Equivalent Used | Purpose in ThreatWeave |
| :--- | :--- | :--- |
| **JUnit 5** | `pytest 9.2.0` + `anyio 4.16.0` | Test runner, `@pytest.fixture` lifecycle (`setup`/`teardown`), `@pytest.mark.parametrize`, `pytest.raises(...)`, `@pytest.mark.skip`. |
| **Mockito** | `unittest.mock` (`AsyncMock`, `MagicMock`, `patch`) | Dependency isolation for Redis, ARQ, `UserRepository`, `InvestigationStore`, and SSE `publish_event`; interaction verification (`assert_called_once_with`, `assert_not_called`, `side_effect`). |
| **JaCoCo** | `pytest-cov 7.1.0` (`coverage.py`) | Line + branch coverage (`--cov-branch`) and HTML report generation (`htmlcov/index.html`). |
| **Frontend Typecheck** | TypeScript `tsc --noEmit` (`npm.cmd run typecheck`) | Static type verification for React 19 / Zustand / API schemas. |

### 4. Test Automation Pyramid

1. **Unit Tests (Base — ~85%):** Pure-function and isolated-service tests in `backend/tests/test_qa_blackbox_guardrails_auth.py`, `backend/tests/test_qa_whitebox_basis_paths.py`, `backend/tests/test_qa_mocking_workflows.py`, and `rules/normalizer/test_normalizer.py`.
2. **Integration Tests (Middle — ~12%):** Existing FastAPI `TestClient` API suites (`backend/tests/test_*_api.py`), `fakeredis` queue pipeline tests, and `TEST_DATABASE_URL`-gated PostgreSQL integration tests (`backend/tests/integration/`).
3. **UI / End-to-End (Apex — ~3%):** Frontend TypeScript compilation (`tsc --noEmit`) and Vite production build (`npm.cmd run build`).

---

## Phase 2: Black-Box Testing

### 1. Equivalence Partitioning (EP) & Boundary Value Analysis (BVA)

- **`validate_ip_target`:** `E1` valid public/private IPv4 (including whitespace); `E2` valid IPv6 (canonicalized); `E3` malformed/out-of-range IP; `E4` protected loopback/link-local/multicast/env-configured IP or CIDR.
- **`validate_port` (range `1..65535`):** `E5` valid `[1, 65535]` (BVA: `1, 2, 443, 65534, 65535`); `E6` below min (`0, -1`); `E7` above max (`65536`); `E8` non-int / `bool` (`True, False, "80"`).
- **`validate_pid` (range `2..4194304`):** `E9` valid `[2, 4194304]` (BVA: `2, 3, 1024, 4194303, 4194304`); `E10` protected/invalid (`-1, 0, 1, 4194305, True, "100"`).
- **`validate_asset_name` (len `1..128`) & `validate_username` (len `1..32`):** BVA at `0`, `1`, `max`, `max + 1`, plus protected system accounts (`root`, `postgres`, `www-data`).
- **`hash_password` / `verify_password` (UTF-8 byte length `1..72`):** BVA at `0` bytes, `72` bytes (`"A" * 72`), `73` bytes (`"A" * 73`), and multi-byte UTF-8 (`"🔒" * 19` = 76 bytes despite 19 chars).

### 2. Decision Table: `users.service.set_status`

| Condition / Action | R1 | R2 | R3 | R4 | R5 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **C1:** Target user exists? | N | Y | Y | Y | Y |
| **C2:** `target.id == actor.id` (self-action)? | — | Y | N | N | N |
| **C3:** Suspending an active `admin`? | — | — | Y | Y | N |
| **C4:** `remaining_active_admins == 0`? | — | — | Y | N | — |
| **A1:** Raise `404 Not Found` | **X** | | | | |
| **A2:** Raise `409 Conflict` (self-action) | | **X** | | | |
| **A3:** Raise `409 Conflict` (last admin) | | | **X** | | |
| **A4:** Update status & return `UserView` | | | | **X** | **X** |

### 3. Black-Box Test Case Execution Table

| Test Case ID | Unit / Scenario | Technique (EP / BVA / DT / Functional / Non-Functional) | Pre-conditions | Test Data (Variables & Values) | Steps to Execute | Expected Result | Actual Result | Pass/Fail |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BB-01` | `validate_ip_target` public & IPv6 | EP | Clean env (`ACTION_PROTECTED_*` unset) | `"203.0.113.45"`, `"  198.51.100.10  "`, `"2001:0db8::0001"` | Call `validate_ip_target(raw_ip)` | Returns canonical IP string | Returned exact canonical strings | Pass |
| `BB-02` | `validate_ip_target` malformed & protected | EP / Non-Functional (Security) | Clean env | `"not-an-ip"`, `"999.999.999.999"`, `"127.0.0.1"`, `"169.254.169.254"`, `"::1"`, `"fe80::1"` | Call `validate_ip_target(ip)` | Raises `GuardrailViolation` | Raised `GuardrailViolation` for all 6 | Pass |
| `BB-03` | `validate_ip_target` env protected IP/CIDR | Functional / Non-Functional | `ACTION_PROTECTED_IPS="10.0.0.5"`, `ACTION_PROTECTED_CIDRS="172.16.0.0/16, "` | `"10.0.0.5"`, `"172.16.42.9"` | Call `validate_ip_target(ip)` | Raises `GuardrailViolation` | Raised `GuardrailViolation` | Pass |
| `BB-04` | `validate_port` valid & invalid boundaries | BVA | None | Valid: `1, 2, 443, 65534, 65535`; Invalid: `0, -1, 65536, True, False, "80"` | Call `validate_port(port)` | Valid returns `int`; invalid raises `GuardrailViolation` | All 11 cases matched | Pass |
| `BB-05` | `validate_pid` valid & invalid boundaries | BVA / Non-Functional (Security) | None | Valid: `2, 3, 1024, 4194303, 4194304`; Invalid: `-1, 0, 1, 4194305, True, "100"` | Call `validate_pid(pid)` | Valid returns `int`; invalid raises `GuardrailViolation` | All 11 cases matched | Pass |
| `BB-06` | `validate_asset_name` & `validate_username` | BVA / Non-Functional (Security) | None | Assets: `"a"`, `"x"*128`, `""`, `"web;rm -rf /"`, `"x"*129`; Users: `"a"`, `"u"*32`, `"root"`, `"postgres"`, `"u"*33` | Call `validate_asset_name` / `validate_username` | Valid returns trimmed name; invalid/protected raises `GuardrailViolation` | All cases matched | Pass |
| `BB-07` | `hash_password` / `verify_password` | BVA | None | `"A"*72`, `"A"*73`, `"🔒"*19` (76 UTF-8 bytes), `""`, `"not-a-valid-bcrypt-hash"` | Call `hash_password` and `verify_password` | 72B succeeds & verifies; 0B / 73B / 76B raise `ValueError`; bad hash returns `False` | Exact match | Pass |
| `BB-08` | `create_access_token` / `decode_token` | Functional / Non-Functional (Security) | `secret` configured | Valid token, wrong secret, expired (`-5m`), empty `secret=""` | Create and decode JWTs | Valid returns `sub`/`role`; invalid/expired/empty secret raises `TokenError` | Exact match | Pass |
| `BB-09` | `decode_token` latency SLA | Non-Functional (Performance) | Valid HS256 token | 50 consecutive `decode_token` calls | Measure elapsed wall-clock time via `time.perf_counter()` | Total elapsed `< 0.5s` | Completed `< 0.5s` | Pass |
| `BB-10` | `users.service.set_status` (R1–R5) | DT | Mocked `UserRepository` (`AsyncMock`) | Missing ID, self ID, last active admin, non-last admin, analyst | `await set_status(repo, id, "suspended", actor=actor)` | R1:`404`, R2:`409`, R3:`409`, R4:`suspended`, R5:`suspended` | All 5 rules matched | Pass |
| `BB-11` | `planner.plan_deterministic` routing | DT / Regression | `RecommendedAction` fixture | `TEMPORARY_IP_BLOCK`, `COLLECT_ADDITIONAL_TELEMETRY`, `MONITOR_HOST`, `REVIEW_AUTH_HISTORY`, `CONTAINMENT_REVIEW` | Call `plan_deterministic(action, {"ttl_seconds": 1800})` | Maps to expected `tool_name`, `advisory_only=True`, or `None` | All 5 cases matched | Pass |

---

## Phase 3: White-Box Testing

### Function 1: `hash_password` (Simple Conditionals)

1. **Function Identity & Rationale:**  
   - **File:** `backend/app/modules/auth/security.py`  
   - **Signature:** `def hash_password(password: str) -> str`  
   - **Rationale:** Enforces bcrypt's 72-byte truncation limit and non-empty password invariant using sequential guard conditionals.

2. **Line-Numbered Source Code:**
```python
20: def hash_password(password: str) -> str:
21:     """Hash a password with bcrypt (cost 12)."""
22: 
23:     encoded = password.encode("utf-8")
24:     if len(encoded) > MAX_PASSWORD_BYTES:
25:         raise ValueError("Password must be at most 72 bytes")
26:     if not encoded:
27:         raise ValueError("Password must not be empty")
28:     return bcrypt.hashpw(encoded, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode(
29:         "utf-8"
30:     )
```

3. **Control Flow Graph (CFG):**
```mermaid
flowchart TD
    N1["N1 (L23): encoded = password.encode('utf-8')"] --> N2{"N2 (L24): len(encoded) > 72?"}
    N2 -- True --> N3["N3 (L25): raise ValueError('...72 bytes')"]
    N2 -- False --> N4{"N4 (L26): not encoded?"}
    N3 --> N7(("N7: Exit"))
    N4 -- True --> N5["N5 (L27): raise ValueError('...empty')"]
    N4 -- False --> N6["N6 (L28-30): return bcrypt.hashpw(...)"]
    N5 --> N7
    N6 --> N7
```

4. **Cyclomatic Complexity $V(G)$ (All 3 Methods):**
   - **Method 1 ($E - N + 2$):** $N = 7$ (`N1..N7`), $E = 8$ (`N1->N2`, `N2->N3`, `N2->N4`, `N3->N7`, `N4->N5`, `N4->N6`, `N5->N7`, `N6->N7`) $\implies V(G) = 8 - 7 + 2 = \mathbf{3}$.
   - **Method 2 ($P + 1$):** Simple predicates = `N2`, `N4` ($P = 2$) $\implies V(G) = 2 + 1 = \mathbf{3}$.
   - **Method 3 (Regions + 1):** 2 enclosed regions (`R1`: bounded by `N2->N3->N7` and `N2->N4->N5->N7`; `R2`: bounded by `N4->N5->N7` and `N4->N6->N7`) + 1 outer region $\implies V(G) = 2 + 1 = \mathbf{3}$.

5. **Independent Basis Paths & Coverage Analysis:**
   - **Path 1:** `N1 -> N2 -> N3 -> N7`
   - **Path 2:** `N1 -> N2 -> N4 -> N5 -> N7`
   - **Path 3:** `N1 -> N2 -> N4 -> N6 -> N7`

| Test Case ID | Input Data | Executed Path (Nodes) | Statement Coverage | Branch Coverage | Loop Coverage (0 / 1 / >1) | Expected vs. Actual | Pass/Fail |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `test_wb1_path1_password_exceeds_72_bytes` | `"x" * 73` | `N1 -> N2 -> N3 -> N7` | 3 / 6 (50%) | 1 / 4 (25%) | N/A | Raises `ValueError("...72 bytes")` / Matched | Pass |
| `test_wb1_path2_password_empty` | `""` | `N1 -> N2 -> N4 -> N5 -> N7` | 4 / 6 (67%) | 2 / 4 (50%) | N/A | Raises `ValueError("...empty")` / Matched | Pass |
| `test_wb1_path3_valid_password_hashed` | `"StrongPass!2026"` | `N1 -> N2 -> N4 -> N6 -> N7` | 4 / 6 (67%) | 2 / 4 (50%) | N/A | Returns `$2b$12$...` hash / Matched | Pass |

- **Minimal 100% Set:** `{test_wb1_path1_password_exceeds_72_bytes, test_wb1_path2_password_empty, test_wb1_path3_valid_password_hashed}` achieves **100% Statement & 100% Branch Coverage**.

---

### Function 2: `decode_token` (Exception Handling + Conditionals)

1. **Function Identity & Rationale:**  
   - **File:** `backend/app/modules/auth/security.py`  
   - **Signature:** `def decode_token(token: str, *, secret: str, algorithm: str = "HS256") -> dict[str, Any]`  
   - **Rationale:** Combines guard validation, multi-handler `try/except` dispatch (`ExpiredSignatureError`, `InvalidTokenError`), and post-decode claim validation (`sub`).

2. **Line-Numbered Source Code:**
```python
73: def decode_token(
74:     token: str,
75:     *,
76:     secret: str,
77:     algorithm: str = "HS256",
78: ) -> dict[str, Any]:
79:     """Decode and validate a token, raising TokenError on any failure."""
80: 
81:     if not secret:
82:         raise TokenError("JWT secret is not configured")
83:     try:
84:         payload = jwt.decode(token, secret, algorithms=[algorithm])
85:     except jwt.ExpiredSignatureError as exc:
86:         raise TokenError("Session expired") from exc
87:     except jwt.InvalidTokenError as exc:
88:         raise TokenError("Invalid session token") from exc
89: 
90:     if not payload.get("sub"):
91:         raise TokenError("Invalid session token")
92:     return payload
```

3. **Control Flow Graph (CFG):**
```mermaid
flowchart TD
    N1{"N1 (L81): not secret?"} -- True --> N2["N2 (L82): raise TokenError('...not configured')"]
    N1 -- False --> N3{"N3 (L84): jwt.decode(...)"}
    N2 --> N9(("N9: Exit"))
    N3 -- ExpiredSignatureError --> N4["N4 (L85-86): raise TokenError('Session expired')"]
    N3 -- InvalidTokenError --> N5["N5 (L87-88): raise TokenError('Invalid session token')"]
    N3 -- Success --> N6{"N6 (L90): not payload.get('sub')?"}
    N4 --> N9
    N5 --> N9
    N6 -- True --> N7["N7 (L91): raise TokenError('Invalid session token')"]
    N6 -- False --> N8["N8 (L92): return payload"]
    N7 --> N9
    N8 --> N9
```

4. **Cyclomatic Complexity $V(G)$ (All 3 Methods):**
   - **Method 1 ($E - N + 2$):** $N = 9$ (`N1..N9`), $E = 12$ $\implies V(G) = 12 - 9 + 2 = \mathbf{5}$.
   - **Method 2 ($P + 1$):** Binary predicates: `N1` (1), `N3` 3-way exception dispatch decomposed into 2 binary decisions (`ExpiredSignatureError?` + `InvalidTokenError?` = 2), `N6` (1) $\implies P = 4 \implies V(G) = 4 + 1 = \mathbf{5}$.
   - **Method 3 (Regions + 1):** 4 enclosed regions (`R1..R4`) + 1 outer region $\implies V(G) = 4 + 1 = \mathbf{5}$.

5. **Independent Basis Paths & Coverage Analysis:**
   - **Path 1:** `N1 -> N2 -> N9`
   - **Path 2:** `N1 -> N3 -> N4 -> N9`
   - **Path 3:** `N1 -> N3 -> N5 -> N9`
   - **Path 4:** `N1 -> N3 -> N6 -> N7 -> N9`
   - **Path 5:** `N1 -> N3 -> N6 -> N8 -> N9`

| Test Case ID | Input Data | Executed Path (Nodes) | Statement Coverage | Branch Coverage | Loop Coverage (0 / 1 / >1) | Expected vs. Actual | Pass/Fail |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `test_wb2_path1_empty_secret_raises_token_error` | `secret=""` | `N1 -> N2 -> N9` | 2 / 8 (25%) | 1 / 6 (17%) | N/A | `TokenError("...not configured")` / Matched | Pass |
| `test_wb2_path2_expired_signature_raises_session_expired` | Expired JWT (`-10m`) | `N1 -> N3 -> N4 -> N9` | 3 / 8 (38%) | 2 / 6 (33%) | N/A | `TokenError("Session expired")` / Matched | Pass |
| `test_wb2_path3_malformed_token_raises_invalid_token` | `"not-a-jwt"` | `N1 -> N3 -> N5 -> N9` | 3 / 8 (38%) | 2 / 6 (33%) | N/A | `TokenError("Invalid session token")` / Matched | Pass |
| `test_wb2_path4_missing_sub_claim_raises_invalid_token` | JWT without `sub` | `N1 -> N3 -> N6 -> N7 -> N9` | 4 / 8 (50%) | 3 / 6 (50%) | N/A | `TokenError("Invalid session token")` / Matched | Pass |
| `test_wb2_path5_valid_token_returns_payload` | Valid JWT (`sub="user-99"`) | `N1 -> N3 -> N6 -> N8 -> N9` | 4 / 8 (50%) | 3 / 6 (50%) | N/A | Returns payload dict / Matched | Pass |

- **Minimal 100% Set:** All 5 basis-path tests (`test_wb2_path1..5`) together achieve **100% Statement & 100% Branch Coverage**.

---

### Function 3: `validate_shell_command` (`for` Loops + Nested Conditionals + Guardrails)

1. **Function Identity & Rationale:**  
   - **File:** `backend/app/modules/tool_management/guardrails.py`  
   - **Signature:** `def validate_shell_command(argv: list[str]) -> list[str]`  
   - **Rationale:** Highest-complexity security validator combining input emptiness checks, two `for` loops, regex metacharacter scanning, binary allowlist enforcement, and `iptables`-specific destructive flag blocking.

2. **Line-Numbered Source Code:**
```python
171: def validate_shell_command(argv: list[str]) -> list[str]:
172:     """Validate an argv command against the SOC binary allowlist and metacharacter rules."""
173: 
174:     if not argv:
175:         raise GuardrailViolation("Shell command argv cannot be empty.")
176: 
177:     cleaned = [str(part).strip() for part in argv]
178:     if any(not part for part in cleaned):
179:         raise GuardrailViolation("Shell command arguments cannot be empty strings.")
180: 
181:     for part in cleaned:
182:         if _SHELL_METACHAR_PATTERN.search(part):
183:             raise GuardrailViolation(
184:                 f"Disallowed shell metacharacter detected in argument: {part!r}"
185:             )
186: 
187:     binary = cleaned[0].rsplit("/", maxsplit=1)[-1]
188:     if binary not in ALLOWED_SHELL_BINARIES:
189:         raise GuardrailViolation(
190:             f"Binary {binary!r} is not in ALLOWED_SHELL_BINARIES: "
191:             f"{sorted(ALLOWED_SHELL_BINARIES)}"
192:         )
193: 
194:     if binary == "iptables":
195:         for flag in cleaned[1:]:
196:             if flag in _DISALLOWED_IPTABLES_FLAGS:
197:                 raise GuardrailViolation(
198:                     f"Destructive iptables flag {flag!r} is blocked by guardrails."
199:                 )
200: 
201:     return cleaned
```

3. **Control Flow Graph (CFG):**
```mermaid
flowchart TD
    N1{"N1 (L174): not argv?"} -- True --> N2["N2 (L175): raise GuardrailViolation('empty')"]
    N1 -- False --> N3{"N3 (L177-178): any(not part for part in cleaned)?"}
    N2 --> N15(("N15: Exit"))
    N3 -- True --> N4["N4 (L179): raise GuardrailViolation('empty strings')"]
    N3 -- False --> N5{"N5 (L181): for part in cleaned"}
    N4 --> N15
    N5 -- Next item --> N6{"N6 (L182): metachar in part?"}
    N5 -- Loop done --> N8{"N8 (L187-188): binary not in ALLOWED?"}
    N6 -- True --> N7["N7 (L183): raise GuardrailViolation('metachar')"]
    N6 -- False --> N5
    N7 --> N15
    N8 -- True --> N9["N9 (L189): raise GuardrailViolation('binary')"]
    N8 -- False --> N10{"N10 (L194): binary == 'iptables'?"}
    N9 --> N15
    N10 -- True --> N11{"N11 (L195): for flag in cleaned[1:]"}
    N10 -- False --> N14["N14 (L201): return cleaned"]
    N11 -- Next flag --> N12{"N12 (L196): flag in DISALLOWED?"}
    N11 -- Loop done --> N14
    N12 -- True --> N13["N13 (L197): raise GuardrailViolation('flag')"]
    N12 -- False --> N11
    N13 --> N15
    N14 --> N15
```

4. **Cyclomatic Complexity $V(G)$ (All 3 Methods):**
   - **Method 1 ($E - N + 2$):** $N = 15$ (`N1..N15`), $E = 22$ $\implies V(G) = 22 - 15 + 2 = \mathbf{9}$.
   - **Method 2 ($P + 1$):** Simple predicates = `N1, N3, N5, N6, N8, N10, N11, N12` ($P = 8$) $\implies V(G) = 8 + 1 = \mathbf{9}$.
   - **Method 3 (Regions + 1):** 8 enclosed regions (`R1..R8`, including the two loop back-edge regions `N5<->N6` and `N11<->N12`) + 1 outer region $\implies V(G) = 8 + 1 = \mathbf{9}$.

5. **Independent Basis Paths & Coverage Analysis:**
   *(Note: Outer loop `N5` cannot have 0 iterations when reached because `N1` rejects empty `argv`, so `N5` exercises `1` and `>1` iterations; inner loop `N11` exercises `0`, `1`, and `>1` iterations.)*

| Test Case ID | Input Data | Executed Path (Nodes) | Statement Coverage | Branch Coverage | Loop Coverage (0 / 1 / >1) | Expected vs. Actual | Pass/Fail |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `test_wb3_path1_empty_argv_raises` | `[]` | `N1->N2->N15` | 2 / 14 (14%) | 1 / 16 (6%) | N/A | `GuardrailViolation` / Matched | Pass |
| `test_wb3_path2_blank_argument_raises` | `["ps", "   "]` | `N1->N3->N4->N15` | 3 / 14 (21%) | 2 / 16 (13%) | N/A | `GuardrailViolation` / Matched | Pass |
| `test_wb3_path3_shell_metacharacter_raises` | `["ps", "-ef;id"]` | `N1->N3->N5->N6->N5->N6->N7->N15` | 5 / 14 (36%) | 4 / 16 (25%) | Outer: `>1` | `GuardrailViolation` / Matched | Pass |
| `test_wb3_path4_disallowed_binary_raises` | `["/bin/bash", "-c", "whoami"]` | `N1->N3->(N5->N6)x3->N5->N8->N9->N15` | 6 / 14 (43%) | 6 / 16 (38%) | Outer: `>1` | `GuardrailViolation` / Matched | Pass |
| `test_wb3_path5_non_iptables_single_arg_loop_1_iteration` | `[" /usr/bin/ps "]` | `N1->N3->N5->N6->N5->N8->N10->N14->N15` | 8 / 14 (57%) | 8 / 16 (50%) | Outer: `1` | `["/usr/bin/ps"]` / Matched | Pass |
| `test_wb3_path6_iptables_zero_flags_loop_0_iterations` | `["iptables"]` | `N1->N3->N5->N6->N5->N8->N10->N11->N14->N15` | 9 / 14 (64%) | 9 / 16 (56%) | Outer: `1`; Inner: `0` | `["iptables"]` / Matched | Pass |
| `test_wb3_path7_iptables_disallowed_flag_raises` | `["iptables", "-F"]` | `N1->N3->(N5->N6)x2->N5->N8->N10->N11->N12->N13->N15` | 10 / 14 (71%) | 10 / 16 (63%) | Outer: `>1`; Inner: `1` | `GuardrailViolation` / Matched | Pass |
| `test_wb3_path8_iptables_safe_flags_loop_gt1_iterations` | `["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-j", "DROP"]` | `N1->N3->(N5->N6)x7->N5->N8->N10->(N11->N12)x6->N11->N14->N15` | 10 / 14 (71%) | 11 / 16 (69%) | Outer: `>1`; Inner: `>1` | Returns `argv` / Matched | Pass |
| `test_wb3_path9_non_iptables_multi_arg_outer_loop_gt1` | `["ps", "-ef"]` | `N1->N3->(N5->N6)x2->N5->N8->N10->N14->N15` | 8 / 14 (57%) | 8 / 16 (50%) | Outer: `>1` | `["ps", "-ef"]` / Matched | Pass |

- **Minimal 100% Set:** Combining all 9 basis-path tests (`test_wb3_path1..9`) achieves **100% Statement Coverage**, **100% Branch Coverage**, and **100% Loop Coverage** (`0`, `1`, and `>1` iterations).

---

## Phase 4: Automated Unit Testing, Mocking & Integration Tests

### 1. Existing Repository Baseline Execution
Before and after the latest `git pull` (`4066834 Merge pull request #21 from NoohaShehab/Mahmoud`), the existing test suites across all layers were executed verbatim:
- **Backend (`cd backend; .\.venv\Scripts\python.exe -m pytest tests -q --ignore=tests/test_qa_blackbox_guardrails_auth.py --ignore=tests/test_qa_whitebox_basis_paths.py --ignore=tests/test_qa_mocking_workflows.py`):**
  - Result: **`487 passed, 17 failed, 7 skipped, 10 warnings in 60.40s`** (the 7 skipped are `tests/integration/` when `TEST_DATABASE_URL` is unset; the 17 pre-existing failures are documented in Phase 6).
- **Rules Normalizer (`cd rules; ..\backend\.venv\Scripts\python.exe -m pytest normalizer/test_normalizer.py -q`):**
  - Result: **`4 passed in 0.08s`**.
- **Frontend (`cd frontend; npm.cmd run typecheck`):**
  - Result: **`tsc --noEmit` exited with code `0`** (0 TypeScript errors).

### 2. New QA Suites Implemented
Three new test modules were created in `backend/tests/` strictly following the **AAA Pattern** (`# Arrange`, `# Act`, `# Assert`), testing public interfaces in isolation, and demonstrating xUnit/Mockito features:
- `backend/tests/test_qa_blackbox_guardrails_auth.py` — EP/BVA/security/latency tests, module & per-test `yield` setup/teardown fixtures, `@pytest.mark.skip` (Linux-only live `iptables` execution), and `time.perf_counter()` SLA check.
- `backend/tests/test_qa_whitebox_basis_paths.py` — All 17 basis-path tests for `hash_password`, `decode_token`, and `validate_shell_command`.
- `backend/tests/test_qa_mocking_workflows.py` — Decision Table & `unittest.mock` (`AsyncMock`, `MagicMock`, `patch`) isolation tests for `users.service.set_status`, `response.planner.plan_deterministic`, `queue.ingestion.submit_alert` (updated with an async `redis.pipeline(transaction=True)` context-manager mock for `_refresh_dedup_ttl` / `_delete_dedup_if_owner`), and `auth.throttle.LoginThrottle` (demonstrating `return_value`, `side_effect`, `assert_called_once_with`, `assert_not_called`, and `call_count`).

### 3. Execution Proof (New QA Suites)
**Command:**
```powershell
cd backend
uv run --extra dev --with pytest-cov pytest tests/test_qa_blackbox_guardrails_auth.py tests/test_qa_whitebox_basis_paths.py tests/test_qa_mocking_workflows.py --cov=app.modules.tool_management.guardrails --cov=app.modules.auth.security --cov=app.modules.auth.throttle --cov=app.modules.users.service --cov=app.modules.queue.ingestion --cov=app.modules.agents.response.planner --cov-branch --cov-report=term-missing --cov-report=html:../htmlcov -q
```
**Output:**
```text
.......................................................s................ [ 81%]
................                                                         [100%]
87 passed, 1 skipped in 35.42s
```

---

## Phase 5: Code Coverage Report (JaCoCo Equivalent)

**HTML Report Generated:** `htmlcov/index.html`

| Module / File | Total Statements | Missed Statements | Statement Cov (%) | Total Branches | Partial/Missed Branches | Branch Cov (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `app/modules/auth/security.py` | 43 | 0 | **100.0%** | 12 | 0 | **100.0%** |
| `app/modules/auth/throttle.py` | 39 | 0 | **100.0%** | 8 | 0 | **100.0%** |
| `app/modules/tool_management/guardrails.py` | 83 | 0 | **100.0%** | 42 | 0 | **100.0%** |
| `app/modules/queue/ingestion.py` | 150 | 47 | 68.7% | 58 | 20 | 60% combined |
| `app/modules/agents/response/planner.py` | 92 | 47 | 48.9% | 26 | 0 | 45% combined |
| `app/modules/users/service.py` | 81 | 47 | 42.0% | 36 | 1 | 37% combined |
| **TOTAL (QA Suites Only)** | **488** | **141** | **71.1%** | **182** | **21** | **67% combined** |

### Gap Analysis & Closure
- **Closed to 100%:** Initial coverage runs revealed 1 missed line in `security.py` (L57: `create_access_token` with empty secret) and 1 missed line in `guardrails.py` (L80: empty token in `ACTION_PROTECTED_CIDRS`), plus `LoginThrottle.state()` in `throttle.py`. Additional test cases were added to close all three modules to **100% Statement & 100% Branch Coverage**.
- **Remaining Uncovered Lines:**
  - `queue/ingestion.py`: Newly added source-doc idempotency (`_extract_source_alert_doc_id` / `SOURCE_IDEM_KEY_PREFIX`), `WatchError` retry branches in `_refresh_dedup_ttl` / `_delete_dedup_if_owner`, `_append_dedup_alert_with_retry` sleep loop, `repository` Postgres conflict re-lookup, and IPv4/unknown target fallback in `build_dedup_key`.
  - `response/planner.py`: LLM-assisted `CONTAINMENT_REVIEW` and `_heuristic_containment_plan` fallback paths (only `plan_deterministic` was targeted in the Decision Table suite).
  - `users/service.py`: `seed_initial_admin`, `create_user`, `list_users`, and `delete_user` (only `set_status` was targeted in the Decision Table suite; the other functions are exercised in `backend/tests/test_users.py`).

---

## Phase 6: Reproducibility & File Manifest

### 1. Created / Updated Files
- `backend/tests/test_qa_blackbox_guardrails_auth.py` (new)
- `backend/tests/test_qa_whitebox_basis_paths.py` (new)
- `backend/tests/test_qa_mocking_workflows.py` (new)
- `htmlcov/` (generated HTML branch coverage report)
- `TESTING_REPORT.md` (this report)

### 2. Reproducibility Commands
```powershell
# Run the new QA test suites + regenerate HTML branch coverage report
cd backend
uv run --extra dev --with pytest-cov pytest `
  tests/test_qa_blackbox_guardrails_auth.py `
  tests/test_qa_whitebox_basis_paths.py `
  tests/test_qa_mocking_workflows.py `
  --cov=app.modules.tool_management.guardrails `
  --cov=app.modules.auth.security `
  --cov=app.modules.auth.throttle `
  --cov=app.modules.users.service `
  --cov=app.modules.queue.ingestion `
  --cov=app.modules.agents.response.planner `
  --cov-branch --cov-report=term-missing --cov-report=html:../htmlcov -v

# Run rules normalizer tests
cd rules
..\backend\.venv\Scripts\python.exe -m pytest normalizer/test_normalizer.py -q

# Run frontend TypeScript check
cd frontend
npm.cmd run typecheck
```

### 3. Pre-Existing Issues & Bugs Uncovered in the Repository
Per QA policy, production code was **not** altered; the following real failures were observed when running the pre-existing `backend/tests/` suite (`17 failed, 487 passed, 7 skipped`):
1. **`tests/test_approvals_api.py` (4 failures) & `tests/test_response_agent.py` (2 failures):** `MockFindingsRepository.create_incident` and `get_incident` / `IncidentPersistenceService.set_recommendation_approval` are `async` coroutines, but the tests invoke them synchronously without `await` (`RuntimeWarning: coroutine '...' was never awaited`), causing `AttributeError` in API/agent approval flows.
2. **`tests/test_network_report.py` (2 failures), `tests/test_os_agent.py` (8 failures), & `tests/test_agent_llm_isolation.py` (1 failure):** LLM configuration tests fail (`ValueError` / `AssertionError`) against the current `llm.py` / `llm_config.py` defaults, model name normalization, and fallback chain behavior (e.g., `test_network_agent_uses_dedicated_key_even_for_groq`, `test_build_os_llm_requires_groq_key`, `test_build_os_llm_chain_uses_configured_fallbacks`, `test_network_llm_uses_groq_defaults`).
