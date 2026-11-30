# Phase 1 – Review findings

Sources:
- `/code-review` + `/python-review`, run through the ECC `python-reviewer` agent over every in-scope `.py` file (IDs **P**).
- ECC `security-reviewer` agent over app.py, auth_service.py, email_verification.py, notification_service.py, settings_api.py, capture_session_api.py and runtime_observer_api.py (IDs **S**).
- A manual review of `templates/index.html` (IDs **U**).
- The Phase 0 run (IDs **B**).

Every row was checked against the code. Where the reviewers reported the same problem it is merged into one row, with the duplicate ID in brackets. Line numbers refer to commit `d6273c2`.

Frozen = sniffer.py, detect.py, risk_engine.py, incident_manager.py, policy_engine.py, firewall.py, the model/scaler/manifest files, and the exe build files.

## Backend – bugs / performance / security

| ID | file:line | severity | type | problem | fix | touches frozen code? |
|---|---|---|---|---|---|---|
| P1 | firewall.py:156-161, policy_engine.py:35-41, app.py:1572 | critical | bug | `execute(policy)` reads `policy.src_ip`/`policy.dst_ip`, but `PolicyDecision` has neither field. `dst_ip` is always None, so no BLOCK/TEMP_BLOCK ever creates a firewall rule. `firewall_status` is always `NOT_BLOCKED` and `/api/firewall/blocks` stays empty. The rule is also built `dir=out remoteip=<dst>`. | Pass the attacker IP explicitly and build an inbound rule. This switches on real enforcement. | **yes** |
| B1 [P10] | app.py:782-816 (`health`), detect.py:2026-2031 | high | perf | `/api/runtime/health` calls `detect.ai_status()` while holding `state_lock`. On a cold process this lazily imports TensorFlow and loads the model inside the HTTP request: 19 s measured, over 30 s in the first run. Meanwhile `start()`, `stop()` and `running` all block. | Warm the models in a background thread at startup. Read the status outside `state_lock`, and while the warm-up runs report `ai_available=false, ai_error="AI models loading"` (same shape). | no (app.py only) |
| P2 [S1] | app.py:1360, network_identity.py:54-83 | high | perf | `get_local_ips()` (hostname DNS lookup + 2 UDP probes) runs for every endpoint-touching packet. capture_session.py:359/426 also call it per packet. On a slow resolver this stalls the sniffer thread. | Add a process-wide TTL cache (5 s) and use it from the packet path. | no |
| P3 | app.py:1345, protected_endpoint_registry.py:23-29 | high | perf | `active_protected_ips()` opens a SQLite connection and runs a 3-table join for every packet. | Add a 2 s TTL cache, invalidated on any endpoint add/update/delete. | no |
| P4 | event_bus.py:88-97, soc_store.py:118-139 | high | perf | Every published event (about 5 per attack packet) is written synchronously to SQLite on the sniffer thread, with one connection and a full-sync commit per event. | Use a bounded queue plus one background writer thread that batches the inserts, with `synchronous=NORMAL`. | no |
| P5 | soc_store.py:55-75 | high | perf | The `events` table has no retention, so it grows forever. | Purge rows older than 30 days and enforce a row cap (both env-configurable). Run it from the writer thread. | no |
| P7 | capture_session.py:56-71 | high | perf | Every DB call (several per packet while a capture runs) re-runs `mkdir`, `PRAGMA journal_mode=WAL` and `foreign_keys` on a fresh connection. | Run the mkdir and the WAL pragma once per DB path. Per-connection: `foreign_keys` only. | no |
| P9 | detect.py:366-368 (and :442-444) | high | bug | `scaler.transform(np.array(...))`. If the scaler was fitted on a DataFrame, every prediction logs "X does not have valid feature names, but MinMaxScaler was fitted with feature names". The current `scaler.pkl` was refit without names, but `scaler_test.pkl`/re-training produce named scalers. | Build a DataFrame with the `feature_names.json` columns when the estimator has `feature_names_in_`, otherwise keep the ndarray. Add an equivalence test. | **yes** |
| P11 [S4] | settings_api.py:26 | high | bug | `from auth_store import auth_store`: the module does not exist, so `GET/PUT /api/settings` always returns 500. | Inject `auth_store` from app.py into the blueprint. | no |
| P12 | app.py:528-534 | high | bug | `asset_inventory.upsert(local_ip, ..., ip=local_ip)` raises `TypeError: multiple values for argument 'ip'` on every endpoint registration (seen in the Phase 0 log), so the asset inventory is never updated. | Drop the duplicate `ip=` keyword. | no |
| P13 [S2] | app.py:1270-1276, 1607-1614; notification_service.py:74-77 | high | perf | Incident e-mails (SMTP connect + STARTTLS + login, 10 s timeouts) are sent inline on the sniffer thread. A slow SMTP server stalls packet processing. | Send on a single background worker. `mark_alert_sent` and `alert.sent` run when delivery succeeds, and an in-flight guard prevents duplicate mails. | no |
| P6 | incident_manager.py:217-257, 307 | high | perf | `_persist()` runs on every attack packet, holding the incident lock while it does a full-sync SQLite commit. `list_active()` (polled) waits on the same lock. | Dirty-flag plus a periodic flusher. | **yes** |
| P8 | firewall.py:57-100, 139-204 | high | perf | When enforcement works, each `execute()` runs 1 `add rule` plus 5 `netsh show rule` subprocesses on the sniffer thread, with no dedup and no TEMP_BLOCK expiry. Today it is masked by P1. | Dedup, parse a single `show rule`, use a worker, add an expiry scheduler. | **yes** |
| P14 | flow_tracker.py:116-119, 141, 201-223, 343 | high | perf | The per-flow length/gap lists are unbounded and re-summed on every packet (O(n²) per flow), and `_flows` has no size cap. | Running sums, `deque(maxlen)`, LRU cap. These values feed the model's features. | no (but feeds detection) |
| P15 | sniffer.py:150-159, app.py:1294 | high | perf | The whole pipeline runs inline in Scapy's sniff thread, with no queue. | Bounded queue plus a worker. | **yes** (sniffer.py) |
| S3 | email_verification.py:59, 97; notification_service.py:75 | medium | security | `starttls()` is called without an SSL context, so the server certificate and hostname are not verified. The SMTP password and verification codes can be intercepted. | `starttls(context=ssl.create_default_context())`, through one shared helper. | no |
| S5 | app.py:99-118 | medium | security | There is no Host or Origin check. Another local web page can send state-changing requests with the Lax cookie (all localhost ports are same-site), and DNS rebinding can read responses. | Use `before_request`: allow only loopback Host names. For unsafe methods, reject a cross-origin `Origin` with 403. | no |
| S6 [P24] | app.py:252-265, auth_service.py:263-268 | medium | security | Login has no throttling, so passwords can be brute-forced without limit. Unknown e-mails skip the hash check, which leaks a timing difference. | Add an in-memory failure limiter per IP+e-mail (429 after 10 failures in 5 min) and a dummy hash check for unknown users. | no |
| S7 | app.py:172-234 | medium | security | Register and resend have no rate limit, and each call sends an e-mail to a caller-chosen address (mail-bombing, SMTP quota). | Per-client limiter: 5 per 10 min, returns 429. | no |
| S8 | runtime_observer_api.py:37-53, app.py:463-482 | medium | security | Any authenticated user can start or stop the shared capture runtime, or reset detection state, which affects every tenant. | Admin role gate. | no |
| P16 | incident_manager.py:414-416, app.py:312-316, 347-351 | medium | perf | Incidents never leave ACTIVE. `list_active()` returns up to 1000 `to_dict()` copies per call, twice per poll. | Auto-close idle incidents and filter before copying. | **yes** (incident_manager) |
| P17 | app.py:358-380, 490-492 | medium | perf | `GET /api/endpoints` (polled every 5 s) re-enumerates the Scapy/psutil interfaces every time, at about 195 ms per call standalone. | 10 s cache. `/api/endpoints/detect` forces a refresh. | no |
| P18 | dashboard_state.py:80-84, 299-326 | medium | perf | `_copy_filtered` copies every matching record (up to 2000) before sorting and slicing to `limit`. The snapshot copies about 4,500 dicts under the global lock that the sniffer also uses, just to count them, and builds an `active_incidents` list that app.py throws away. | Filter references, sort, slice, then copy only the returned rows. Count without copying. Output is identical (equivalence test). | no |
| P19 | dashboard_state.py:308-313 | medium | bug | `total_packets`/`total_attacks` are capped by the deque sizes (2000/1000), so they are recent-window counts presented as totals. | Monotonic counters or relabel. | no |
| P20 [S17] | auth_service.py:86-141, 272-288 | medium | perf | There is no index on `protected_ips(ip_address,is_active)` / `endpoints(local_ip)`, which the per-packet queries use. Expired or used `user_tokens` rows are never purged, so the table grows on every login. | Add the indexes, and purge tokens at startup and periodically. | no |
| P21 | connection_tracker.py:59-88, 149 | medium | perf | `prune_expired()` runs on every new flow (O(n), and a sort above 5000). | Timer- or N-based pruning. | no (but changes legitimacy-gate timing) |
| P22 [S16] | capture_session_api.py:171-185 | medium | perf | Downloads read the whole PCAP/DOCX/XLSX into memory (`BytesIO(read_bytes())`). | `send_file(path)`. | no |
| P23 [S13] | auth_service.py:509-519, 297-335 | medium | bug | Token consumption is SELECT-then-UPDATE in autocommit mode, so two concurrent redemptions can both succeed. The endpoint cross-tenant check and the upsert are not atomic. | `UPDATE ... WHERE used_at IS NULL` and check `rowcount`; `BEGIN IMMEDIATE` around the endpoint registration. | no |
| P25 [S9] | app.py:136-140 | medium | bug | `auth_user()` runs `import app` on every request. Started as `python app.py`, the first request re-executes the whole module as `app`: a second Flask app, `AIIDPSApplication` and `AuthStore`, and `recover_incomplete_sessions()` runs again. | Use the module-global `auth_store`. | no |
| P26 | runtime_config.py:18-24, app.py:1572 | medium | bug | `firewall_enabled`, `ai_threshold`, `alert_severities` and other config values are validated but never read. | Wire them in or remove them. | no (changes enforcement) |
| P27 | soc_store.py:196-216 | medium | perf/bug | The search `LIKE '%q%'` does not escape `%`/`_`, and the tenant query cannot use an index for `ORDER BY timestamp DESC, id DESC`. | Escape the LIKE wildcards (`ESCAPE '\'`) and add a `(timestamp, id)` index. | no |
| P28 | capture_session.py:295-309 | medium | bug | The `sessions` row is inserted before `_PcapWriter` opens. If the open fails, an ACTIVE row is left that is not in memory until the next restart. | Open the writer first, then insert. | no |
| S10 | auth_service.py:422-430, settings_api.py:35 | low | bug | `bool("false")` is True, and a list payload causes a 500. | Accept only real booleans and a dict body. | no |
| S11 | app.py:453, 481, 525; capture_session_api.py:79 | low | security | Raw `str(exc)` is returned to the client. | Return a generic message and log the detail. | no |
| S12 | app.py:520-581 | low | bug | `interface_name/type/status` are not type-checked, and any `status` string is accepted. | Validate them. | no |
| S14 / S15 | auth_service.py:164, 198-208, 267 | low | security | Account enumeration through the register/resend responses, and a login timing difference. The timing part is fixed with S6. | Generic responses. | no |
| S18 | app.py:834, 1635 | low | perf | A full traceback is logged for every failing packet, flooding the rotating log. | Rate-limit it. | no |
| S19 | app.py:917-919 | low | bug | An endpoint change restarts a runtime that the user explicitly stopped. | Add a user-stopped flag. | no |
| P29 | app.py:243-246 | low | bug | DB errors during verify-email are reported as "invalid token". | Catch `sqlite3.Error` and return 503. | no |
| P30 | app.py:1123-1132, protected_endpoint_registry.py:68-72 | low | bug | `find_endpoint_match` does not exist, so those branches are dead and `endpoint_id` is always None. | Implement it or delete the branches. | no |
| P31 | detect.py:337, 413 | low | security | `pickle.load` reads paths that come from env vars. | Hash-verify against the manifest. | **yes** |
| P32 | Build_exe.py:102-106 | low | security | The build copies `.env` and `data/` (account DBs) into `dist/`. | Ship `.env.example`. | **yes** (exe build) |
| P33 | launcher.py:65-69 | low | bug | If `import app` fails, `chipi` is unbound and the bare `except` hides it. | Initialise it and exit non-zero. | **yes** (exe build) |
| P34 | sniffer.py:178 | low | perf | The `__main__` demo busy-spins. | `sleep`. | **yes** |
| P35 | network_identity.py:54-83 | low | bug | `get_local_ips()` misses the addresses of secondary NICs. | Use psutil enumeration. Changes legitimacy decisions. | no (feeds firewall/gate) |

## Dead code / unused imports (grep-verified by python-reviewer)

| ID | file:line | severity | type | problem | fix | touches frozen code? |
|---|---|---|---|---|---|---|
| D1 | settings_api.py:10, email_verification.py:13, notification_service.py:12, network_identity.py:193 | low | perf | Unused imports or variables (`Any`, `Optional`, `Optional`, `local_ips`). | Remove them. | no |
| D2 | app.py:702, 1068-1083, 1655-1657; app.py:751/1296 (`last_packet_for_capture`) | low | perf | `_resolve_capture_interface`, `record_to_capture_sessions` and `_sniffer` are unreferenced. `last_packet_for_capture` keeps the last packet alive and is only read by the dead method. | Remove them, after a grep across tests and tools. | no |
| D3 | app_packet_pipeline_replacement.py | low | bug | An unused snippet file causes 26 of the 32 baseline flake8 errors. | Move it to `_attic/`. | no |
| D4 | firewall.py:19, detect.py:60, 322, 355; sniffer.py:97, 134 | low | perf | Unused imports or globals in frozen files. | Leave them (frozen). | **yes** |

## Dashboard – templates/index.html (manual review)

| ID | file:line | severity | type | problem | fix | touches frozen code? |
|---|---|---|---|---|---|---|
| U1 | templates/index.html:126 (`boot`) | high | bug | `boot()` calls `setInterval(refreshAll,5000)` on every login, so after logout and login the polling doubles each time. The capture, SOC and TI views add three more independent intervals. | One self-scheduling `setTimeout` loop with an in-flight guard, started once. | no |
| U2 | templates/index.html:126 (`api`, `refreshAll`) | high | ui | A 401 (expired session, server restart) only shows a "Refresh failed" toast every 5 s. The login panel is never shown and polling never stops. | Central 401 handling: stop polling, show the login panel with a message, resume after login. | no |
| U3 | templates/index.html:126 (`refreshAll`) | high | perf | Every 5 s it fires 9 requests (about 121 KB), including `/api/snapshot` (never read by the UI), `/api/auth/me` and the notification preferences. It then rebuilds every table and view with innerHTML, hidden ones included, plus 3 charts, even when nothing changed. That costs 1 long task per poll, up to 1.4 s at 4× CPU. | Fetch only what the visible view needs. Per-section signature (JSON string) and skip the render when unchanged. Render only the active view. `chart.update('none')`. | no |
| U4 | templates/index.html:126 (`renderPrefs` in poll) | medium | bug | The notification checkboxes are re-rendered from the server every 5 s, so a user's unsaved edits are wiped. | Load the preferences once and on view open, not in the poll. | no |
| U5 | templates/index.html:126 (`api`) | medium | perf | `fetch` has no timeout. A hung backend (for example B1) piles up requests forever. | `AbortController` with a 5 s timeout. | no |
| U6 | templates/index.html:126 | medium | perf | Polling continues while the tab is hidden. | Pause while `document.hidden` and refresh immediately when visible. | no |
| U7 | templates/index.html:9 | medium | security | `<script src="https://cdn.jsdelivr.net/npm/chart.js">` is unpinned (it pulls whatever is latest, a supply-chain risk) and render-blocking in `<head>`, costing 3.1 s of the 3.2 s load. Offline, `Chart` is undefined and `boot()` throws, so the dashboard never loads. | Pin `chart.js@4.4.1` with `defer`, and guard `typeof Chart`. | no |
| U8 | templates/index.html:8, 51, 52, 53; static/assets/chipi-logo.jpg, static/img/chipi-logo.png | medium | perf | The same 1.1 MB image is used as favicon and in 3 `<img>` tags (1.1 MB per cold load), and a duplicate PNG copy also exists. | Keep one file, resized to ≤ 50 KB. | no |
| U9 | templates/index.html:53 | medium | ui | There is no connection or auth status indicator: a dead backend looks identical to "no data". | Add a status pill in the topbar (Live / Reconnecting / Offline / Signed out) and a logout button in the topbar. | no |
| U10 | templates/index.html:126 (`renderDashboard`) | low | perf | `riskChartFull.update()` runs with animation on every poll. | `update('none')`. | no |
| U11 | templates/index.html:126 (`boot`) | low | ui | The "Interfaces detected" toast appears on every login and page load. | Only toast on a manual detect. | no |
| U12 | templates/index.html:126 (`logout`) | low | ui | Logout leaves the previous user's data in the DOM and `APP`. | Clear the state on logout. | no |
