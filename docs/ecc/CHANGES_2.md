# ECC task 2 – CHANGES

Branch `ecc-optimisation`. Run end to end without operator input, following `docs/ecc/ECC_TASK_2.md`.
Nothing was pushed, `main` was not touched, and no history was rewritten. No real `netsh` command, packet capture or e-mail ran at any point: tests use a fake netsh runner or `dry_run`, the sniffer is the mock server's FakeSniffer, and SMTP is stubbed.

## Results

| | Before (task 1 end) | After |
|---|---|---|
| pytest | 90 passed, 1 skipped | **248 passed**, 2 skipped (the two opt-in Playwright tests) |
| Playwright E2E (`CHIPI_E2E=1`) | 1 test | **2 passed**. Test 1: register → verify → login → live numbers → logout → 401 → login panel. Test 2: login → DoS replay → incidents → drawer → resolve → firewall page → manual dry-run block → protected IP refused → unblock → layout at 1024 px |
| flake8 E9/F63/F7/F82 | 6 (pre-existing) | **6**, identical: 5 in untracked `dashboard_state.backup.py`, 1 in frozen `detect.py:378` |
| Long tasks while polling, 4× CPU throttle, 1 min, with live incidents and blocks | 0 (dashboard only) | **0** on dashboard, **0** on incidents, **0** on firewall |
| Dashboard over 3 min, unthrottled | load 1505 ms, 0 long tasks | load **376 ms**, KPIs ready 1672 ms, 0 long tasks, heap 4.3 → 5.4 MB, 938 DOM nodes, 245 API requests |
| Pipeline cost per new flow in a flood | ~15 ms in `connection_tracker.prune_expired` alone | **< 1 ms** (heap index; proven output-identical) |

Endpoint timings (mock server, 60 pps, 10 calls, average ms, run 1 / run 2): `/api/incidents` 6.7 / 6.4; `/api/incidents?status=active&limit=500` 8.4 / 7.2; `/api/firewall/status` 7.5 / 6.9; `/api/firewall/blocks` 8.6 / 7.8; `/api/snapshot` 20.9 / 11.5; `/api/auth/me` 18.8 / 5.6. The two runs differ mostly through machine noise; the first ran during the 40 s warm-up. The 9-call poll cycle was 94 / 90 ms, against 75 ms in task 1. The cycle now also carries incident summaries and firewall records.

## Problem 1 – Incidents never closed

Root causes found:
- Incidents never left ACTIVE. Activity after the 60 s dedup window opened a new incident and left the old one ACTIVE forever.
- `handle_reconnaissance` keyed each scan incident on the **probed destination port**, so one port scan opened one incident per alert. This, together with the first cause, is how the dashboard reached about 1000 MEDIUM incidents.
- On start-up, the loader iterated newest-first and overwrote the fingerprint index each time, so new detections went to the **oldest** ACTIVE duplicate.

Fixes (`incident_manager.py`, `app.py`):
- **Lifecycle.** ACTIVE becomes RESOLVED after `IDPS_INCIDENT_IDLE_SECONDS` (900) with no new detection. A background timer runs this every 30 s, never on the packet path. If the timer hasn't run yet, the next detection on that fingerprint resolves the idle incident first.
- **Lifetime cap.** One incident lasts at most `IDPS_INCIDENT_MAX_SECONDS` (3600). Later activity resolves it (`resolution=max_lifetime`) and opens a new incident with `previous_incident_id` set. A reopened incident's lifetime counts from the reopen.
- Activity on a RESOLVED fingerprint opens a new incident.
- **Start-up migration.** Persisted ACTIVE incidents older than the idle window become RESOLVED (`startup_migration`) and are saved. Older ACTIVE duplicates of a fingerprint are resolved as `superseded`.
- **Pruning.** At the cap, the oldest RESOLVED incidents go first and ACTIVE ones are never pruned. The warning when ACTIVE alone exceed the cap is rate-limited.
- `list_active()` is unchanged. New methods: `list_incidents(status, since, limit)`, `resolve`, `reopen` (refused with 409 when another ACTIVE incident holds the fingerprint), `archive_resolved(days, predicate)`, `claim_alert`, `claim_block_alert`.
- **Persistence** is fully write-behind. A change only marks the incident dirty. `flush()` runs from the lifecycle timer every 2 s and right after operator actions, serialised by a DB lock. So the packet thread never does SQLite I/O and an old snapshot can't overwrite a newer one. Also: WAL mode, and corrupt rows are skipped at start-up.
- **API.**
  - `GET /api/incidents?status=active|resolved|all&since=&limit=`. Without parameters the response is unchanged (`{incidents}` with ACTIVE only). With parameters it adds `summary.active`, `summary.last_24h` and totals.
  - `POST /api/incidents/<id>/resolve`, `POST /api/incidents/<id>/reopen`, `POST /api/incidents/archive-resolved {days=7}`.
  - All are tenant-scoped; archive only deletes the caller's visible incidents.

## Problem 2 – Firewall never blocked

Root cause: `execute(policy)` read IP fields that `PolicyDecision` didn't have, so it returned False every time. It also built `dir=out remoteip=<destination>` rules.

`firewall.py` was rewritten:
- **API.** `block_ip(ip, duration_seconds, reason, incident_id)`, `unblock_ip`, `list_blocks`, `status`. `execute(policy)` remains as a wrapper that blocks `policy.src_ip` and returns True only when the rule is verified. `app.py` calls `block_ip` with the attacker, which is the detection's `src_ip`.
- **Rule.** `netsh advfirewall firewall add rule name=CHIPI_BLOCK_<ip> dir=in action=block remoteip=<ip> enable=yes profile=any`. A same-named rule is deleted first, so there is never more than one rule per IP. Re-blocking only extends the expiry, never shortens it, and makes no netsh call.
- **Verification** is ONE `show rule` call, parsed for exists, enabled, Block, In and remote IP. A mismatched rule is deleted and reported as FAILED with the reason. On a non-English Windows, where the labels are localised, the rule is accepted when the exact rule name and the remote IP both appear in a successful `show rule`.
- **Never blocked (SKIPPED_PROTECTED):** local IPs, loopback, link-local, multicast, broadcast and reserved addresses, 0.0.0.0, default gateways, DNS servers and subnet broadcasts (read from `ipconfig /all`, read-only), registered endpoint IPs, and `IDPS_FIREWALL_ALLOWLIST`. IPs are canonicalised first: IPv6 zone IDs are rejected and IPv4-mapped addresses unwrapped. The worker repeats the check right before any netsh call.
- **Modes.** `IDPS_FIREWALL_MODE=enforce|dry_run|off`, default `dry_run`. In `dry_run` no subprocess is ever started.
- **enforce without Administrator:** status FAILED with the reason "CHIPI is not running as Administrator" and no netsh call. The firewall page shows it as a red banner. (The exe is built with `--uac-admin`.)
- **Worker.** All netsh work runs on one worker thread fed by a bounded queue of 256. A full queue gives FAILED immediately. Callers never wait, and firewall errors never reach packet processing. Refusals and failures for an IP are cached for 30 s, so a flood doesn't create a record or a netsh call per packet.
- **Persistence and expiry.** Blocks are stored in SQLite (`IDPS_FIREWALL_DB`). A sweep removes expired rules (EXPIRED) and retries a failed removal after 60 s. On restart, expired rules are deleted, live ones are checked with `show` and re-created if missing, and duplicate rows are superseded. Finished records older than 30 days are deleted.
- **Cap and cleanup.** `IDPS_FIREWALL_MAX_RULES` (100); beyond it, CAP_REACHED and alert only. `IDPS_FIREWALL_CLEANUP_ON_EXIT=false`; when true, every CHIPI rule is removed on clean shutdown.
- **Statuses:** BLOCKED, DRY_RUN, ALERT_ONLY, SKIPPED_PROTECTED, CAP_REACHED, FAILED, EXPIRED, UNBLOCKED, plus a transient **PENDING** (queued for the worker in enforce mode). PENDING is the one addition to the specified list. A late PENDING never overwrites the worker's final result on the incident. The status is stored on the incident as `firewall_status` and `blocked_until`, with `firewall_detail` holding the reason.
- **API.**
  - `GET /api/firewall/blocks`: the old keys (`timestamp, source_ip, destination_ip, protected_ip, action, duration_seconds, status, firewall_status, verified, error`) plus the manager's fields.
  - `GET /api/firewall/status`: mode, elevated, active_rules, cap, queue, allowlist, DDoS note.
  - `POST /api/firewall/block {ip, minutes, reason, incident_id}`: same safety checks, at most 24 h, at most 10 active manual blocks per user, 20 requests per 10 min. An IP already blocked under a rule the user can't see is refused.
  - `POST /api/firewall/unblock {ip}`.

## Problem 3 – Response policy (`policy_engine.RESPONSE_MATRIX`)

`NOTIFY` is the alert action: incident plus e-mail. The UI labels it ALERT. Durations are in seconds and can be overridden through the environment.

| Detection | Action | Duration (env) |
|---|---|---|
| Legitimate response on a locally-initiated flow | LOG | – |
| Anomaly detector only | LOG; NOTIFY if risk ≥ MEDIUM; **never blocks** | – |
| PortScan (RECONNAISSANCE) | NOTIFY; **≥ 3** recon events from the same source within 10 min → TEMP_BLOCK, `escalated=true` | 600 (`IDPS_BLOCK_RECON_SECONDS`) |
| DoS (ATTACK) | BLOCK (was "permanent") | 3600 (`IDPS_BLOCK_DOS_SECONDS`) |
| DDoS (ATTACK) | BLOCK each offending source, subject to the rule cap | 1800 (`IDPS_BLOCK_DDOS_SECONDS`) |
| BruteForce (ATTACK) | BLOCK | 3600 (`IDPS_BLOCK_BRUTEFORCE_SECONDS`) |
| BruteForce HIGH_RISK (metadata-only, capped at 0.72) | NOTIFY; **≥ 2** events from the same source within 10 min → TEMP_BLOCK, `escalated=true` | 900 (`IDPS_BLOCK_BRUTEFORCE_ESCALATED_SECONDS`) |
| WebAttack / Bot / Infiltration | NOTIFY; TEMP_BLOCK only if AI ≥ 0.90 **and** `detected_by` contains rule, behavior/behaviour or anomaly | 900 (`IDPS_BLOCK_CORROBORATED_SECONDS`) |
| Any other detection at MEDIUM or above (unlisted types included, even CRITICAL) | NOTIFY | – |
| LOW / INFO | LOG | – |

- `PolicyDecision` gains `src_ip`, `dst_ip`, `attack_type`, `classification`, `escalated` and `rule`; `to_dict` is additive.
- Escalation counters are kept per (row, source IP) in a sliding window, with a lock and a cap of 10,000 sources.
- **Events.** Reconnaissance and HIGH_RISK detections go through the policy once per new detect.py alert (`detection.new_alert`: a new event, an escalation, or every 60 s while it continues), not once per packet. ATTACK detections are evaluated per packet, as before.
- **HIGH_RISK.** detect.py reports these with `attack_type=None` and the label in `suspected_attack_type`. `handle_high_risk` uses that label for the incident and the policy. Risk level and score come from detect.py's own severity and fusion score, as reconnaissance already did. detect.py and risk_engine.py are unchanged.
- **E-mail.** At most one per incident per severity, plus one when a block happens (BLOCKED, or DRY_RUN in dry-run mode). The alert slot is claimed when the e-mail is attempted, not only when it is delivered. So an undelivered mail (no SMTP, recipient opted out) is retried once after 5 min rather than on every packet.
- An incident keeps its strongest action (BLOCK > TEMP_BLOCK > NOTIFY > LOG). A later alert-only event never hides an active block.

## Problem 4 – GUI

New `static/js/soc-response.js` (25 KB) and `static/css/soc-response.css` (6 KB), loaded `defer`; `templates/index.html` only gets hooks. Chart.js 4.4.1 is the only library. Task 1's single non-overlapping poller, render-on-change and hidden-view skipping are kept.

1. **Severity card.** A bar chart of "Active now" against "Last 24 h", plus a count table. Each count is a button that filters the incidents table (Active, or All since 24 h).
2. **Incidents table.**
   - Columns: Time, Source, Target, Attack, Classification, Severity, Risk, Action, Firewall, Status.
   - The Firewall badge shows BLOCKED with a live countdown, DRY-RUN, ALERT ONLY, FAILED with the reason as a tooltip, EXPIRED, PENDING, PROTECTED or CAP REACHED.
   - Filters: status (server-side), severity, attack type, and IP/ID search.
   - Rows are updated in place by `incident_id`, so there's no re-render or scroll jump. Changed rows flash briefly (no flash under reduced-motion).
3. **Drawer.** Timeline with first/last seen, packets, detection sources, AI confidence, policy decision and reason, firewall result and detail, and resolution. Buttons: Resolve/Reopen, and Block IP (with a duration) or Unblock IP. Escape closes it and focus returns to the row.
4. **Firewall page.**
   - Mode banner: ENFORCE in green, DRY-RUN in amber, OFF in grey, plus a red "Not running as Administrator" warning.
   - Active rule count against the cap, the active blocks with live remaining time, reason, linked incident and an Unblock button.
   - A manual block form, recent results, and the DDoS spoofing note.
5. **Alerts.** A toast for each new HIGH/CRITICAL incident or escalation and for each new block, capped per poll. A sound toggle (off by default, remembered per browser) plays a short WebAudio beep with no asset.
6. **Archive resolved:** a button with a confirmation dialog, deleting resolved incidents older than 7 days.
7. **Layout.** Verified at 1280 and 1024 px with no horizontal page scroll. At 1024 px the incident table scrolls inside its card, with compact time and "RECON" labels. Labels are for screen readers only where needed, the drawer is an `aria-labelledby` dialog, and toasts use `aria-live`.

## Problem 5 – Attack simulation

- `tools/attack_scenarios.py` defines portscan, portscan-repeat, dos, ddos, bruteforce, webattack and benign. Packets are pre-built from bytes, like sniffed packets.
- `tools/mock_server.py` additions:
  - `--scenario NAME` and `POST /__test__/scenario?name=` replay scenarios through the real pipeline. detect.py runs unchanged; only the clock it receives is simulated, and it stays monotonic afterwards.
  - `--firewall-mode dry_run|off|enforce-fake`, where enforce-fake uses an in-memory netsh, and `--not-admin`.
  - The guard that refuses any real netsh subprocess stays.
- `tests/test_response_matrix_e2e.py` asserts action and firewall status per scenario.

What detect.py actually produced (detect.py was not changed):

| Scenario | detect.py result | Response |
|---|---|---|
| portscan | RECONNAISSANCE / PortScan | NOTIFY, ALERT_ONLY ✔ |
| portscan-repeat | 3+ recon events | TEMP_BLOCK, `escalated`, DRY_RUN ✔ |
| dos (500 pps × 10 s) | ATTACK / DoS after ~4 s. **6 s × 400 pps stays SUSPICIOUS from a cold start**, which is detect's sustain threshold | BLOCK 60 min, DRY_RUN ✔ |
| ddos (25 sources, 2500 pps) | ATTACK / DDoS after ~3 s, but detect.py also labels **most flood packets "DoS"** (5000 DoS vs 1250 DDoS decisions). DoS and DDoS share one incident fingerprint (FLOOD). Each source is blocked; re-blocks only extend, so sources usually end at the DoS duration (60 min) rather than 30 min. A quiet lead-in before the flood averages the 10 s window down and stays below ATTACK | BLOCK per source, ≥ 20 sources DRY_RUN ✔ |
| bruteforce (SSH, 100 s) | **HIGH_RISK** (metadata only, 0.72 cap) from a cold start, which escalates to TEMP_BLOCK on the 2nd event. **ATTACK** once the AI layer is warm (full suite, live mock run), which gives BLOCK 60 min. The test accepts either and asserts the row that matches | ✔ |
| webattack (SQLi/XSS payloads) | **NORMAL**: neither the flow features nor the AI model flag these synthetic payloads | nothing; the test asserts the gate is never bypassed |
| benign | NORMAL | no blocks ✔ |

## Frozen code touched

**`connection_tracker.py`**, as a pure performance fix. Profiling the attack path showed `prune_expired` scanning every connection on every new flow, and sorting all 5000 once over the cap: about 15 ms per packet, over half of all processing in a flood. It now uses a lazily-invalidated min-heap of `(last_seen, insertion seq, key)`. That reproduces `sorted()`'s stable tie order exactly. `tests/test_connection_tracker_equivalence.py` runs the previous implementation side by side on random operations (timestamp ties, a clock going backwards, TTL gaps, over-cap) and asserts identical state and answers after every step. A new flow at the cap now costs under 1 ms.

Nothing else frozen was changed: detect.py, risk_engine.py, sniffer.py, flow_tracker.py, the model files, Build_exe.py, launcher.py and the spec are untouched. `python Build_exe.py --dry-run` still bundles `static/` (and the new files with it) and `templates/`. A full exe build was not run.

## Reviews (ECC agents) and decisions

The python-reviewer and security-reviewer both ran on the backend diff. Under the auto-approval rule, every critical, high and medium finding was fixed in `1730334`:
- IPv6 zone IDs reaching netsh or bypassing the protected check.
- Manual blocks able to exhaust the global rule cap (now a per-user quota and rate limit).
- An async netsh failure retried on every packet.
- SQLite I/O under the incident lock on the packet thread, and stale-snapshot overwrites.
- A late PENDING overwriting the final status.
- ipconfig possibly running on the packet thread.
- Netsh parsing that only worked in English, and rule removal retried every second.
- Dry-run unblock not updating the incident.
- Corrupt rows crashing start-up.
- The `1e999` overflow, unvalidated statuses and duplicate DB rows.

Not fixed, and why:
- **Spoofed source IPs (design risk).** DoS, DDoS and PortScan act on the packet's source address. A LAN attacker could spoof a third party and get it blocked. Mitigations in place: `dry_run` by default, the protected and allowlist checks, finite durations, and the rule cap. Before enforcing, put your router, NAS, domain controller and other infrastructure in `IDPS_FIREWALL_ALLOWLIST`.
- **One rule per IP shared by all users of the host.** A user who can see an automatic block may unblock it. Manual blocks are owner-only. This fits a single-host desktop IDS.
- **CSRF.** The existing Host/Origin guard and SameSite=Lax cookies already cover the new POST routes, so no extra token was added.
- **Low and style items:** the topbar title still says "Firewall Blocks", and SUSPICIOUS-only detections still only feed Live Traffic (LOG level, as before).

## Every file changed

| File | Why |
|---|---|
| `incident_manager.py` | Lifecycle, migration, prune order, list/resolve/reopen/archive, alert claims, write-behind persistence |
| `firewall.py` | Rewrite: manager, modes, safety, worker, persistence, expiry, cap, API |
| `policy_engine.py` | Table-driven matrix, new decision fields, escalation tracker |
| `app.py` | Shared `respond()` stage, HIGH_RISK handling, recon through the policy and recon fingerprint fix, firewall listener, new incident/firewall routes, background services start/stop |
| `connection_tracker.py` | Pure performance fix (heap-indexed prune), see above |
| `templates/index.html`, `static/js/soc-response.js`, `static/css/soc-response.css` | GUI (Problem 4) |
| `tools/attack_scenarios.py`, `tools/mock_server.py` | Scenarios, simulated clock, firewall modes |
| `tools/dashboard_perf.py`, `tools/bench_endpoints.py` | `--view`; benchmark the new polled endpoints |
| `.env.example` (new) | All new keys with defaults and comments |
| `tests/conftest.py` | Pins `IDPS_FIREWALL_MODE=dry_run` and an isolated firewall DB, whatever `.env` says |
| `tests/test_incident_lifecycle.py`, `test_firewall.py`, `test_policy_matrix.py`, `test_incident_firewall_api.py`, `test_response_matrix_e2e.py`, `test_connection_tracker_equivalence.py`, `tests/e2e/test_dashboard_e2e.py` | New tests: 158 new, plus the second E2E |
| `docs/ecc/ECC_TASK_2.md`, `docs/ecc/CHANGES_2.md` | Task and report |

## New environment variables (all in `.env.example`)

| Variable | Default |
|---|---|
| `IDPS_INCIDENT_IDLE_SECONDS` | 900 |
| `IDPS_INCIDENT_MAX_SECONDS` | 3600 |
| `IDPS_FIREWALL_MODE` | dry_run |
| `IDPS_FIREWALL_ALLOWLIST` | (empty) |
| `IDPS_FIREWALL_MAX_RULES` | 100 |
| `IDPS_FIREWALL_CLEANUP_ON_EXIT` | false |
| `IDPS_FIREWALL_DB` | data/firewall.db |
| `IDPS_BLOCK_DOS_SECONDS` | 3600 |
| `IDPS_BLOCK_DDOS_SECONDS` | 1800 |
| `IDPS_BLOCK_BRUTEFORCE_SECONDS` | 3600 |
| `IDPS_BLOCK_RECON_SECONDS` | 600 |
| `IDPS_BLOCK_BRUTEFORCE_ESCALATED_SECONDS` | 900 |
| `IDPS_BLOCK_CORROBORATED_SECONDS` | 900 |

## MANUAL TEST CHECKLIST – attack lab (Kali VM → host 192.168.56.1)

Preparation:
- [ ] On the Windows host, register 192.168.56.1 (the host-only adapter) as a protected endpoint. Check that Kali's IP (for example 192.168.56.101) is **not** in `IDPS_FIREWALL_ALLOWLIST`.
- [ ] First pass with `IDPS_FIREWALL_MODE=dry_run`. Second pass with `IDPS_FIREWALL_MODE=enforce`, starting `CHIPI-IDPS.exe` or `python app.py` **as Administrator**. The Firewall page must show a green ENFORCE banner and no red warning.
- [ ] Start once with enforce **without** Administrator: the red "Not running as Administrator" banner appears, and blocks show FAILED with that reason.
- [ ] Note the gateway and DNS addresses (`ipconfig /all`). Blocking them from the Firewall page must be refused as PROTECTED.

Attacks, with the expected result for each:
- [ ] `nmap -sS -p1-1000 192.168.56.1`: **one** PortScan incident (not one per port), RECON, ALERT, an e-mail, firewall ALERT ONLY.
- [ ] Repeat the nmap scan 3 times about 70 s apart, or run one scan lasting over 2 min: the same incident becomes TEMP_BLOCK, ESC, 10 min.
- [ ] `sudo hping3 -S --flood -p 80 192.168.56.1` for 15 s: DoS ATTACK, BLOCK 60 min, BLOCKED with a countdown, one block e-mail.
- [ ] `sudo hping3 -S --flood --rand-source -p 80 192.168.56.1`: DDoS. Expect alerts and per-source blocks up to the cap (CAP_REACHED after 100). The UI notes that spoofed sources make per-IP blocking only partially effective.
- [ ] `hydra -l admin -P rockyou.txt ssh://192.168.56.1` (needs OpenSSH on the host): BruteForce HIGH_RISK alert, then TEMP_BLOCK 15 min on the 2nd event. It may instead be ATTACK → BLOCK 60 min when the AI layer agrees.
- [ ] A web attack (`sqlmap -u "http://192.168.56.1/item?id=1"` against a test web server on the host): it should alert at most. A TEMP_BLOCK only appears with AI ≥ 0.90 and rule or anomaly agreement.

Firewall checks (enforce, elevated PowerShell):
- [ ] `netsh advfirewall firewall show rule name=CHIPI_BLOCK_192.168.56.101` shows Enabled Yes, Direction In, Action Block, RemoteIP 192.168.56.101/32. From Kali, `ping` and `nmap` now fail.
- [ ] On a non-English Windows, verification still reports BLOCKED (the fallback match on rule name and IP).
- [ ] Unblock on the Firewall page: the rule disappears from `show rule`, the status is UNBLOCKED, and Kali can connect again.
- [ ] Wait out a TEMP_BLOCK, or set `IDPS_BLOCK_RECON_SECONDS=60`: the rule is removed automatically and the incident shows EXPIRED.
- [ ] Restart CHIPI while a block is active: the rule survives and the countdown continues. Blocks that expired while CHIPI was down are removed.
- [ ] With `IDPS_FIREWALL_CLEANUP_ON_EXIT=true` and a clean shutdown (Ctrl+C), no `CHIPI_BLOCK_*` rules remain.

Incidents, UI and e-mail:
- [ ] 15 min after an attack stops, its incident moves to RESOLVED and "Active now" drops while "Last 24 h" keeps counting it.
- [ ] Existing `data/incidents.db` from before this change: on first start the old ACTIVE incidents are migrated to RESOLVED and the dashboard no longer shows about 1000.
- [ ] Real e-mail: at most one per incident per severity, plus one when it is blocked. No mail storm during a flood.
- [ ] The sound toggle beeps for a new HIGH/CRITICAL incident or a block. Archive resolved asks for confirmation.
- [ ] Full exe build in the environment that has PyInstaller and pywebview: `python Build_exe.py`. The exe uses `--uac-admin`, so it runs elevated as enforce mode needs. Remember it copies `.env` and `data/` into `dist/`.
