# CHIPI – ECC task 2: incident lifecycle, firewall enforcement, response policy, GUI

Run end to end WITHOUT asking me anything. Record every decision in docs/ecc/CHANGES_2.md.
Use the ECC agents/commands/skills in .claude/ (python-reviewer, security-reviewer, e2e-runner, refactor-cleaner, frontend skills).

## Workspace + safety rules (hard limits — same as task 1)
- Folder D:\ECC_IDPS, branch `ecc-optimisation` only (check with `pwd` and `git branch --show-current`, stop otherwise). Never push, never touch main, never rewrite history.
- Never open/print/commit `.env` or secrets. You may ADD new keys to `.env.example` (create it if missing).
- During development/tests: NEVER run real `netsh` / `New-NetFirewallRule` / Remove-NetFirewallRule, never start real packet capture, never send real email. Mock subprocess/netsh, the sniffer and SMTP. Use tools/mock_server.py for end-to-end runs.
- One logical change per commit. Keep pytest green (currently 90 passed).

## Scope change vs task 1
These files are now IN SCOPE and may change: app.py, firewall.py, policy_engine.py, incident_manager.py, templates/index.html, static/, dashboard_state.py, runtime_config.py, tools/, tests/.
STILL FROZEN: detect.py, risk_engine.py, sniffer.py, flow_tracker.py, connection_tracker.py, all model/scaler/manifest files, Build_exe.py, launcher.py, CHIPI-IDPS.spec. Do NOT change detection thresholds or scores.

## Problem 1 – Incidents never close (dashboard looks frozen)
Facts: MAX_INCIDENTS=1000; incidents stay ACTIVE forever; persisted in incidents.db and reloaded at start. The user's dashboard shows exactly 1000 (CRITICAL 0 / HIGH 7 / MEDIUM 982 / LOW 11) and never changes; new detections only update old incidents.
Fix:
1. Lifecycle ACTIVE → RESOLVED automatically when an incident has had no new detection for `IDPS_INCIDENT_IDLE_SECONDS` (default 900). Run from a background timer (every 30 s), not on the packet path.
2. Cap a single incident's lifetime at `IDPS_INCIDENT_MAX_SECONDS` (default 3600): after that, further activity from the same fingerprint opens a NEW incident (link it with `previous_incident_id`).
3. Activity on a fingerprint whose incident is RESOLVED opens a new incident.
4. Startup migration: incidents loaded from disk whose last_seen is older than the idle window become RESOLVED (persist it).
5. Pruning at the cap removes the oldest RESOLVED incidents first, never ACTIVE ones.
6. Keep `list_active()` behaviour/shape for existing callers; add `list_incidents(status, since, limit)`.
7. API: `GET /api/incidents?status=active|resolved|all&since=<epoch>&limit=` (default active, unchanged response shape when no params), `POST /api/incidents/<id>/resolve`, `POST /api/incidents/<id>/reopen`, `POST /api/incidents/archive-resolved` (deletes RESOLVED older than N days, default 7).
8. Severity distribution on the dashboard = ACTIVE incidents ("Active now") plus a second series "Last 24 h" (all incidents with last_seen in the past 24 h).
Tests: idle resolve, lifetime split, resolved → new incident, migration, prune order, API shapes.

## Problem 2 – Firewall never blocks
Facts: app.py calls `execute(policy)`; PolicyDecision has no IP fields, so firewall.py logs "missing destination IP" and returns False every time. Rules are also built `dir=out remoteip=<dst>`; the attacker must be blocked INBOUND by source IP.
Rewrite firewall enforcement:
1. API: `block_ip(ip, duration_seconds, reason, incident_id)`, `unblock_ip(ip)`, `list_blocks()`, `status()`. Keep `execute(policy)` working as a thin compatibility wrapper, but app.py must call the new API with the attacker IP (= detection src_ip; for inbound attacks the attacker is the source).
2. Rule: `netsh advfirewall firewall add rule name=CHIPI_BLOCK_<ip> dir=in action=block remoteip=<ip> enable=yes profile=any`. One rule per IP (dedup); re-blocking an already-blocked IP only extends its expiry. Verify with ONE `show rule` call and parse it (exists, enabled, Block, In, remote IP).
3. Never block (refuse + log + status SKIPPED_PROTECTED): local IPs, loopback, link-local, multicast, broadcast, 0.0.0.0, default gateway(s), configured DNS servers, any registered/protected endpoint IP, and `IDPS_FIREWALL_ALLOWLIST` (comma-separated IPs/CIDRs).
4. Modes via `IDPS_FIREWALL_MODE`: `enforce` | `dry_run` | `off`. Default `dry_run` (records "would block" without touching Windows Firewall). Add it to .env.example with a comment.
5. If mode=enforce and the process is not elevated (Administrator), do not attempt netsh: status FAILED with reason "CHIPI is not running as Administrator"; show this in the UI.
6. Run all netsh work on ONE background worker thread with a bounded queue — never on the packet thread. Never let firewall errors break packet processing.
7. Expiry: a scheduler removes rules whose expiry passed (TEMP blocks). Persist blocks in SQLite (ip, reason, incident_id, attack_type, created_at, expires_at, status, mode) so they survive restart; on startup reconcile: delete expired CHIPI_BLOCK_* rules, re-arm timers for the rest.
8. Rule cap `IDPS_FIREWALL_MAX_RULES` (default 100). Beyond the cap: no new rule, status CAP_REACHED, alert only.
9. Optional `IDPS_FIREWALL_CLEANUP_ON_EXIT` (default false): remove all CHIPI_BLOCK_* rules on clean shutdown.
10. Firewall status values: BLOCKED, DRY_RUN, ALERT_ONLY, SKIPPED_PROTECTED, CAP_REACHED, FAILED, EXPIRED, UNBLOCKED. Store on the incident (`firewall_status`, plus `blocked_until`).
11. API: `GET /api/firewall/blocks` (keep existing response keys, add fields), `GET /api/firewall/status` (mode, elevated, active rule count, cap), `POST /api/firewall/unblock` {ip}, `POST /api/firewall/block` {ip, minutes, reason} (manual block, same safety checks).
Tests: mocked subprocess — exact netsh args (dir=in, remoteip=attacker), dedup/extend, protected-IP refusal, dry_run makes zero subprocess calls, not-elevated path, cap, expiry removal, restart reconcile, worker never blocks caller.

## Problem 3 – Response policy: decide BLOCK vs ALERT per attack
Implement in policy_engine.py as a clear, table-driven matrix (one dict/config object, durations env-overridable). Give PolicyDecision the fields `src_ip`, `dst_ip`, `attack_type`, `classification`, `escalated` (bool). Escalation counters (per source IP, sliding window) live in policy_engine with a lock and a size cap.

| Detection | Action |
|---|---|
| PortScan (RECONNAISSANCE) | ALERT (incident + email). If the SAME source produces ≥ 3 recon events within 10 min → TEMP_BLOCK 10 min (`escalated=true`). |
| DoS (ATTACK) | BLOCK 60 min (`IDPS_BLOCK_DOS_SECONDS`, default 3600). Replace the old "permanent" block. |
| DDoS (ATTACK) | Block each offending source for 30 min (`IDPS_BLOCK_DDOS_SECONDS`), subject to the rule cap. Note in the UI that spoofed sources make per-IP blocking only partially effective. |
| BruteForce ATTACK | BLOCK 60 min. |
| BruteForce HIGH_RISK (metadata-only, capped at 0.72) | ALERT; ≥ 2 such events from the same source within 10 min → TEMP_BLOCK 15 min. |
| WebAttack / Bot / Infiltration | ALERT. TEMP_BLOCK 15 min only if AI confidence ≥ 0.90 AND at least one non-AI source agrees (detected_by contains "rule", "behavior"/"behaviour" or "anomaly"). |
| Anomaly only | LOG; ALERT if risk level ≥ MEDIUM. Never block. |
| Any other MEDIUM | ALERT. LOW/INFO → LOG. |
| Legitimate response on locally-initiated flow | LOG (keep existing rule). |

- Wire app.py so recon events (handle_reconnaissance) and HIGH_RISK detections also go through the policy (today they never reach it), without changing what detect.py produces.
- Per-incident alert e-mails must not spam: max one e-mail per incident per severity, plus one when a block happens.
- Tests: one test per matrix row, plus the escalation windows.

## Problem 4 – Better GUI (templates/index.html, static/)
Keep the existing dark SOC look, the auth flow and the task-1 performance work (single poller, render-on-change, hidden views not rendered). Improve:
1. Severity card: "Active now" vs "Last 24 h", correct counts, click a severity to filter the incidents table.
2. Incidents table: columns Time, Source, Target, Attack, Classification, Severity, Risk, Action (ALERT/TEMP_BLOCK/BLOCK), Firewall (badge: BLOCKED with countdown, DRY-RUN, ALERT ONLY, FAILED + reason tooltip, EXPIRED), Status. Filters: status (Active/Resolved/All), severity, attack type, search by IP. Update rows in place (no full re-render, no scroll jump); briefly highlight rows that changed.
3. Incident detail drawer: timeline (first/last seen, packets, detection sources, AI confidence, policy decision and reason, firewall result), buttons Resolve / Reopen / Block IP / Unblock IP.
4. Firewall page: mode banner (ENFORCE green / DRY-RUN amber / OFF grey) and a red "Not running as Administrator" warning when relevant; active blocks with remaining time, reason, linked incident; Unblock button; manual block form; rule count vs cap.
5. Live alert toast + small sound toggle (off by default) for new HIGH/CRITICAL incidents and for every new block.
6. "Archive resolved" button with a confirmation dialog.
7. Responsive down to 1280 px and usable at 1024 px; consistent spacing; accessible colour contrast; no new heavy libraries (Chart.js 4.4.1 only).
Measure again with tools/dashboard_perf.py: no long tasks during polling at 4× CPU throttle may be introduced.

## Problem 5 – Attack simulation in the mock runner
Extend tools/mock_server.py with `--scenario portscan|portscan-repeat|dos|ddos|bruteforce|webattack|benign` that feeds synthetic packets through the REAL pipeline (detect → risk → incident → policy → firewall in dry_run/mocked). Add tests/test_response_matrix_e2e.py asserting the expected action and firewall status per scenario. If detect.py does not produce the expected label for a synthetic scenario, record it in CHANGES_2.md instead of changing detect.py.

## Verify + report
- pytest (all green), flake8 E9/F63/F7/F82, Playwright E2E (login → incidents → resolve → firewall page → manual dry-run block → unblock).
- docs/ecc/CHANGES_2.md: files changed, the final policy matrix, every new env variable with default, test results, and a MANUAL TEST CHECKLIST for the real attack lab (Kali VM → host 192.168.56.1).
- Final summary ≤ 10 lines + `git log --oneline` of the new commits.
