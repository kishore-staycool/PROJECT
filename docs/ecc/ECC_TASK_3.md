# CHIPI – ECC task 3: stale DRY_RUN blocks, permanent blocks for severe DoS, block times in the UI, better risk graph

Run end to end WITHOUT asking me anything. Record decisions in docs/ecc/CHANGES_3.md.
Use the ECC agents/skills in .claude/ (python-reviewer, security-reviewer, e2e-runner, frontend skills).

## Rules (same hard limits as tasks 1 and 2)
- Folder D:\ECC_IDPS, branch `ecc-optimisation` only. Check `pwd` and `git branch --show-current`. Never push, never touch main, never rewrite history.
- Never open/print/commit `.env`. New settings go into `.env.example`.
- Tests: NEVER run real netsh/New-NetFirewallRule, real packet capture or real e-mail. Mock them. Keep pytest green (currently 248 passed).
- STILL FROZEN: detect.py, risk_engine.py, sniffer.py, flow_tracker.py, all model/scaler/manifest files, Build_exe.py, launcher.py, CHIPI-IDPS.spec.
- One logical change per commit.

## Problem 1 – Bug: a stale DRY_RUN record stops real blocking (user symptom: "it keeps coming dry_run")
Facts (firewall.py `block_ip`): when an ACTIVE record already exists for the IP, the code only extends its expiry and returns `record.status/record.mode` – whatever mode the record was created in. Records are persisted in data/firewall.db and re-loaded on start. So after testing in dry_run, switching `IDPS_FIREWALL_MODE=enforce` and restarting still returns DRY_RUN for that attacker, and no netsh rule is ever created.
Fix:
1. A record created in a different mode than the current mode is never "reused". In enforce mode, an active DRY_RUN (or FAILED / ALERT_ONLY) record for the IP is upgraded: run the real block path, update the same record to the real status and mode, keep one record per IP.
2. On startup, in enforce mode, active DRY_RUN records are converted (re-applied for real if still within their expiry and not protected) or closed with status EXPIRED. In dry_run/off mode, records with real rules keep their rules (do not delete real rules just because the mode changed) but are shown with their true status.
3. Log one INFO line at startup: `Firewall mode=<mode> (source: <os-env|.env at <path>|default>), elevated=<bool>, allowlist=<n entries>, active_blocks=<n>`. Expose the same in `GET /api/firewall/status` as `mode_source`, and show it in the Firewall page banner.
4. If a `.env` exists in the current working directory but the process was started from another folder (so it was not loaded), log a WARNING.
Tests: dry_run record + mode switched to enforce → real netsh args executed once and record upgraded; dry_run mode never upgrades; restart reconcile; mode_source values.

## Problem 2 – Permanent block for severe DoS, and block times everywhere
Current policy blocks a DoS for 60 min (`IDPS_BLOCK_DOS_SECONDS`). Add a clear escalation:
1. `duration_seconds = 0` (or the string "permanent") in policy and firewall means PERMANENT: the rule never expires and is not removed by the expiry sweeper. Store a boolean `permanent` in firewall.db (migrate existing DBs safely); `expires_at` may be a far-future sentinel internally but the API/UI must show "Permanent", never a date in 2036.
2. New tier table in policy_engine.py (env-overridable, all documented in `.env.example`):
   - DoS ATTACK, first offence → TEMP block `IDPS_BLOCK_DOS_SECONDS` (default 3600).
   - "Severe DoS" → PERMANENT, when ANY of: risk_score ≥ `IDPS_PERMANENT_RISK_SCORE` (default 95), OR the same source was blocked for DoS ≥ `IDPS_PERMANENT_AFTER_REPEATS` times (default 2) within `IDPS_PERMANENT_WINDOW_SECONDS` (default 86400). Per-source counters live in policy_engine (lock, size cap, persisted in firewall.db so they survive restarts).
   - DDoS (many sources) is never made permanent per source (spoofed sources would permanently block innocents): keep `IDPS_BLOCK_DDOS_SECONDS`.
   - BruteForce ATTACK repeat offender (same rule: ≥ 2 times in 24 h) → PERMANENT too, default on, switchable with `IDPS_PERMANENT_BRUTEFORCE=true|false`.
3. Safety: permanent blocks still obey every protection check (own IPs, gateway, DNS, protected endpoints, allowlist), the rule cap, and are blocked only for a single, non-spoofed source. `POST /api/firewall/unblock` removes a permanent block; add `POST /api/firewall/block` field `permanent: true`. Permanent rules survive `IDPS_FIREWALL_CLEANUP_ON_EXIT` only if `IDPS_FIREWALL_KEEP_PERMANENT_ON_EXIT=true` (default true).
4. Times everywhere. Every block shows: blocked at, duration, expires at, remaining (live countdown) or a "PERMANENT" badge, plus the reason ("Severe DoS: risk 97", "Repeat offender: 2nd DoS in 24 h"). Show it in: incidents table (Firewall column), incident drawer timeline, Firewall page table (sortable by remaining time), alert toasts, and the e-mail alert text. Add `blocked_at`, `expires_at` (null when permanent), `permanent`, `remaining_seconds` to the firewall and incident API responses.
5. Timeline in the drawer: detected → policy decision → blocked → (expires | unblocked).
Tests: tier selection per row, permanent never swept, restart keeps permanent, unblock permanent, API fields, UI countdown renders and switches to EXPIRED.

## Problem 3 – Better risk score graph (templates/index.html, static/, dashboard_state.py)
Keep the dark SOC look, Chart.js 4.4.1 only (no new libraries), the task-1 polling design and zero long tasks.
1. Replace the current risk chart with a time-series: x = time, y = risk 0–100. Plot per-bucket MAX risk (line) and AVERAGE risk (thinner line); buckets of 10 s (15 min range), 1 min (1 h), 5 min (24 h). Range selector 15 m / 1 h / 24 h.
2. Horizontal threshold bands drawn with a small custom Chart.js plugin: LOW <50, MEDIUM 50–75, HIGH 75–90, CRITICAL ≥90 (read the thresholds from the API, do not hard-code), using subtle tinted fills and the existing severity colours.
3. Event markers on the chart for every block (red marker, tooltip shows IP, attack, duration or "Permanent") and every unblock/expiry.
4. Rich tooltip: time, max/avg risk, number of detections, top attack type in that bucket.
5. A second compact chart or toggle: risk by attack type (stacked bars per bucket) and the severity distribution ("Active now" vs "Last 24 h").
6. Click a point/bucket → filters the incidents table to that time window.
7. Empty state ("No detections in this range"), loading state, accessible colours (contrast ≥ 4.5:1), legend, and a text summary for screen readers.
8. New endpoint `GET /api/risk/timeseries?range=15m|1h|24h` returning pre-bucketed data (computed server-side from the existing in-memory history / soc_store, not by copying all records), response ≤ 30 KB, cached 2 s. Update `chart.update('none')` only when the data signature changed.
9. Measure with tools/dashboard_perf.py at 4× CPU throttle: no long tasks > 50 ms introduced; endpoint ≤ 15 ms.
Tests: bucketing correctness (boundaries, empty buckets, max vs avg), thresholds from API, marker data, Playwright check that the chart renders, the range switch works and a block marker appears after a mock DoS.

## Problem 4 – Simulation + verify
- Extend `tools/mock_server.py` scenarios: `dos-repeat` (two DoS floods from one source 5 min apart → second one becomes PERMANENT), `dos-severe` (risk ≥ 95 → PERMANENT), `mode-switch` (start in dry_run, then enforce, same attacker → real block). Assert expected firewall status and times in tests (netsh mocked).
- Run pytest, flake8 (E9/F63/F7/F82, no new errors), the Playwright E2E tests.
- docs/ecc/CHANGES_3.md: files changed, final tier table, every new env variable with default, test results, before/after numbers, and a MANUAL TEST CHECKLIST for the Kali lab (Kali 192.168.56.101 → host 192.168.56.1): mode shows ENFORCE, first DoS = 60 min block with countdown, second DoS within 24 h = PERMANENT, unblock works, risk graph markers appear.
- Final summary ≤ 10 lines + `git log --oneline` of the new commits.
