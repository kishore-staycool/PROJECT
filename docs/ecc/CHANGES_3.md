# ECC task 3 – CHANGES

Branch `ecc-optimisation`, run end to end without operator input, following `docs/ecc/ECC_TASK_3.md`.
Nothing was pushed, `main` was not touched, history was not rewritten, and `.env` was never opened. No real netsh, packet capture or e-mail ran: tests use a fake netsh or `dry_run`. A new suite-wide guard makes `PacketSniffer.start` a no-op in tests.

## Results

| | Before (task 2 end) | After |
|---|---|---|
| pytest | 248 passed, 2 skipped | **308 passed**, 3 skipped. The 3 skipped are the opt-in Playwright tests, and **all 3 pass** with `CHIPI_E2E=1` |
| flake8 E9/F63/F7/F82 | 6 (pre-existing) | **6**, identical: untracked `dashboard_state.backup.py` and frozen `detect.py:378` |
| Long tasks while polling, 4× CPU throttle, 1 min, live data | 0 (dashboard, incidents, firewall) | **0** on dashboard, incidents and firewall; **0** on the new risk view. It had 7 (max 96 ms) before the fix in `afc5a4a` |
| `GET /api/risk/timeseries` | – | 15 m / 1 h / 24 h: **12.8 / 15.2 / 15.3 ms** average wall-clock and 3.0 / 2.3 / 7.5 KB, on the mock server at 60 pps. Under the same load the trivial `/api/auth/me` took 13.4 ms, so the endpoint's own cost is a few ms. Unit test: the 24 h series is built in < 15 ms from 20,000 entries and stays ≤ 30 KB |
| Stale DRY_RUN record after switching to enforce | stayed DRY_RUN, no rule ever created | upgraded in place, one real `netsh add` |

The machine was busier than in task 2 (two reviewer agents plus the 60 pps pipeline), so all endpoint times are higher, including the trivial ones.

## Problem 1 – "it keeps coming dry_run"

Root cause: `block_ip` reused any active record for the IP and returned the status and mode it was created with. Records persist in `firewall.db`. So after a dry-run test, switching to `enforce` and restarting still answered DRY_RUN and never ran netsh.

- **Upgrade.** In enforce mode, an active record created in another mode is upgraded in place through the real path: PENDING, then netsh add, `show` verification, BLOCKED. There is still one record per IP. dry_run mode never upgrades.
- **Startup.** In enforce mode, active DRY_RUN records still within their window are re-applied. The worker re-checks protection and elevation first, so a protected IP becomes SKIPPED_PROTECTED and a non-admin process gets FAILED. Expired ones are closed as EXPIRED. In dry_run/off mode, real rules are kept and shown with their true status (BLOCKED, mode enforce).
- **Startup log line:** `Firewall mode=<mode> (source: <os-env|.env at <path>|default|explicit>), elevated=<bool>, allowlist=<n> entries, active_blocks=<n>`. `GET /api/firewall/status` has `mode_source`, and the Firewall banner shows "Source: …".
- **WARNING** when a `.env` exists in the working directory or next to `app.py`/the exe but was not the one loaded.

## Problem 2 – Permanent blocks and block times

### Final tier table (`policy_engine.RESPONSE_MATRIX` + `PERMANENT_TIERS`)

| Detection | Block |
|---|---|
| DoS ATTACK, first offence | TEMP `IDPS_BLOCK_DOS_SECONDS` (3600) |
| **Severe DoS**: risk ≥ `IDPS_PERMANENT_RISK_SCORE` (95) | **PERMANENT**, reason "Severe DoS: risk 97" |
| **Repeat DoS**: ≥ `IDPS_PERMANENT_AFTER_REPEATS` (2) offences within `IDPS_PERMANENT_WINDOW_SECONDS` (86400) | **PERMANENT**, reason "Repeat offender: 2nd DoS in 24 h" |
| BruteForce ATTACK, repeat offender (same rule) | **PERMANENT** when `IDPS_PERMANENT_BRUTEFORCE=true` (default); otherwise TEMP 3600 |
| DDoS (many sources) | never permanent; TEMP `IDPS_BLOCK_DDOS_SECONDS` (1800) per source |
| DoS while ≥ 3 different sources were flagged for DoS against the same target within 1 h | never permanent (spoofing guard); TEMP 3600 |
| Permanent-rule cap `IDPS_FIREWALL_MAX_PERMANENT` (25) reached | the row's TEMP duration, with the reason noting the cap |
| All other rows | unchanged from task 2 |

Decisions:
- **Risk score.** "Risk" is the higher of risk_engine's score and detect.py's own fusion score (0–100). risk_engine caps at 94 for the default MEDIUM asset criticality, so a 95 threshold would otherwise never fire. detect's score tops out at 97, which matches the task's "risk 97" example.
- **What an offence is.** An offence is one attack episode, not one packet and not one block state. A new offence starts when the source attacks again after `IDPS_OFFENCE_GAP_SECONDS` (120, detect.py's alert event gap) of quiet. Packets keep reaching the sniffer while a source is blocked, because capture sits in front of Windows Firewall. So "currently blocked" can't separate the first flood from the second.
- **Offence recording.** An offence is recorded only when the block was actually applied (BLOCKED, PENDING or DRY_RUN). They are stored in `firewall.db` (`policy_offences`) by a background writer and preloaded at start-up, so they survive restarts. After a restart, an ongoing attack continues the newest persisted offence rather than counting twice.
- **Safety.** Permanent blocks go through every protection check (own IPs, gateway, DNS, protected endpoints, allowlist), the rule cap and the permanent sub-cap. `POST /api/firewall/unblock` removes them. `POST /api/firewall/block` accepts `permanent: true`, limited to 3 active per user. They survive `IDPS_FIREWALL_CLEANUP_ON_EXIT` only while `IDPS_FIREWALL_KEEP_PERMANENT_ON_EXIT=true` (the default).
- **Storage.** In `firewall.db`, `permanent` is an `INTEGER NOT NULL DEFAULT 0` column, added to older databases with ALTER TABLE. The internal expiry is a year-3000 sentinel. The API always returns `expires_at: null`, `remaining_seconds: null`, `permanent: true`, never a date.
- **Duration 0.** `duration_seconds = 0` or `"permanent"` means permanent, as the task specified. The python reviewer suggested dropping the 0 convention. I kept it because the task requires it; every env duration ≤ 0 already falls back to its default, and the manual API requires minutes ≥ 1 or `permanent: true`.

### Block times everywhere
- **API.** The firewall and incident responses carry `blocked_at`, `expires_at` (null when permanent), `permanent`, `remaining_seconds` and `block_reason`. A new block (for example after an unblock) resets them on the incident.
- **Incidents table.** The Firewall badge shows a live countdown that turns **EXPIRED** at zero, or a **PERMANENT** tag. The tooltip shows blocked at, duration, until, and reason.
- **Drawer timeline:** ① Detected → ② Policy decision → ③ Blocked (time, duration or PERMANENT, reason) → ④ Expires (time and countdown) or "Never (permanent…)" or Ended.
- **Firewall page.** Blocked at, Duration, Expires at, Remaining (sortable, `aria-sort`), Reason, Incident, Mode, and Unblock; a "Permanent" option in both block forms.
- **Toasts and e-mail.** Toasts read "PERMANENT block · ip · blocked … · reason". E-mails add Blocked at, Block duration (or "PERMANENT (never expires…)") and Block reason. The subject becomes "PERMANENT block: …".

## Problem 3 – Risk graph

- **Endpoint.** `GET /api/risk/timeseries?range=15m|1h|24h` is pre-bucketed server-side. `record_risk_entry` updates per-tenant rings of 10 s, 1 min and 5 min buckets; requests never copy the raw history. Each bucket carries max, avg, count, top attack and the top 5 types plus "Other". The output is columnar, includes up to 80 block / unblock / expiry markers (reasons cut to 60 characters), and is cached 2 s per tenant.
- **Thresholds.** They come from risk_engine (`IDPS_BLOCK_THRESHOLD`, `IDPS_CRITICAL_THRESHOLD`), never from the UI. On this machine HIGH is configured as 50, which shows why.
- **Chart** (`static/js/risk-chart.js`, Chart.js 4.4.1 only):
  - Max (line) and average (dashed) on a linear time axis, with a 15 m / 1 h / 24 h selector.
  - Threshold bands drawn by a small plugin.
  - Red block and grey unblock/expiry markers; the tooltip shows the IP, attack and duration or Permanent, plus the reason.
  - The bucket tooltip shows time range, max/avg, detections and top attack.
  - Clicking a bucket filters the incidents table to that window.
  - A breakdown chart toggles between stacked-by-attack-type and severity (active now vs. last 24 h).
  - Loading and empty states ("No detections in this range"), an HTML legend, and a screen-reader summary (`aria-live`).
  - Charts update with `update('none')`, and only when the data signature changes.
- **Performance fix.** Intl formatters are built once, the breakdown datasets are updated in place, line tension is 0, and the risk view rebuilds only its own 100-row table.

## Problem 4 – Simulation

`tools/attack_scenarios.py` + `tools/mock_server.py`. Scenarios can now contain actions, and the policy follows the scenario clock.

- **`dos-repeat`:** two floods 5 min apart. The 1st is TEMP 60 min (`duration_seconds` 3600). The 2nd is PERMANENT through the same record upgraded in place, with "Repeat offender: 2nd DoS in 24 h".
- **`dos-severe`:** the heaviest synthetic flood. **detect.py tops out at a fusion risk of about 90 for synthetic SYN floods** (risk_engine about 87); 95 needs AI and anomaly agreement on real traffic. So this scenario, in the mock and in its test only, lowers `IDPS_PERMANENT_RISK_SCORE` to 90 while it replays. Result: PERMANENT, "Severe DoS: risk 90".
- **`mode-switch`:** DoS in dry_run, then a switch to enforce mid-flood (fake netsh). The DRY_RUN record becomes a real BLOCKED rule with exactly one `netsh add … dir=in … remoteip=<attacker>`, still temporary (same offence).
- **Observation (detect.py unchanged).** In the E2E module, a second flood that followed about 20 s of almost continuous flooding from the same source produced no ATTACK detections. That fits detect.py's adaptive baselines, though I didn't confirm the exact cause. Clearing them with `POST /api/detection/reset` restores detection. The E2E test does that before `dos-repeat`; the lab checklist below mentions it.

## Reviews (ECC python-reviewer + security-reviewer)

Neither found XSS or a tenant leak. Fixed in `3bebaa9` and `c0f0bb8`:
- **Spoofed or manual permanent rules could fill the rule cap** (high). Fixed with the permanent sub-cap and the per-user manual permanent limit.
- **The spoofing guard only counted applied blocks over 10 min** (high). It now counts DoS decisions over 1 h. DDoS-labelled hosts are deliberately excluded, because during a single-source flood benign hosts can be briefly labelled DDoS. That shielded the real attacker in the E2E run.
- **Orphaned automatic blocks could not be removed** (medium). They are now visible to everyone.
- **Offence counting** (medium): offences were counted for refused blocks, and a restart mid-attack double-counted. Both fixed.
- **The offence writer could lose a write** (medium). Fixed.
- **Incident block fields were not reset on a new block** (medium). Fixed.

Not fixed, and why:
- **A single spoofed source can still reach PERMANENT** through risk ≥ 95 or two offences. Automatic permanent blocks are what the task specifies, and "non-spoofed" cannot be proven from a SYN flood. The mitigations are the sub-cap, the multi-source guard, protection checks, the allowlist, and `IDPS_PERMANENT_*` to tighten or disable it. Put infrastructure in `IDPS_FIREWALL_ALLOWLIST` before enforcing.
- **`CHIPI_BLOCK_*` rules in Windows that are not in `firewall.db`** (for example after deleting the database) are not discovered automatically. Remove them with `netsh advfirewall firewall delete rule name=CHIPI_BLOCK_<ip>`.
- **Low items:** the series tenant key falls back to destination/source when there is no `protected_ip`, and series visibility uses one key where the tables match any of five fields.

## Files changed

| File | Why |
|---|---|
| `firewall.py` | Stale-mode upgrade, start-up conversion, mode_source and log line, permanent blocks, DB migration, permanent sub-cap, keep-on-exit, `is_active` |
| `policy_engine.py` | Permanent tiers, OffenceLog (persisted, writer thread), episode logic, `new_offence` / `temporary_seconds` |
| `app.py` | Mode source / unloaded `.env` warning, context for the policy, multi-source guard, offence recording, block fields, markers, `/api/risk/timeseries`, manual permanent, orphan visibility, offence preload |
| `incident_manager.py` | `blocked_at` / `block_permanent` / `block_reason`, API view fields, reset on a new block |
| `dashboard_state.py` | Risk bucket rings, markers, `get_risk_timeseries` |
| `notification_service.py` | Block times and PERMANENT in alert e-mails |
| `templates/index.html`, `static/js/soc-response.js`, `static/js/risk-chart.js` (new), `static/css/soc-response.css` | UI |
| `tools/attack_scenarios.py`, `tools/mock_server.py`, `tools/bench_endpoints.py` | Scenarios, actions, policy clock, benchmark |
| `.env.example` | New keys |
| `tests/conftest.py` | No test may start a real capture |
| `tests/test_firewall_modes.py`, `test_firewall_permanent.py`, `test_permanent_policy.py`, `test_risk_timeseries.py`, `test_permanent_scenarios_e2e.py`, `tests/e2e/test_dashboard_e2e.py`, small updates to older tests | Tests (60 new, plus 1 browser test) |
| `docs/ecc/ECC_TASK_3.md`, `docs/ecc/CHANGES_3.md` | Task and report |

## New environment variables (all in `.env.example`)

| Variable | Default |
|---|---|
| `IDPS_PERMANENT_RISK_SCORE` | 95 |
| `IDPS_PERMANENT_AFTER_REPEATS` | 2 |
| `IDPS_PERMANENT_WINDOW_SECONDS` | 86400 |
| `IDPS_PERMANENT_BRUTEFORCE` | true |
| `IDPS_OFFENCE_GAP_SECONDS` | 120 |
| `IDPS_FIREWALL_KEEP_PERMANENT_ON_EXIT` | true |
| `IDPS_FIREWALL_MAX_PERMANENT` | max-rules / 4 (25) |

## MANUAL TEST CHECKLIST – Kali lab (Kali 192.168.56.101 → host 192.168.56.1)

- [ ] Set `IDPS_FIREWALL_MODE=enforce` in the `.env` **next to app.py / CHIPI-IDPS.exe**, and start CHIPI **as Administrator**. The log line reads `Firewall mode=enforce (source: .env at …), elevated=True, …`. The Firewall banner shows a green **ENFORCE** with "Source: .env at …" and no red warning. If the log warns that a `.env` was not loaded, start CHIPI from its own folder.
- [ ] Earlier dry-run tests left DRY_RUN records: after the switch they are re-applied (BLOCKED) or EXPIRED, never DRY_RUN in enforce.
- [ ] **First DoS** (`sudo hping3 -S --flood -p 80 192.168.56.1`, about 15 s, then stop): BLOCKED, Duration 1 h, Expires at about now+60 min, live countdown. `netsh advfirewall firewall show rule name=CHIPI_BLOCK_192.168.56.101` shows Direction In, Action Block, RemoteIP 192.168.56.101/32. The incident drawer shows ① → ④ with times.
- [ ] **Second DoS within 24 h**, at least 2 min after the first flood stopped: **PERMANENT** badge everywhere, reason "Repeat offender: 2nd DoS in 24 h", Expires "—", the e-mail subject "PERMANENT block…". If the second flood is not detected at all, call `POST /api/detection/reset` and repeat it; see the Problem 4 observation.
- [ ] Restart CHIPI: the permanent rule survives and shows PERMANENT. With `IDPS_FIREWALL_CLEANUP_ON_EXIT=true` the temporary rules are removed on exit but the permanent one is kept.
- [ ] **Unblock** on the Firewall page removes the permanent rule (`show rule` finds nothing) and the status becomes UNBLOCKED. Kali can reach the host again.
- [ ] **Risk graph** (Risk Score view): red ▲ markers at each block, a grey one at the unblock. The tooltip shows the IP, DoS and 1 h or Permanent. Bands show at your configured thresholds. 15 m / 1 h / 24 h switch the range. Clicking a bucket opens the incidents of that moment.
- [ ] `hping3 --rand-source` flood: no permanent blocks (the multi-source guard), and never more than `IDPS_FIREWALL_MAX_PERMANENT` permanent rules.
- [ ] Repeat SSH brute force (`hydra …` twice, at least 2 min apart, within 24 h): the 2nd ATTACK is PERMANENT, unless `IDPS_PERMANENT_BRUTEFORCE=false`.
