# ECC optimisation pass – CHANGES

Branch `ecc-optimisation`, run end to end without operator input, following `docs/ecc/ECC_TASK.md`.
Inputs: [baseline.md](baseline.md) (Phase 0) and [findings.md](findings.md) (Phase 1, with finding IDs).
Nothing was pushed, `main` was not touched, and no history was rewritten.

## Results (before → after)

| | Before | After |
|---|---|---|
| pytest | 12 passed | **90 passed**, 1 skipped (the opt-in Playwright E2E, which passes with `CHIPI_E2E=1`) |
| flake8 E9/F63/F7/F82 | 32 errors | **6** errors: 5 in the untracked `dashboard_state.backup.py`, 1 pre-existing in frozen `detect.py:378` |
| E2E register → verify → login → live numbers → logout → 401 → login panel | — | **passes** (45–99 s) |

### Polled endpoints

Same procedure both times: `tools/mock_server.py --pps 60` and `tools/bench_endpoints.py --warm 40`, 10 calls each, average ms.

| Endpoint | Before | After |
|---|---|---|
| **cold first `/api/runtime/health`** | **19 131** (over 30 000 in the first run) | **12.7** |
| /api/auth/me | 13.84 | 6.02 |
| /api/runtime/health | 14.34 | 4.24 |
| /api/snapshot | 26.20 | 8.47 |
| /api/endpoints | 18.51 | 5.89 |
| /api/traffic/live?limit=250 | 20.89 | 15.61 |
| /api/incidents | 10.96 | 8.19 |
| /api/risk/history?limit=250 | 12.17 | 6.52 |
| /api/firewall/blocks | 12.43 | 6.35 |
| /api/preferences/notifications | 15.15 | 6.16 |
| /api/soc/events?limit=200 | 18.97 | 7.28 |
| /api/capture-sessions(/active) | 11.34 / 13.76 | 7.87 / 4.45 |
| sequential 9-call poll cycle | 129.5 | 74.9 |

Caveat: in the "after" run the warm window held 1 241 packets versus 2 585 before, because the background warm-up shifts when models load. Steady-state packet throughput was then measured on both versions with the same procedure, the baseline commit running from a temporary worktree: **48.4 pps old vs 46.5 pps new** at a 60 pps feed. That is within noise, so there is no per-packet regression. Micro-benchmarks that don't depend on load: the dashboard_state readers went from 2.38 → 1.72 ms (live traffic) and 3.58 → 2.61 ms (snapshot) at 2 000 rows. Publishing one SOC event on the packet thread went from **4.70 → 0.009 ms** (about 5 events per attack packet).

### Dashboard

Playwright, headless Chromium, `tools/dashboard_perf.py`.

| | Before | After |
|---|---|---|
| page load (goto → load) | 3 206 ms | **1 505 ms** |
| KPI tiles show numbers | 3 483 ms | 1 824 ms |
| Chart.js | unpinned, render-blocking, 3 153 ms | pinned 4.4.1 with SRI, `defer` (not blocking) |
| logo bytes | 1 105 KB (×4 uses) + duplicate file | 17.7 KB, one file |
| long tasks > 50 ms during 3 min polling | 0 | 0 |
| **long tasks during 1 min polling at 4× CPU throttle** | **17 tasks, 6 191 ms total, max 1 439 ms** | **0** |
| JS heap start → after 3 min | 3.72 → 3.37 MB | 4.39 → 6.76 MB (3 min run) / 4.43 → 3.78 MB (1 min throttled run) |
| API requests in 3 min (dashboard view) | 324 | 210 |
| DOM nodes | 7 204 | 782 (hidden views are no longer rendered) |

The heap is bounded. It now holds the last JSON signature per rendered section, up to about 120 KB for traffic, and moves with GC; no growth trend was seen across runs.

## Files changed and why

| File | Change | Findings |
|---|---|---|
| `templates/index.html` | Chart.js pinned to 4.4.1 with SRI + `defer`; boot on DOMContentLoaded. One self-scheduling `setTimeout` poller with an in-flight guard, `Promise.all`, AbortController timeout (5 s reads / 30 s writes), back-off, paused while `document.hidden`, stopped while signed out. Fetches only what the visible view needs (`/api/snapshot`, `/api/auth/me` and preferences are no longer polled). Renders only the active view and only when its JSON signature changed. `chart.update('none')`. Any 401 shows the login panel with a message. Topbar connection pill (Live / Reconnecting / Backend offline / Signed out) and Sign Out button. State is cleared on logout. Works if Chart.js fails to load. Endpoint list refreshed each poll (stale-count bug found by the E2E). | U1–U12 |
| `static/assets/chipi-logo.jpg`, `static/img/chipi-logo.png` | Re-encoded 1.1 MB PNG-in-.jpg → 462×258 JPEG (17.7 KB). The byte-identical unreferenced duplicate PNG was deleted, the only deletion allowed. Size chosen so Build_exe's `chipi.ico` keeps the same 16/32/64/256 px entries. | U8 |
| `app.py` | Health status read outside `state_lock`, models warmed on a background thread (`ai_error="AI models loading"` meanwhile, same shape). Cached local IPs per packet; 10 s interface cache for `/api/endpoints` (detect stays live); registry invalidated on endpoint changes. Incident e-mails via `AsyncAlertDispatcher`. Loopback Host / same-Origin guard; login lock-out and verification-mail rate limit. Asset upsert TypeError fixed. `auth_user` no longer re-imports `app`. Settings blueprint gets the AuthStore. Dead code removed. | B1, P2, P3, P12, P13, P17, P25, S5, S6, S7, D2 |
| `settings_api.py` | AuthStore injected (the import of the non-existent `auth_store` module caused a 500 on every call); non-object PUT body returns 400. | P11, S10 (partial) |
| `network_identity.py` | `get_local_ips_cached()` (5 s TTL). | P2 |
| `protected_endpoint_registry.py` | 2 s TTL cache plus `invalidate()`; failures are not cached. | P3 |
| `dashboard_state.py` | Filter and sort references, copy only returned rows; count without copying; list scopes become sets. Output identical. | P18 |
| `soc_store.py`, `event_bus.py` | Bounded queue plus a background writer with batched `executemany` and `synchronous=NORMAL`. Retention of 30 days / 200 000 rows (`IDPS_SOC_RETENTION_DAYS`, `IDPS_SOC_MAX_EVENTS`). LIKE wildcards escaped. `(timestamp, id)` index. | P4, P5, P27 |
| `email_verification.py`, `notification_service.py` | One shared `smtp_send()` using `starttls(context=ssl.create_default_context())`; a bad port value no longer raises; `AsyncAlertDispatcher` (one worker, in-flight guard per incident+severity). | S3, P13 |
| `auth_service.py` | `BEGIN IMMEDIATE` around token consumption (atomic claim) and endpoint registration; indexes for the per-packet lookups; tokens expired or used more than 24 h ago are purged at start-up and hourly; hash check also runs for unknown e-mails. | P20, P23, S6/S15 |
| `capture_session.py`, `capture_session_api.py` | mkdir + WAL pragma once per DB path; PCAP writer opened before the ACTIVE row is inserted; downloads over 32 MB are streamed. | P7, P28, P22 |
| `detect.py` (**frozen**) | `_model_input()`: DataFrame with the `feature_names.json` columns only when the estimator was fitted with exactly those names, otherwise the old ndarray. Proven equivalent by `tests/test_detect_model_input.py` (np.allclose and bit-exact on synthetic and real scaler/IsolationForest, plus named copies; the warning is asserted gone). The current `scaler.pkl` has no feature names, so production scoring is byte-for-byte the old path. | P9 |
| `_attic/app_packet_pipeline_replacement.py` | Moved there (never imported; 26 of the baseline flake8 errors). | D3 |
| `tests/*`, `pytest.ini`, `.gitignore` | Isolated suite in a repo-local work dir with SMTP stubbed; collection limited to `tests/`; 78 new tests plus the opt-in Playwright E2E. | — |
| `tools/mock_server.py`, `tools/bench_endpoints.py`, `tools/dashboard_perf.py` | QA tooling. The real app and pipeline run with sniffer, firewall (plus a netsh guard) and SMTP mocked; test-only `/__test__/outbox` route exists only in the mock runner. | — |

## Findings fixed / skipped

**Fixed: 38.**
- UI (12): U1–U12.
- Backend (22): B1, P2, P3, P4, P5, P7, P9, P11, P12, P13, P17, P18, P20, P22, P23, P25, P27, P28, S3, S5, S6, S7.
- Low-severity items fixed as part of the same change (4): S10 (non-dict body part), S15 (timing), D2, D3.

**No change needed: 1.** D1 (unused imports were already gone after the refactors).

**Skipped: 23**, with reasons:

| ID | Why skipped |
|---|---|
| **P1 (critical)** | `firewall.execute()` never blocks, because `PolicyDecision` has no `src_ip`/`dst_ip` and the rule direction is wrong. Fixing it switches on real enforcement in frozen code, changes the observable policy outcome (`NOT_BLOCKED` → `BLOCKED`), and can only be proven on a real Windows Firewall. **Needs a manual decision and test (see below).** |
| P6, P8, P15, P16, P31, P34 | Frozen files (incident_manager, firewall, sniffer, detect). These are perf or hardening changes without a way to prove identical behaviour cheaply (P8 is also masked by P1). |
| P14 | flow_tracker statistics are the model's input features. Running sums or caps would change feature values, and therefore detection. |
| P21 | Changing connection_tracker prune timing changes the legitimate-response gate, which decides what is sent to detection. |
| P26 | Wiring `firewall_enabled` and other config values changes enforcement and policy behaviour. |
| P19 | Turning the snapshot "totals" into real totals changes API values that other code consumes. |
| S8 | Restricting runtime start/stop/reset needs an admin-role model that does not exist. That is a product decision. |
| P35 | Different local-IP enumeration changes legitimacy and firewall decisions. |
| S11, S12, S14, S18, S19, P29, P30, S10 (bool coercion part) | Low severity (auto-approval rule). |
| P32, P33 | Low severity, and in the frozen exe build files (Build_exe.py copies `.env` and `data/` into `dist/`; launcher error handling). |
| D4 | Unused imports in frozen files. |

Pure style items were not reported or changed.

## Decisions made without asking

- **Polling cadence:** 5 s, plus cycle time, with exponential back-off up to 30 s after failures. Traffic is fetched only for the Overview, Live Traffic, Flows and AI views.
- **Cache TTLs:** local IPs 5 s, protected IPs 2 s (invalidated on API endpoint changes), interfaces 10 s (`/api/endpoints/detect` always live).
- **SOC retention:** 30 days / 200 000 events (env-configurable). Capture sessions (`sessions.db`, PCAP/DOCX/XLSX) are **not** auto-purged, because they are user-created evidence the user deletes explicitly. incidents.db is already capped at 1 000 rows by frozen code. The log is a RotatingFileHandler (10 MB × 3). The root `app.log` is not written by any code (a leftover of a manual redirect) and was left as is.
- **Auth limits:** 10 failed logins per client+e-mail per 5 min; 5 verification mails per client per 10 min.
- **Hosts:** allowed are 127.0.0.1, localhost and ::1, plus `IDPS_ALLOWED_HOSTS`.
- **Downloads:** files ≤ 32 MB are still buffered in memory, because an open handle on Windows would block a concurrent delete.
- **Timeouts:** the dashboard aborts reads after 5 s and writes after 30 s (capture stop/exports 120 s).

## Exe build (Phase 4 step 4)

`python Build_exe.py` was **not run in full**, for two reasons:

1. As written, it copies `.env` and `data/` (account DBs) into `dist/` and creates a Desktop shortcut outside the repo. The task forbids copying `.env` and writing outside D:\ECC_IDPS.
2. PyInstaller, pywebview, python-docx and openpyxl are not installed in this `.venv`. The shipped exe was built from another environment (the spec points to `D:/downloads in c/CHIPI_IDPS_Final/...`).

What was verified:
- `python Build_exe.py --dry-run` succeeds: templates, static and all 5 model artifacts are found, and the PyInstaller command is produced.
- Icon generation from the new logo produces the same ICO entries as before (16, 32, 64 and 256 px). The `chipi.ico` regenerated by the dry run was restored.
- All bundled entry modules compile.
- `launcher.py`, `CHIPI-IDPS.spec` and `build_exe.bat` were not modified.

New runtime imports are stdlib only (`ssl`, `queue`, `concurrent.futures`, `atexit`). pandas is imported lazily and only for a feature-named scaler, with an ndarray fallback.

## Must be tested manually

1. **Live Wi-Fi capture as Administrator** (Npcap). Run the real sniffer and check that the dashboard pill shows "Live" and KPIs rise. Also check that detection results look like before: the per-packet path now uses the cached local and protected IPs.
2. **Real firewall block:** today no block is ever created (P1). Decide whether enforcement should work, then fix and test it on a real Windows Firewall with a test attacker host.
3. **Real e-mail:** registration code, resend, and an incident alert through your SMTP server. STARTTLS now **verifies the certificate**, so a server with a self-signed or mismatched certificate will now fail (log: "Failed to send ..."). Alerts are now sent from a background thread.
4. **Exe build** in the environment that has PyInstaller and pywebview: `python Build_exe.py`. Remember it copies `.env` and `data/` into `dist/`.
5. Open the dashboard from any non-loopback host name (if you ever expose it) by setting `IDPS_ALLOWED_HOSTS`; other host names now get 421.

## Notes

- Ad-hoc checks during the run imported `soc_store` once from the repo root. That added the new `idx_events_ts_id` index to the real `data/soc_events.db`; the app does the same on its next start. No other real data file was written. All benchmarks and tests used isolated work dirs (`_ecc_tmp/`, `tests/.tmp/`, both git-ignored).
- Pillow 11.3.0 was installed into `.venv` to resize the logo.
- ECC usage: `python-reviewer` and `security-reviewer` agents (Phase 1), the `/refactor-clean` skill (Phase 3), and Playwright E2E (Phase 4).

## Commits

See `git log --oneline main..HEAD`: 24 commits, one logical change each.
