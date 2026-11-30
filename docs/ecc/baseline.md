# Phase 0 – Baseline (before any code change)

Branch `ecc-optimisation`, commit `6389209`. Python 3.11.9 from `.venv`.

## 1. Tests

`python -m pytest -q` → **12 passed, 0 failed** (0.04 s). Test files: `tests/Test_capture_session_regression.py`, `tests/Test_interface_selection.py`.

## 2. flake8 (`--select=E9,F63,F7,F82 --exclude=.venv,build,dist,dataset,_attic`; `.ecc`/`.claude` also excluded)

32 errors. All but one are in backup or unused files:

| File | Count | Codes |
|---|---|---|
| `app_packet_pipeline_replacement.py` (unused snippet) | 26 | F821 undefined name |
| `dashboard_state.backup.py` | 5 | F824 |
| `detect.py:355` (frozen) | 1 | F824 `global _ai_available` unused |

## 3. Endpoint timings

These were taken with the app running under `tools/mock_server.py`, where the sniffer, firewall and SMTP are all mocked. A fake sniffer fed 60 synthetic packets/s through the real detect → risk → incident → policy pipeline. Each endpoint got 10 sequential calls after 40 s of traffic: 2585 packets, 1916 detections, 2 incidents, 0 processing failures.

```
.venv\Scripts\python.exe tools\mock_server.py --pps 60 --workdir _ecc_tmp\run_baseline2
.venv\Scripts\python.exe tools\bench_endpoints.py --warm 40
```

| Endpoint | avg ms | median ms | max ms | response bytes |
|---|---|---|---|---|
| /api/auth/me | 13.84 | 14.61 | 17.18 | 59 |
| /api/runtime/health | 14.34 | 16.92 | 19.14 | 458 |
| /api/snapshot | 26.20 | 24.49 | 35.00 | 2 284 |
| /api/endpoints | 18.51 | 19.77 | 26.08 | 305 |
| /api/traffic/live?limit=250 | 20.89 | 19.08 | 38.34 | **116 231** |
| /api/incidents | 10.96 | 10.41 | 18.52 | 1 084 |
| /api/risk/history?limit=250 | 12.17 | 10.48 | 21.43 | 455 |
| /api/firewall/blocks | 12.43 | 11.06 | 18.96 | 14 |
| /api/preferences/notifications | 15.15 | 16.04 | 22.64 | 149 |
| /api/soc/events?limit=200 | 18.97 | 20.17 | 25.28 | 4 585 |
| /api/capture-sessions | 11.34 | 12.25 | 16.89 | 16 |
| /api/capture-sessions/active | 13.76 | 15.90 | 19.21 | 17 |
| **Sequential 9-call dashboard poll cycle** | **129.47** | | | ~121 KB |

**Cold first call to `/api/runtime/health`: 19 131 ms.** In the first run it exceeded the 30 s client timeout. `detect.ai_status()` lazily loads TensorFlow and the model inside the HTTP request while holding `ids_app.state_lock`. The dashboard's first poll after startup therefore hangs, and so do `start()`, `stop()` and `running` for that time.

## 4. Dashboard (Playwright, Chromium headless, logged-in user, mock server running)

`tools/dashboard_perf.py --minutes 3` (no throttling):

| Metric | Value |
|---|---|
| page `load` (goto → load event) | **3 206 ms** |
| time until KPI tiles show numbers | 3 483 ms |
| render-blocking `chart.js` (unpinned `cdn.jsdelivr.net/npm/chart.js` in `<head>`) | 61 KB, 3 153 ms |
| `chipi-logo.jpg` (used as favicon and in 3 `<img>` tags) | **1 105 KB** |
| long tasks > 50 ms: initial / during 3 min polling | 1 (133 ms) / 0 |
| JS heap start → after 3 min | 3.72 MB → 3.37 MB (no leak) |
| API requests in 3 min of polling (dashboard view) | 324 (9 parallel calls every 5 s) |
| DOM nodes | 7 204 |

`tools/dashboard_perf.py --minutes 1 --cpu-throttle 4`, which emulates a slower laptop CPU to expose render cost:

| Metric | Value |
|---|---|
| page load / KPI ready | 4 334 ms / 6 312 ms |
| long tasks during 1 min polling | **17 tasks, 6 191 ms total, max 1 439 ms** (≈ 1 per poll, about 10 % of main-thread time) |
| API requests in 1 min | 99 |

## Observed issues (fed into findings.md)

- The cold `/api/runtime/health` call blocks for 19 s or more while holding the runtime lock.
- `POST /api/endpoints` always logs `TypeError: AssetInventory.upsert() got multiple values for argument 'ip'`.
- Every poll rebuilds every table and chart, including views that are not visible, and re-renders the notification checkboxes, which wipes unsaved edits. `boot()` adds a new `setInterval` on every login, so polling doubles after logout and login.
