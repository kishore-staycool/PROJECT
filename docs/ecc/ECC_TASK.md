# CHIPI – ECC automated optimisation task

Run this whole task end to end WITHOUT stopping to ask me anything. Make decisions yourself using the rules below, and record every decision in docs/ecc/CHANGES.md.

## Context
CHIPI is a Flask-based AI intrusion detection & prevention system. app.py serves the dashboard on 127.0.0.1:5050. The detection engine already WORKS. Goal: find and fix bugs, remove GUI lag, and optimise code — without changing detection behaviour.

## Workspace rules (hard limits)
- First run `pwd` and `git branch --show-current`. Continue ONLY if the folder is D:\ECC_IDPS and the branch is `ecc-optimisation`. Otherwise stop.
- Work only inside D:\ECC_IDPS. Never read or write any other folder.
- Never `git push`, never switch to or modify `main`, never rewrite git history (no reset --hard, rebase, force).
- Never open, print, copy or commit `.env` or any secret/token/password.
- Never delete files outside the duplicate-logo cleanup below. Move anything else you consider dead into `_attic/` instead of deleting it.
- One logical change per git commit, with a clear message.

## Safety while testing (hard limits)
- NEVER start real packet capture or run the sniffer on a real interface.
- NEVER run netsh, New-NetFirewallRule, or anything that changes Windows Firewall; NEVER call firewall.execute for real. Mock it in tests.
- NEVER send real email. Mock SMTP / notification_service in tests.
- NEVER install system software or change Windows settings. pip installs into the project's .venv are allowed.
- If running the app, start it with capture disabled or the sniffer mocked, and stop it when finished.

## Do not open or review (too large or irrelevant)
benign_runtime_flows.csv, .ecc/, .claude/, dataset/, build/, dist/, data/*.db, logs/, *.log, *.bak, *.backup.*, app.backup.py, dashboard_state.backup.py, templates/index.backup.html, app_packet_pipeline_replacement.py, scaler_test.pkl, .venv/

## Frozen (behaviour must not change)
- Pipeline: sniffer.py -> detect.py -> risk_engine.py -> incident_manager.py -> policy_engine.py -> firewall.py
- Model/scaler/manifest files: *.h5, *.keras, *.pkl, anomaly_*.json, model_manifest.json, feature_names.json, label_classes.json, clip_thresholds.json
- Exe build: CHIPI-IDPS.spec, Build_exe.py, launcher.py, build_exe.bat must keep working
Frozen code may be changed ONLY for a real bug or a pure performance fix, and ONLY with a test proving outputs are identical before and after on sample inputs.

## Tools (ECC is installed into this project by run_ecc.ps1)
- Agents: .claude/agents/ (use code-reviewer, python-reviewer, security-reviewer, refactor-cleaner, e2e-runner, build-error-resolver via the Task/Agent tool).
- Commands: .claude/commands/ — if a slash command such as /code-review, /python-review, /refactor-clean, /build-fix or /e2e is not directly invocable, open its .md file there and follow its instructions yourself.
- Skills: .claude/skills/ — use any that apply (Python, frontend, testing, security).
- ECC source is in .ecc/ — read-only reference; never review, edit or commit it.

## Phase 0 – Baseline (no code edits)
1. `python -m pytest -q` → record pass/fail counts and failing test names.
2. `python -m flake8 --select=E9,F63,F7,F82 --exclude=.venv,build,dist,dataset,_attic .`
3. Start app.py with capture disabled or mocked. Time 10 calls to each endpoint the dashboard polls (log in first if they require auth); record averages.
4. Playwright: measure dashboard load time, long tasks over 50 ms, and JS heap after 3 minutes of polling.
5. Save to docs/ecc/baseline.md and commit.

## Phase 1 – Review (no code edits)
1. /code-review and /python-review over all in-scope .py files.
2. security-reviewer agent on: app.py, auth_service.py, email_verification.py, notification_service.py, settings_api.py, capture_session_api.py, runtime_observer_api.py.
3. Review templates/index.html for bugs, lag and auth handling.
4. Write docs/ecc/findings.md as a table: ID | file:line | severity | type (bug/perf/security/ui) | problem | fix | touches frozen code? Commit it.

## Auto-approval rule (replaces asking me)
- FIX: every critical, high and medium finding of type bug, perf, security or ui that does NOT touch frozen code.
- FIX ONLY WITH AN EQUIVALENCE TEST: findings that touch frozen code. If you can't write a test proving identical outputs, skip it.
- SKIP: low-severity and pure style findings (formatting, line length, semicolons). List them in CHANGES.md.
- SKIP: anything that changes detection thresholds, model files, policy decisions, or API routes/response shapes used by other code.

## Phase 2 – Dashboard / GUI (templates/index.html, static/)
Check each item and fix it if present:
- Auth UI: login, register and verify-email panel wired to /api/auth/register, /api/auth/verify-email, /api/auth/login, /api/auth/logout, /api/auth/me. On load call /api/auth/me. Any 401 shows the login panel instead of failing silently.
- Polling: replace setInterval with a self-scheduling setTimeout loop with an in-flight guard (no overlapping requests), Promise.all for parallel calls, an AbortController timeout (~5 s), and a pause while document.hidden. Stop polling on 401; resume after login.
- Rendering: skip table/innerHTML and chart rebuilds when data hasn't changed (compare a JSON string or hash). Use chart.update('none'). Avoid layout thrash.
- Assets: static/assets/chipi-logo.jpg and static/img/chipi-logo.png are the same 1.1 MB image. Keep one, resize to ≤50 KB, and update every reference (templates, launcher, spec file if referenced). This is the only file deletion allowed.
- Pin every CDN script (e.g. Chart.js) to an exact version.
- Add a visible connection/auth status indicator and a logout button.

## Phase 3 – Backend optimisation
- Profile the polled endpoints (cProfile/timing). Fix hot spots in dashboard_state.py and soc_store.py: lock contention, deep copies of large structures on each call, unbounded lists/deques, and slow queries missing indexes.
- Fix the sklearn warning "X does not have valid feature names, but MinMaxScaler was fitted with feature names" by passing a pandas DataFrame with columns from feature_names.json. Add a test asserting np.allclose(old_scores, new_scores).
- /refactor-clean: remove unused imports and dead code only where grep shows nothing references them.
- Make sure log files and DB tables have growth limits (rotation/retention).

## Phase 4 – Verify
1. Re-run pytest and flake8. Nothing that passed in the baseline may fail now. If something broke, fix it or revert that commit (git revert).
2. /e2e with Playwright, sniffer/firewall/SMTP mocked: register → verify (using the token the API returns) → login → dashboard shows live numbers → logout → next API call shows the login panel.
3. Repeat the Phase 0 timings and dashboard measurements.
4. Check the exe build still works: `python Build_exe.py`. If it can't run here, explain why in CHANGES.md.
5. Write docs/ecc/CHANGES.md: every file changed and why, before/after numbers, findings skipped and why, and anything I must test manually (live Wi-Fi capture, real firewall block, real email).
6. Commit.

## Finish
Print a final summary of 10 lines or fewer: tests before/after, endpoint and dashboard timings before/after, number of findings fixed/skipped, and the commit list (`git log --oneline main..HEAD`).
