# CHIPI – ECC task 4: final policy decisions, alert-storm fix, louder alert sound, full bug sweep, exe hygiene

Run end to end WITHOUT asking me anything. Record decisions in docs/ecc/CHANGES_4.md.
Use the ECC agents/skills in .claude/ (python-reviewer, security-reviewer, e2e-runner, frontend skills).

## Rules (same hard limits as tasks 1-3)
- Folder D:\ECC_IDPS, branch `ecc-optimisation` only. Never push, never touch main, never rewrite history.
- Never open/print/commit `.env`. New settings go into `.env.example`.
- NEVER run real netsh/New-NetFirewallRule, real packet capture or real e-mail in tests. Mock them. Keep pytest green (currently 308 passed).
- STILL FROZEN: detect.py, risk_engine.py, sniffer.py, flow_tracker.py, all model/scaler/manifest files, Build_exe.py's core PyInstaller invocation, launcher.py's app logic, CHIPI-IDPS.spec. (Build_exe.py's .env-copy behaviour IS in scope to change, per Problem 4 below.)
- One logical change per commit.

## Problem 1 – DoS: a shared 5-step escalation ladder (operator's final decision, replaces earlier "permanent on first sight" instruction)
Build ONE shared escalation mechanism in policy_engine.py, used by both DoS (this problem) and BruteForce (Problem 2), keyed per (source IP, attack family). An "offence" is one attack episode for that source+family (existing `IDPS_OFFENCE_GAP_SECONDS` episode logic from task 3 stays as the definition of "a new offence"). Offence counts persist across restarts (existing `policy_offences` table from task 3).

Ladder (1-indexed by offence number for that source+family, each step env-overridable, every default in `.env.example`):

| Offence # | Duration | Env var (default) |
|---|---|---|
| 1 | 1 hour | `IDPS_DOS_STEP1_SECONDS` (3600) |
| 2 | 2 hours | `IDPS_DOS_STEP2_SECONDS` (7200) |
| 3 | 6 hours | `IDPS_DOS_STEP3_SECONDS` (21600) |
| 4 | 1 day | `IDPS_DOS_STEP4_SECONDS` (86400) |
| 5+ | PERMANENT | — |

Rules:
- Applies to confirmed single-source DoS ATTACK only. DDoS (many sources) is UNCHANGED from task 3: stays TEMP `IDPS_BLOCK_DDOS_SECONDS`, never enters this ladder, never permanent (spoofed-source reasoning already documented in CHANGES_3.md).
- A source still shielded by the existing multi-source spoofing guard is UNCHANGED (temporary, does not advance the ladder).
- `IDPS_PERMANENT_RISK_SCORE` (severe single-shot override) still applies on top of the ladder: an exceptionally high-risk DoS can jump straight to PERMANENT even on offence 1, as in task 3. Document this interaction clearly.
- If a block is manually unblocked by the operator before it expires, the offence COUNT is not reduced (manually ending a block early isn't the same as good behaviour) — the next offence still advances to the next step.
- A background reset: if a source has had NO offence of this attack family for `IDPS_OFFENCE_RESET_SECONDS` (default 30 days), its step counter resets to 1 on its next offence. Document this.
- Remove the now-unused single "permanent on first sight" branch and the old `IDPS_PERMANENT_AFTER_REPEATS`-only DoS path; the ladder replaces it (keep `IDPS_PERMANENT_RISK_SCORE` as the severity override above).
- Update `tools/attack_scenarios.py`'s `dos-repeat`/`dos-severe` scenarios and their tests for the new ladder (e.g. `dos-repeat` now asserts step1 then step2 durations, not TEMP-then-PERMANENT).

## Problem 2 – BruteForce: the SAME 5-step ladder as DoS (operator's final decision — not a separate ladder)
BruteForce uses the identical shared escalation mechanism from Problem 1, with its own independent step counters per source IP (a source's DoS offence count and BruteForce offence count are tracked separately, but both use the same 5-step duration ladder):

| Offence # | Duration | Env var (default) |
|---|---|---|
| 1 | 1 hour | `IDPS_BRUTEFORCE_STEP1_SECONDS` (3600) |
| 2 | 2 hours | `IDPS_BRUTEFORCE_STEP2_SECONDS` (7200) |
| 3 | 6 hours | `IDPS_BRUTEFORCE_STEP3_SECONDS` (21600) |
| 4 | 1 day | `IDPS_BRUTEFORCE_STEP4_SECONDS` (86400) |
| 5+ | PERMANENT | — |

Rules:
- Applies to ANY BruteForce verdict from detect.py — whether capped at HIGH_RISK (score <= BF_METADATA_CAP, no observed auth failures) or full ATTACK (with observed failures). First sighting now blocks for 1 hour (step 1), not alert-only. detect.py/risk_engine.py are NOT touched — only policy_engine's response changes.
- Same manual-unblock-does-not-reduce-step-count and `IDPS_OFFENCE_RESET_SECONDS` reset rule as Problem 1.
- Leave `IDPS_BLOCK_HIGH_RISK_BRUTEFORCE=true` (default true) as an env escape hatch to fall back to alert-only for HIGH_RISK if the operator decides later.
- Document the tradeoff in CHANGES_4.md: blocking on first HIGH_RISK (metadata-only, no confirmed failed login) sighting increases false-positive risk for shared/NAT'd clients; `IDPS_FIREWALL_ALLOWLIST` is the mitigation.
- Update/extend `test_policy_matrix.py`, `test_response_matrix_e2e.py` for the new ladder on both verdict tiers.

## Problem 3 – Stop the alert/incident storm for an already-blocked IP (real bug, not a networking limitation)
The attacker's packets keep physically arriving after a block (expected — Windows Firewall drops them, it can't stop the attacker's NIC from transmitting). The BUG is that CHIPI keeps creating fresh incidents/alerts/e-mails for every subsequent packet from an IP that is ALREADY actively blocked (status BLOCKED or PERMANENT, not expired).
Fix in app.py's packet-handling path (not detect.py/firewall.py's core logic):
1. Before creating a new incident or sending a new alert/e-mail for a source IP, check `firewall_manager.status_for(ip)` (add this read-only lookup to firewall.py's public API if it does not exist). If the IP has an ACTIVE block (BLOCKED, PENDING, or PERMANENT — not EXPIRED/UNBLOCKED/FAILED/DRY_RUN/SKIPPED_PROTECTED), do NOT create a new incident, do NOT send a new e-mail, do NOT fire a new toast.
2. The EXISTING incident for that source is still updated quietly (packet_count, last_seen, detection methods) so the dashboard numbers stay accurate — only the "new incident / new alert" side is suppressed.
3. Live Traffic / packet counters keep counting every packet as before (this is accurate network telemetry, not a bug) — only incident/alert/e-mail creation is suppressed for an actively-blocked source.
4. Once the block expires (TEMP) or is manually unblocked, the suppression lifts automatically and a new offence can be recorded normally (this interacts with Problem 1/2's permanent-on-first-sight logic — a permanently blocked IP should essentially never re-trigger since it can never reach a victim again without a human unblocking it first).
5. Add a small "Suppressed (already blocked)" counter visible somewhere sensible (Firewall page or incident drawer) so the operator can see how much noise was avoided, instead of it being invisible.
Tests: packet from an actively-blocked IP creates no new incident/e-mail but updates the existing one; packet from an expired/unblocked IP resumes normal incident creation; counter increments correctly.

## Problem 4 – Louder, non-repeating alert sound
Current: templates/index.html plays some kind of repeating "beat" tone for new HIGH/CRITICAL incidents and blocks.
Fix:
1. Replace it with a single, louder, distinct alert tone (think a short sharp "pop"/chime, not a siren or a loop) — generate it with the Web Audio API (no new audio file dependency) or ship one small royalty-free .wav/.mp3 if that is simpler and more reliably loud across browsers; either is fine, pick whichever is more robust.
2. It must play ONCE per new HIGH/CRITICAL incident and once per new block — never loop/repeat for the same event.
3. Default gain should be clearly louder than the current one (normalize to near-peak without clipping/distorting).
4. Add a "Test sound" button plus a volume slider in Settings, saved in the existing preferences API (not browser localStorage, so it is not per-browser).
5. Respect the existing sound on/off toggle already in the topbar.
Tests: Playwright check that the sound element/AudioContext is triggered exactly once per qualifying event, not on every poll tick.

## Problem 5 – Web attacks: verify the corroborated-block path actually fires, fix any bug found (do not loosen detect.py)
Operator wants web attacks against anything this host serves to reliably alert, block and e-mail. The existing policy already does this IF AI confidence >= 0.90 AND a non-AI method agrees (task 2's matrix). Audit this specific path end to end in app.py/policy_engine.py for bugs (wrong field read, wrong comparison, dead branch, a detection that never reaches policy_engine for this attack_type, etc.) and fix any you find — this is squarely in scope since it's an app.py/policy_engine.py wiring bug class, not a detect.py threshold change. If, after a genuine audit, no bug is found and the real limitation is simply that encrypted/HTTPS traffic can't be content-inspected by a flow-based detector, state that plainly and specifically in CHANGES_4.md (do not silently lower AI_THRESHOLD or the 0.90 corroboration bar to "make it fire more" — that is exactly the kind of invented-value change the operator asked NOT to do).

## Problem 6 – Full bug sweep: clear every remaining low-severity / previously-skipped item
Re-open findings.md, CHANGES.md, CHANGES_2.md and CHANGES_3.md. For every item marked "skipped" or "low severity, not fixed" that does NOT touch a frozen file's detection behaviour (detect.py/risk_engine.py thresholds, model files), fix it now. Specifically at minimum: S11/S12/S14/S18/S19, P29, P30, D1 remnants if any, the low-severity auth_service bool-coercion item (S10), and anything else in that category you find still open. Items that genuinely require a frozen-file threshold change stay skipped, but list each one explicitly by ID in CHANGES_4.md with why it's still out of scope — do not silently drop any from the list.

## Problem 7 – .env must never ship inside the built app
1. `Build_exe.py` currently copies `.env` (and `data/`, which holds account databases) into `dist/`. Stop copying `.env` entirely. Ship `.env.example` only.
2. On first run, if no `.env`/config exists next to the executable, app.py/launcher.py must generate a fresh random `IDPS_FLASK_SECRET` automatically and write a minimal local config file (not the operator's real `.env`) so the app works out of the box with no manual editing.
3. SMTP settings (host/port/username/password/from) must be settable from the Settings page in the UI (there is already a notification-preferences API; extend it or add a small "Mail server" settings section) instead of requiring `.env` editing. Persist them securely in the existing SQLite config store, not in plaintext logs.
4. Also stop copying `data/` (existing user account databases) into a fresh `dist/` build — a new install should start with empty databases, not someone else's test data. Decide and document whether `data/capture_sessions` and similar empty-structure folders still need to be created on first run (yes — create them, just don't copy populated .db files).
5. `python Build_exe.py --dry-run` must still succeed and show `.env` no longer in its copy list.

## Problem 8 – Windows build hygiene to reduce (not promise to eliminate) SmartScreen/AV false positives
Operator decided: best-effort only, no code-signing certificate yet.
1. In the PyInstaller spec/Build_exe.py: disable UPX compression if it is currently enabled (UPX-packed binaries are a very common AV false-positive trigger) — `upx=False`.
2. Add proper Windows version metadata to the build (CompanyName, FileDescription, ProductName, ProductVersion, OriginalFilename) via a PyInstaller version file — unsigned binaries with real metadata are flagged less often than ones with none.
3. Do NOT use any runtime packer/obfuscator beyond what PyInstaller already does by default.
4. Write `docs/USER_FIRST_RUN.md` (plain language, for an end user, not a developer): what "Windows protected your PC" means, exactly how to click "More info" → "Run anyway", and a one-line note that this is normal for a new, unsigned app and will reduce over time / go away entirely once the operator adds a certificate later.
5. State clearly in CHANGES_4.md that this reduces false positives but cannot guarantee zero SmartScreen/Defender prompts without a paid code-signing certificate — do not claim the problem is "fixed".

## Verify + report
- Full pytest (no regressions versus 308 passed), flake8 (no new errors), Playwright E2E including: a DoS flood producing an immediate PERMANENT block; a brute-force attempt (HIGH_RISK, uncorroborated) producing an immediate 1h block; a second packet from an already-blocked IP producing NO new incident/e-mail; the alert sound firing once per qualifying event.
- `python Build_exe.py --dry-run` confirming `.env` is excluded.
- docs/ecc/CHANGES_4.md: final policy table (with the fail2ban/CrowdSec references used as the stated basis per the operator's request for recognized standards, not invented numbers), every new env var, before/after on the alert-storm fix, the web-attack audit result, the full list of previously-skipped bugs now fixed (and any still intentionally skipped, with why), and the exe hygiene changes.
- Final summary <= 10 lines + `git log --oneline` of the new commits.
