# ECC task 4 – escalation ladder, alert storm, alert sound, bug sweep, exe hygiene

Branch `ecc-optimisation`, commits `425b6dc..HEAD` (list at the end). Nothing was pushed and `main` was not touched.
`.env` was never opened. Tests use a fake netsh and a fake SMTP; there was no real packet capture.

## Results

| Check | Before (end of task 3) | After |
|---|---|---|
| pytest | 308 passed, 3 skipped | **392 passed**, 5 skipped. The 5 skipped are the opt-in Playwright tests, and **all 5 pass** with `CHIPI_E2E=1` |
| Playwright E2E | 3/3 | **5/5** (2 new; test 3 now proves the severe-DoS PERMANENT path) |
| flake8 (`--select=E9,F63,F7,F82`, baseline excludes) | 6 (pre-existing) | **6, identical**: the untracked `dashboard_state.backup.py` and frozen `detect.py:378` |
| `python Build_exe.py --dry-run` | copied `.env` and `data/` | Prints `Copied beside the exe: .env.example, model_hashes.json, best_model.keras, anomaly_isolation_forest.pkl` and `NOT copied (by design): .env; data/ (...)`. Adds `--noupx --version-file version_info.txt` |
| Alert storm (4 floods from one source, 1000 s apart, enforce mode) | 4 incidents, 9 alert e-mails | **1 incident, 2 e-mails**, 12 002 detections suppressed (counted) |

The E2E list the task asks for:

| Required check | Covered by |
|---|---|
| A DoS flood gives an immediate PERMANENT block | `test_risk_chart_markers_and_permanent_block` (`dos-severe`) |
| A brute force (HIGH_RISK, uncorroborated) gets an immediate 1 h block | `test_bruteforce_high_risk_gets_an_immediate_1h_block` |
| A second packet from an already-blocked IP creates no new incident or e-mail | `test_blocked_source_makes_no_new_incident_or_mail_and_sound_plays_once` (enforce-fake server) |
| The alert sound fires once per qualifying event | Same test: `window.CHIPI_SOUND_LOG`; no repeat across two poll intervals |

**Note on "immediate PERMANENT":**
- Problem 1 replaced "permanent on first sight" with the ladder. A first DoS is therefore a 1 h block.
- The only way a first flood becomes PERMANENT is the severe override (`IDPS_PERMANENT_RISK_SCORE`, default 95).
- Synthetic floods score about 77 with the AI layer warm (the browser server) and about 90 without it. The `dos-severe` lab scenario therefore lowers the threshold to **75 for that replay only** (`SCENARIO_SETTINGS`).
- The product default stays 95. A first flood that really scores 95 or more is permanent at once.

## Problems 1 and 2: one escalation ladder for DoS and BruteForce

### Final policy table

| Detection | Action | Duration |
|---|---|---|
| **DoS** ATTACK, single source | BLOCK, escalation ladder | offence 1: **1 h**, 2: **2 h**, 3: **6 h**, 4: **1 day**, 5+: **PERMANENT** |
| DoS, severe (risk ≥ `IDPS_PERMANENT_RISK_SCORE`, 95) | BLOCK | **PERMANENT at once, at any step** (the override sits on top of the ladder) |
| **BruteForce**, any verdict: ATTACK (failed logins observed) **or** HIGH_RISK (metadata only, capped at 0.72) | BLOCK, the same ladder with its **own** counter | 1 h → 2 h → 6 h → 1 day → PERMANENT. The severe override **never** applies |
| BruteForce HIGH_RISK with `IDPS_BLOCK_HIGH_RISK_BRUTEFORCE=false` | the task 2 behaviour | alert; TEMP_BLOCK 15 min on the 2nd event within 10 min |
| DDoS ATTACK | BLOCK each source | `IDPS_BLOCK_DDOS_SECONDS` (30 min). **Unchanged:** never on the ladder, never PERMANENT |
| DoS while ≥ 3 sources flood the same target (spoofing guard) | BLOCK | 1 h. **Unchanged:** temporary, does not advance the ladder |
| PortScan, WebAttack / Bot / Infiltration, anomaly-only, others | unchanged from task 2 | — |

**Basis.** The ladder follows the two recognised open-source ban managers. The exact numbers are the operator's decision, not values invented here.
- **fail2ban:**
  - `bantime.increment = true` makes each repeat ban of the same IP longer (`bantime.multipliers` / `bantime.factor`, capped by `bantime.maxtime`).
  - The `recidive` jail gives a long ban to IPs that keep coming back. The ladder's final PERMANENT step plays that role.
  - Bans are counted in fail2ban's persistent database, which is the equivalent of `policy_offences` here.
  - An old record stops counting after a period of good behaviour (`dbpurgeage` / the recidive `findtime`). That is the equivalent of `IDPS_OFFENCE_RESET_SECONDS` (30 days).
- **CrowdSec:**
  - Remediation decisions are time-limited: the default profile bans for 4 h.
  - Its documented profile option `duration_expr` lengthens the ban with the number of earlier decisions for the same IP (`GetDecisionsCount`).
  - This is the same "longer each time" idea, per IP and per scenario. That matches this ladder's per (IP, family) counter.

### Rules (all in `policy_engine.py`)

- **The counter.**
  - It is keyed per **(source IP, attack family)**, so a source's DoS and BruteForce counts are independent.
  - An **offence** is one attack episode: a new one starts after `IDPS_OFFENCE_GAP_SECONDS` (120 s) of quiet, as in task 3.
  - Offences persist in `policy_offences` (firewall database) across restarts.
  - A restart in the middle of an attack continues the current offence.
- **What counts.**
  - An offence is recorded only when its block was actually applied.
  - *Review fix:* if the first block of an episode is refused (cap, failure, protected IP), the episode start is forgotten. The next packet opens the offence again instead of the whole episode being lost.
- **Manual unblock never lowers the count.** The next offence goes to the next step. Tested in `test_app_second_dos_episode_is_step_2_even_after_manual_unblock`, and in the `dos-repeat` scenario: flood, operator unblock, flood gives 2 h.
- **Reset:** with no offence of that family for `IDPS_OFFENCE_RESET_SECONDS` (30 days), the next offence is step 1 again. The rule compares the newest offence with now, and each pair of consecutive offences with each other.
- **Severe override vs the ladder.** The override is checked before the ladder, for DoS only. A DoS with risk ≥ 95 is PERMANENT whatever its step, including offence 1. It still counts as an offence, so later DoS offences keep climbing. Below 95 the ladder alone decides.
- **A running block that steps up** (for example, in dry-run, where nothing is suppressed) is extended in place, with the new reason, and the incident's block times update.
- **Removed:**
  - `IDPS_PERMANENT_AFTER_REPEATS`, `IDPS_PERMANENT_WINDOW_SECONDS`, `IDPS_PERMANENT_BRUTEFORCE`, and the "repeat → PERMANENT" branch.
  - `IDPS_BLOCK_DOS_SECONDS` / `IDPS_BLOCK_BRUTEFORCE_SECONDS` are still read as step 1 if the new `STEP1` variable is not set, so old `.env` files keep working.
- **Trade-off: HIGH_RISK brute force blocks on first sighting.**
  - A HIGH_RISK BruteForce verdict is metadata only (repeated short SSH sessions, no failed login seen). Blocking it at once raises the false-positive risk for shared or NAT'd clients, such as an office or a VPN exit doing many legitimate logins.
  - Because it shares the ladder, five such episodes in a row (each within 30 days of the last) end in a PERMANENT block.
  - **Mitigations:**
    - `IDPS_FIREWALL_ALLOWLIST` for known shared addresses.
    - `IDPS_BLOCK_HIGH_RISK_BRUTEFORCE=false` returns HIGH_RISK to alert-only.
  - The python-reviewer suggested capping HIGH_RISK below PERMANENT. That was not done, because the task states the same 5-step ladder applies to any BruteForce verdict. It is recorded here instead.

## Problem 3: alert/incident storm for an already-blocked IP

**What happened before.** The attacker's packets keep arriving after a block: Windows drops them, but it cannot stop the attacker transmitting. Every new detect.py alert episode from that blocked source went through incident, policy and e-mail again. That produced new incidents (after the 900 s idle window or the 1 h lifetime cap), new HIGH/CRITICAL toasts and new e-mails.

**Fix (`app.py`, plus a read-only `firewall_manager.status_for(ip)` / `active_block(ip)`).**
- **When it applies.** Before an incident is created or an alert sent, for ATTACK, HIGH_RISK and reconnaissance alike, `status_for(src)` is checked. If the source holds an **active** block (BLOCKED, PENDING or **PERMANENT**), the detection:
  - creates no incident, no toast and no e-mail;
  - is added quietly to the block's existing ACTIVE incident (`incident_manager.touch`: packet_count, last_seen, detection methods);
  - is counted as suppressed.
- **What is not suppressed:** DRY_RUN, EXPIRED, UNBLOCKED, FAILED, SKIPPED_PROTECTED, and a block past its expiry that the sweeper has not closed yet.
- **Telemetry is unchanged.** Live Traffic, packet counters and the risk chart keep counting every packet.
- **The suppression lifts by itself** when the block expires or is unblocked. The next packet is handled normally and can open a new offence.
- **The counter:** "Suppressed (already blocked)" shows on the Firewall page, both as a total in the banner and per active block. It is also in `/api/firewall/status` (`suppressed_already_blocked`) and `/api/firewall/blocks` (`suppressed`).
- **By design:** while a source is actively blocked, policy is not evaluated for it, so neither the ladder nor the severe override changes a running block. An attacker who keeps attacking until the block expires starts a new offence (the next step) at that moment. A PERMANENT source never re-triggers until a human unblocks it.

| Measured (4 DoS floods from one source, 1000 s apart, real pipeline, enforce mode with fake netsh) | Before | After |
|---|---|---|
| Incidents | 4 | **1** (updated quietly) |
| Alert e-mails | 9 | **2** (the alert and the block e-mail of the first flood) |
| Suppressed detections | — | 12 002 |

## Problem 4: alert sound

- **The tone.** The 0.05-gain 880 Hz beep is replaced by a short two-partial chime (1319 Hz + 1976 Hz, 6 ms attack, about 0.35 s decay).
  - It is synthesised with Web Audio, so there is no audio file.
  - Master gain is 0.95 × volume, through a limiter (`DynamicsCompressor`, threshold −2 dB, ratio 20), so it is near peak but cannot clip.
  - At the default volume of 80 % the peak amplitude is about 0.47, against the old 0.05: roughly 9× louder (+19 dB). At 100 % it is about 0.59 (+21 dB).
- **Once per event.** Each new HIGH/CRITICAL incident id and each new block id sounds at most once, ever. Events that arrive in the same poll (an incident and its block) share one chime, so it never loops. `window.CHIPI_SOUND_LOG` records each chime for the E2E test.
- **Settings → Alert sound:** a volume slider and a **Test sound** button.
  - The topbar on/off switch and the volume are stored with the user's notification preferences (`sound_enabled`, `sound_volume`), not in localStorage.
  - New columns are added to existing databases with `ALTER TABLE`.
  - The volume must be an integer from 0 to 100.

## Problem 5: web-attack audit (app.py → policy_engine)

**No wiring bug was found.** `tests/test_webattack_path.py` drives detect.py's real field names and values through `process_packet`:
- `attack_type` / `suspected_attack_type` = "WebAttack"
- `detected_by` = {"ai", "anomaly"} or {"ai", "rule"}
- `ai_score`

It proves two things:
- **ATTACK and HIGH_RISK** WebAttack verdicts both reach the `corroborated_ai` row. With AI ≥ 0.90 and a non-AI source agreeing, the result is TEMP_BLOCK (15 min) plus the block e-mail. Otherwise it is NOTIFY plus the alert e-mail.
- Behaviour hits arrive as `"rule"` in `detected_by`, which the gate accepts.

**The real limits are on the detection side (detect.py is frozen and was not changed):**
1. **Only the AI classifier ever labels WebAttack** (`_LABEL_MAP[6]`).
   - None of the flow rules (DoS / PortScan / Infiltration) and none of the behavioural detectors (PortScan / DoS / BruteForce / DDoS) outputs WebAttack.
   - An agreeing non-AI source can therefore only be the **anomaly detector**: its layer has no family, so it "agrees" with any label.
   - A WebAttack blocks only when the AI is ≥ 0.90 confident **and** the flow is anomalous. Otherwise it alerts. This is asserted in `test_no_non_ai_detector_ever_labels_webattack`.
2. **It is flow-based, not content-based.** The model sees packet sizes, timing, flags and rates, never HTTP payloads. **HTTPS (TLS) traffic cannot be content-inspected at all**: a SQL injection or path traversal inside TLS looks like any other short HTTPS exchange. Reliable web-attack blocking needs a layer that sees the decrypted request, such as a WAF or reverse proxy in front of the service, or the web server's own logs feeding a fail2ban-style rule.
3. `AI_THRESHOLD` and the 0.90 corroboration bar were **not** lowered.

## Problem 6: full bug sweep

### Fixed in this task

| ID | Fix | Commit |
|---|---|---|
| S10 | Notification preferences accept only real JSON booleans (`bool("false")` was True); a list body or a non-boolean value gives 400 | `33db616` |
| S11 | Dashboard shell, interface detection, detection reset and capture stop no longer return raw exception text | `56c60d7` |
| S12 | Endpoint names must be strings of at most 128 characters; criticality and status are validated (ACTIVE/INACTIVE) | `56c60d7` |
| S14 | Registering an existing address gets the same 201 (no `user_id`, no mail); the resend cooldown gets the generic 200 | `56c60d7` |
| P29 | A database error during e-mail verification gives 503, not "invalid token" | `56c60d7` |
| S8 | Runtime start/stop and detection reset are administrator-only (`IDPS_ADMIN_EMAILS`, or the first verified account, fixed once resolved) | `07e9fce`, `6b23684` |
| S19 | An operator's stop is sticky: endpoint changes no longer restart it | `07e9fce` |
| S18 | One full traceback per exception type per 60 s; the rest are DEBUG lines, with a count of skipped ones | `07e9fce` |
| P30 | `find_endpoint_match` implemented: endpoint matches carry the real `endpoint_id` | `e021ad5` |
| P19 | `lifetime_packets` / `lifetime_attacks` (real totals) next to the window counts, which stay unchanged | `95d5d87` |
| P26 | `log_level` applied; `firewall_enabled=false` forces mode off; `ai_threshold`, `alert_severities` and `protected_ips` log "ignored, use …" | `9e75cbb` |
| P35 | `get_local_ips()` includes every adapter's addresses (Scapy's table, or psutil if installed) | `39ad555` |
| P33 | Launcher (frozen; a real bug): a failing `import app` is written to `logs/launcher_error.log` and exits 1 | `9e305d6` |
| P34 | Sniffer `__main__` demo (frozen; pure performance): `sleep` instead of a busy spin. The PacketSniffer class is unchanged | `9e305d6` |
| P31 | Model files are checked against SHA-256 (`model_hashes.json`) before detect.py unpickles them; a mismatch is not loaded. detect.py is untouched | `138aef7`, `530b4c3` |
| P32 | The build no longer ships `.env` or `data/` (Problem 7) | `540c022` |
| D1 | Nothing left: no unused imports remain in the non-frozen files | — |
| D4 (firewall.py part) | Nothing left in firewall.py (it is no longer frozen) | — |
| Task 2 low | The page title is "Firewall", not "Firewall Blocks" | `e78fc54` |
| Task 3 low | The risk series and its markers are visible to whichever side is protected, like the tables | `b694430` |
| Task 3 "not fixed" | `CHIPI_BLOCK_*` rules missing from `firewall.db` are adopted at start-up (enforce mode, elevated) as visible PERMANENT blocks you can unblock; one on a protected IP is deleted | `b0c00e0`, `08caa13` |

Already fixed in tasks 1–3, confirmed again: P1 (task 2: firewall rewrite), P6 and P16 (task 2: write-behind and incident lifecycle), P8 (task 2: worker, dedup, expiry), P21 (`a20c9f5`: heap-indexed prune with an equivalence test), S15 (task 1).

### Still skipped, and why

| ID | Why it stays out of scope |
|---|---|
| **P14** | `flow_tracker.py` (frozen): its per-flow statistics *are* the model's input features. Running sums, caps or an LRU would change feature values, and so detection. |
| **P15** | `sniffer.py` (frozen): putting a bounded queue and worker between Scapy and the pipeline would drop or delay packets under load, which changes what detect.py sees. That is a detection-behaviour change, not a pure performance fix. |
| **D4** (detect.py / sniffer.py part) | Unused imports and locals in frozen files: neither a bug nor a performance fix, so the frozen rule applies. Removing `from feature_extractor import …` could also change import side effects. |
| Design: spoofed sources | A single spoofed source can still climb the ladder or hit the severe override (as in task 3). Mitigations: the protected/allowlist checks, the multi-source guard and the permanent cap. |
| Design: SUSPICIOUS-only detections | Logged only (LOG level, as decided in task 2), not a bug. |
| Residual (review) | Registration timing: a new address waits for the SMTP send and an existing one doesn't, so timing can still reveal an account (the responses are identical). Fixing it needs asynchronous sending with rollback. Low: the app listens on 127.0.0.1 only. |
| Residual (review) | Lifetime counters track at most 10 000 protected IPs (bounded memory); further IPs count in the overall total only. |

## Problem 7: `.env` never ships

1. **Build** (`Build_exe.py`; the PyInstaller invocation is unchanged apart from Problem 8's two flags):
   - **Copied beside the exe:** `.env.example`, `model_hashes.json`, `best_model.keras` and `anomaly_isolation_forest.pkl`.
   - **Never copied:** `.env` and `data/`.
   - **Created empty:** `data/`, `data/capture_sessions/` and `logs/`. Databases are created on demand, so a new install starts with no accounts and no history.
   - **Also fixed:** detect.py loads `best_model.keras` and the anomaly model from the exe folder, but the build never shipped them, so the exe ran without its AI and anomaly layers.
   - `--dry-run` prints the copy and not-copied lists, and no longer rewrites `chipi.ico`.
2. **First run** (`first_run.py`, called at the top of `app.py`):
   - Without an `IDPS_FLASK_SECRET`, CHIPI writes `chipi_local.env` with a fresh random 64-hex secret. It is written once and atomically, and never overwritten.
   - Only that key is ever read from the file: a planted file cannot set other options.
   - A real `.env` value wins. An empty `IDPS_FLASK_SECRET=` (from a copied `.env.example`) is filled.
   - The setting source shows as "local config at …". The file is git-ignored.
3. **Mail server on the Settings page:**
   - **Fields:** host, port, sender, user name and password.
   - **Storage:** the new `app_settings` table in the auth database (`data/idps.db`). The password is encrypted with **Windows DPAPI** (`secret_store.py`, ctypes, bound to the Windows account). It is write-only in the API and never logged.
   - **Precedence:** a saved host wins over `IDPS_SMTP_*`; clearing it falls back to `.env`.
   - **Access:** administrator only. **Send test e-mail** goes to the administrator, at most 5 per 5 minutes, with a generic error message.
   - Everyone can see which source is in use.
4. **First account without a mail server.**
   - A fresh install has no mail server, and only the administrator can set one, so nobody could register.
   - While **no account exists**, **no mail server is configured** and the request is from **this machine**, the first registration is created verified and becomes the administrator. CHIPI listens on 127.0.0.1 only.
   - It is atomic, so one winner only.
   - Every later account needs e-mail verification.
   - Residual (security review): on a shared Windows machine, any local user who registers first becomes the administrator. Set `IDPS_ADMIN_EMAILS` to pin it.
5. `python Build_exe.py --dry-run` succeeds and lists `.env` under "NOT copied" (`tests/test_build_exe.py`).

## Problem 8: Windows build hygiene

- **UPX off:**
  - `Build_exe.py` passes `--noupx`. PyInstaller packs with UPX whenever UPX is on PATH, and UPX-packed binaries are a common antivirus false-positive trigger.
  - `CHIPI-IDPS.spec` now has `upx=False` in both places. The spec is frozen; this change is the operator's explicit Problem 8 decision.
- **Version metadata:** `version_info.txt` (CompanyName, FileDescription, ProductName, ProductVersion, OriginalFilename, FileVersion, InternalName, LegalCopyright) is passed with `--version-file` and in the spec (`version='version_info.txt'`). Update the numbers per release.
- **No packer or obfuscator** beyond PyInstaller's defaults.
- **`docs/USER_FIRST_RUN.md`:** plain-language steps for "Windows protected your PC" → **More info** → **Run anyway**, plus first-start, e-mail and sound notes.
- **This reduces false positives but cannot guarantee zero SmartScreen or Defender prompts.**
  - SmartScreen judges an unsigned exe by reputation, which a new build does not have.
  - Only a code-signing certificate removes the prompt reliably; an EV certificate does so at once.
  - The problem is not "fixed"; it is made less likely.

## Reviews (python-reviewer, security-reviewer)

Neither review found a high-severity issue.

**Fixed:**
- **Security reviewer:**
  - `chipi_local.env` could set any variable; it now sets only `IDPS_FLASK_SECRET`.
  - `model_integrity` crashed on a malformed list and failed open in the exe. It now handles bad input, and the exe reads the list only from its own folder and loads no model without it.
  - The mail test endpoint is rate-limited, with a generic error (the exception class revealed open or closed ports).
  - DPAPI errors now report the real Windows error code.
- **Python reviewer:**
  - First-account race.
  - Administrator could move to an older account.
  - A refused first block lost the whole episode.
  - Non-atomic episode check.
  - SMTP user name mixed `.env` and saved settings.
  - Orphan-adoption race.
  - Partial-file read of `chipi_local.env`.

**Not changed, by design:**
- **No escalation while blocked:** suppression skips policy for an actively blocked source (Problem 3 says suppression lifts when the block ends).
- **HIGH_RISK brute force can reach PERMANENT:** the task requires the same ladder for any BruteForce verdict.
- **Registration timing:** a residual, recorded above.

## New or changed settings (all in `.env.example`)

| Variable | Default | Meaning |
|---|---|---|
| `IDPS_DOS_STEP1_SECONDS` … `STEP4` | 3600 / 7200 / 21600 / 86400 | DoS ladder steps 1–4 (offence 5+ is PERMANENT) |
| `IDPS_BRUTEFORCE_STEP1_SECONDS` … `STEP4` | 3600 / 7200 / 21600 / 86400 | BruteForce ladder steps 1–4 |
| `IDPS_OFFENCE_RESET_SECONDS` | 2592000 (30 days) | With no offence of a family for this long, the ladder restarts at step 1 |
| `IDPS_BLOCK_HIGH_RISK_BRUTEFORCE` | true | false = HIGH_RISK BruteForce alerts only (escalates to a 15 min TEMP_BLOCK) |
| `IDPS_PERMANENT_RISK_SCORE` | 95 | (kept) The severe-DoS override |
| `IDPS_OFFENCE_GAP_SECONDS` | 120 | (kept) Quiet time that starts a new offence |
| `IDPS_ADMIN_EMAILS` | empty | Administrators (comma-separated); empty means the first verified account |
| `IDPS_VERIFY_MODELS` | true | SHA-256 model check before loading (`python model_integrity.py --update` after retraining) |
| `IDPS_SMTP_USERNAME` | empty | SMTP login when it differs from `IDPS_SMTP_FROM` |
| `IDPS_SMTP_HOST/PORT/FROM/PASSWORD`, `IDPS_FLASK_SECRET` | — | Now listed in `.env.example`; mail can also be set on the Settings page |
| Removed | — | `IDPS_PERMANENT_AFTER_REPEATS`, `IDPS_PERMANENT_WINDOW_SECONDS`, `IDPS_PERMANENT_BRUTEFORCE`. `IDPS_BLOCK_DOS_SECONDS` / `IDPS_BLOCK_BRUTEFORCE_SECONDS` still work as step 1 |

## Notes and deviations

- **Line endings.**
  - The patch scripts first rewrote 10 LF files as CRLF, inside `9ba0ad9`, `33db616`, `56c60d7` and `39ad555`.
  - `dd80c0a` restores the original endings, and the end state matches the original styles.
  - History was not rewritten. `git log -p --ignore-cr-at-eol` shows the real changes of those commits.
- **Frozen files touched, and why:**
  - `sniffer.py`: P34, the demo loop only.
  - `launcher.py`: P33, a real bug.
  - `CHIPI-IDPS.spec`: `upx=False` and the version file (Problem 8).
  - `Build_exe.py`: the copy behaviour (Problem 7), plus `--noupx --version-file` (Problem 8).
  - detect.py, risk_engine.py, flow_tracker.py and the model, scaler and manifest files are unchanged. `model_hashes.json` is a new file.
- **E2E harness fix:** the helper registered the endpoint before the UI login had completed. That only worked because an earlier test had already started capture.
- **One rule per IP:** in E2E, the synthetic brute force also trips the DoS detector. A source's single Windows rule holds the longest block any family asked for.

## Lab checklist (real Windows, as Administrator, `IDPS_FIREWALL_MODE=enforce`)

1. **Fresh install.**
   - Build with `python Build_exe.py` and confirm `dist/CHIPI-IDPS` has no `.env` and no `*.db`.
   - Start it, register the first account (no mail needed), and set the mail server under Settings. Send a test e-mail.
2. **DoS ladder (`hping3 -S --flood`, from Kali):**
   - First flood: a 1 h rule `CHIPI_BLOCK_<kali-ip>`.
   - Unblock it on the Firewall page and flood again (after 2 min of quiet): 2 h. Do it again: 6 h.
3. **Storm.** While blocked, keep flooding:
   - The incident's packet count rises, and "Suppressed (already blocked)" rises.
   - There is no new incident, toast or e-mail.
4. **Brute force.** Run `hydra -l root -P list.txt ssh://<target>`: a 1 h block on the first sighting.
5. **Sound.** Turn it on in the topbar, set the volume in Settings and press Test sound. One chime per new HIGH/CRITICAL incident or block.
6. **Orphan rules.**
   - Stop CHIPI, delete `data/firewall.db` and start it again.
   - The old `CHIPI_BLOCK_*` rules appear as "adopted" PERMANENT blocks you can unblock.

## Commits (task 4)

```
54ed3ab fix(policy): an episode whose first block failed is not lost; atomic episode check
804dee7 fix(first-run): write chipi_local.env atomically
08caa13 fix(firewall): orphan adoption re-checks the active set under the lock
5340964 fix(mail): SMTP host, sender, user name and password always come from one source
6b23684 fix(auth): atomic first-account bootstrap; the administrator never moves silently
530b4c3 fix(security): address security-reviewer findings (task 4)
cf43396 test(e2e): task 4 browser checks - severe DoS PERMANENT, brute force 1 h, no storm, one chime
f27da04 build: no UPX and real Windows version metadata; end-user SmartScreen guide
6d10066 feat(auth): first account on a fresh install works without a mail server
90c375c feat(settings): mail server (SMTP) on the Settings page, password encrypted with DPAPI
fed6102 fix(app): the first-run secret also fills an empty IDPS_FLASK_SECRET
05892f1 feat(app): first run without a .env generates a local config with a random secret
540c022 fix(build): never ship .env or data/ in the exe; ship .env.example and the models (P32)
b0c00e0 fix(firewall): adopt CHIPI_BLOCK_* rules that are missing from firewall.db (task 3 open item)
e78fc54 fix(ui): the Firewall page is titled 'Firewall', not 'Firewall Blocks' (task 2 low item)
b694430 fix(dashboard): risk-series and marker visibility match the tables (task 3 low item)
138aef7 fix(security): verify model files against SHA-256 before detect.py loads them (P31)
dd80c0a chore: restore the original LF line endings of 10 files
9e305d6 fix(launcher,sniffer): report start-up failures; no busy-spin in the demo loop (P33, P34)
39ad555 fix(network): get_local_ips includes every adapter's addresses (P35)
9e75cbb fix(config): apply or report runtime-config values that were silently ignored (P26)
95d5d87 fix(dashboard): real lifetime packet/attack totals next to the window counts (P19)
e021ad5 fix(endpoints): implement find_endpoint_match so matches carry endpoint_id (P30)
07e9fce fix(runtime): admin-only shared controls, sticky operator stop, rate-limited tracebacks (S8, S19, S18)
56c60d7 fix(api): API error hygiene and input validation (S11, S12, S14, P29)
afcda49 test(policy): web-attack corroborated block path end to end (audit, no bug)
339c883 feat(ui): louder one-shot alert chime, volume + test button saved per user
33db616 fix(auth): notification preferences accept only real booleans (S10)
9ba0ad9 fix(app): no new incident/alert/e-mail storm from an already-blocked source
ee7b31e feat(policy): shared 5-step escalation ladder for DoS and BruteForce
425b6dc docs(ecc): add ECC task 4 (escalation ladder, alert storm, sound, bug sweep, exe hygiene)
(+ this commit: docs(ecc): CHANGES_4.md)
```

## Real exe build and launch check (follow-up request)

The earlier `dist/CHIPI-IDPS` was a stale pre-task-4 build (3 Oct) that still shipped `.env` and a populated `data/`. It was moved aside, unchanged, to `D:\ECC_IDPS_stale_dist_pre_task4` so the account databases in it were not deleted; delete that folder when it is no longer needed. An old `dist/CHIPI-IDPS.zip` from before task 4 is still in `dist/` and was not opened; it probably contains the same `.env`.

- **Build:** `python Build_exe.py --no-shortcut` (PyInstaller 6.22.3 and pywebview 6.2.1, installed into `.venv` for this).
  - The first attempt failed at COLLECT with `PermissionError: Access is denied` while PyInstaller removed `dist\CHIPI-IDPS`, which looks like a transient file lock. Its partial output was deleted and the build rerun.
  - The rerun succeeded: 2026-12-01 13:27:50 to 13:33:20 (about 5.5 min), exit 0.
- **Output:** `D:\ECC_IDPS\dist\CHIPI-IDPS\CHIPI-IDPS.exe`, 53,329,970 bytes, SHA-256 `5d16df26905234b999e6e8baa957e341f1a359b821890530ca8b57251ce5875b`. The folder is 1.7 GB with 17,346 files.
  - Built with `--noupx`.
  - Version resource: CompanyName "CHIPI-IDPS Project", ProductName "CHIPI-IDPS", ProductVersion 1.0.0, OriginalFilename "CHIPI-IDPS.exe".
- **Contents:** no `.env`, no `chipi_local.env` and no `*.db` anywhere in the folder. `data/`, `data/capture_sessions/` and `logs/` are empty. `.env.example`, `model_hashes.json`, `best_model.keras` and `anomaly_isolation_forest.pkl` sit beside the exe.
- **Launch check:**
  - **Setup:** the exe itself, not `python app.py`, run from a copy outside the repo so `dist/` stays unpopulated.
  - **Environment:**
    - `__COMPAT_LAYER=RunAsInvoker`, because the shell is not elevated and the exe requests admin.
    - `IDPS_FIREWALL_MODE=off`, so no netsh runs.
    - `runtime_config.json` names a nonexistent capture interface, so no packet capture starts.
  - **Result:**
    - `GET http://127.0.0.1:5050/` returned **HTTP 200** (92,878 bytes, title "CHIPI — AI SOC / IDS / IPS") 14 s after start.
    - `/api/auth/me` returned 401, as expected without a login.
    - After stopping the process tree, nothing was listening on port 5050.
- **Not covered:** the native window and the admin-elevated path (SmartScreen, UAC, real firewall rules) need a manual run on the target machine; see the lab checklist.
