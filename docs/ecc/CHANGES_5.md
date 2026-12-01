# ECC task 5 – CHIPI uses the v3 AI model; real exe rebuilt and launch-verified

Branch `ecc-optimisation`, commits `8fc710f..HEAD` (list at the end). Nothing was pushed; no branch was switched.
`.env` was never modified. It was read once, read-only, to list its `IDPS_AI*` key names (only `IDPS_AI_THRESHOLD` is set), because a model setting there would have changed the default.
`advanced_ids_model.h5`, `best_model.keras`, `scaler.pkl` and `scaler.pkl.corrupted.bak` are unchanged. There was no real packet capture, no netsh run and no e-mail sent.

## Results

| Check | Result |
|---|---|
| pytest, full suite | **404 passed, 5 skipped**, 0 failed (348.8 s). The 5 skipped are the opt-in Playwright tests (`CHIPI_E2E=1` not set; not run this round) |
| New tests `tests/test_ai_v3.py` | **12 passed** |
| `tests/test_build_exe.py`, re-run against the spec the real build regenerated | 4 passed |
| Real build `python Build_exe.py` | exit 0, **217 s**, started 2026-12-01 21:56:11 |
| Exe | `D:\ECC_IDPS\dist\CHIPI-IDPS\CHIPI-IDPS.exe`, **53,334,158 bytes**, built 2026-12-01 21:59. Whole `dist\CHIPI-IDPS` folder: 1,730,104,885 bytes |
| Shipped `.env` / `data\*.db` | **none**. `data\` and `logs\` beside the exe are empty folders; `.env.example` is shipped |
| v3 files in the build | `advanced_ids_model_v3.h5`, `scaler_v3.pkl` and `label_classes.json` in `_internal\` **and** beside the exe |
| Launch of the real exe | dashboard HTTP 200; v3 loaded; AI self-test DoS = 1.000, PortScan = 0.996; clean shutdown with exit code 0. Details below |

## 1. detect.py: v3 model, switchable

detect.py is a frozen file. It was changed only because v3 replaces the broken legacy model (28.72 % accuracy, `eval_results.txt`).

The diff is limited to AI loading and prediction: 58 lines added and 7 removed (`1ef4c7f`). The rule, behaviour and anomaly detectors, fusion, thresholds and `DetectionResult` are unchanged.

`IDPS_AI_MODEL` selects the AI path:

| Value | Model | Scaler | Input | Labels |
|---|---|---|---|---|
| unset, empty or `v3` (**default**) | `advanced_ids_model_v3.h5` (`compile=False`) | `scaler_v3.pkl` via joblib (Pipeline arcsinh → MinMaxScaler) | `scaler.transform`, then **clip to [0,1]** | 14 classes of `label_classes.json` (index = list position), read from the model's folder, mapped as below |
| `legacy` | `best_model.keras` | `IDPS_AI_SCALER` or `scaler.pkl` (pickle) | `scaler.transform`, no clip (as before) | the old 8-entry `_LABEL_MAP` |
| any other value | that path (the pre-task-5 meaning of the variable) | `IDPS_AI_SCALER` or `scaler.pkl` | as legacy | as legacy |

**Behaviour to know:**
- In v3 mode `IDPS_AI_SCALER` is ignored on purpose, so an old `scaler.pkl` setting cannot silently feed v3 the wrong scaling.
- If the v3 model's output count differs from the number of classes in `label_classes.json`, the AI layer reports an error and stays unavailable instead of mislabelling.
- `ai_status()` gained an `ai_mode` key, and the load log line now names the mode.

**Why the test suite stays on legacy:** `tests/conftest.py` sets `IDPS_AI_MODEL` to the `best_model.keras` path, so all pre-existing tests still exercise the legacy behaviour exactly as before. The v3 path is covered by `tests/test_ai_v3.py`.

## 2. v3 class → verdict category mapping

Every category below already exists in `detect._family`, `risk_engine` weights and the `policy_engine.RESPONSE_MATRIX`, so neither engine needed a change.

| v3 class (`label_classes.json`) | Category used by detect / risk_engine / policy_engine |
|---|---|
| BENIGN | BENIGN |
| Bot | Bot |
| DDoS | DDoS |
| DoS GoldenEye | DoS |
| DoS Hulk | DoS |
| DoS Slowhttptest | DoS |
| DoS slowloris | DoS |
| FTP-Patator | BruteForce |
| SSH-Patator | BruteForce |
| Infiltration | Infiltration |
| PortScan | PortScan (reported as reconnaissance, as before) |
| Web Attack - Brute Force | WebAttack |
| Web Attack - Sql Injection | WebAttack |
| Web Attack - XSS | WebAttack |

Any unknown class name maps to `UNKNOWN`, which fusion already treats as an untyped AI layer.

## 3. Tests (`tests/test_ai_v3.py`, 12 tests)

- **Env-var selection**, 4 cases run in fresh subprocesses: default, `v3`, `legacy`, and a path. `v3` ignores `IDPS_AI_SCALER`.
- **v3 loads:** 14 outputs, and the class list equals `label_classes.json`.
- **20 synthetic rows:** log-normal values in all 20 features each return a score in [0,1] and a known category.
- **Mapping:** the table above holds for all 14 classes, and every category has a policy row and a risk weight.
- **Self-test:** the synthetic DoS Hulk and PortScan flows are classified DoS and PortScan with scores at or above `AI_THRESHOLD`.
- **Integrity:** `model_integrity` accepts the v3 files against `model_hashes.json`.
- **Spot-check against `eval_results_v3.txt`:** the exact v3 test split is rebuilt (same steps and seed 42 as `train_eval_v3.py`; the test asserts 397,392 rows). Up to **200 rows per class** go through the v3 scaler, clip and model:
  - Classes with 200 or fewer test rows (Infiltration 7, Web Attack - Sql Injection 4, Web Attack - XSS 130) are checked in full. Their predictions must equal their confusion-matrix row in `eval_results_v3.txt` **exactly**, and they do.
  - Larger classes use a seeded sample of 200. Sample recall must agree with the recorded recall within 4 binomial standard errors.
  - 5 rows per class also go one at a time through `detect._predict_ai`, the live path, and must give the same category as the batch prediction.
  - This is a spot check, not the full test set.
- **Legacy unchanged:** the suite runs detect in legacy mode, and `_predict_ai` in legacy mode equals the pre-task-5 computation (no clip, argmax, `_LABEL_MAP`) on 20 rows.

## 4. Integrity list and build

- **`model_hashes.json`:** adds `advanced_ids_model_v3.h5` (`8a91a716…28fa9`) and `scaler_v3.pkl` (`b0f4141b…5f195d`). The three existing hashes are unchanged. `python model_integrity.py --update` now includes the v3 files.
- **`Build_exe.py`:** `ARTIFACTS` adds the two v3 files, so they are bundled in `_internal\` and copied beside the exe. `label_classes.json` was already in the list.
- **`CHIPI-IDPS.spec`:** this is the file PyInstaller regenerated during the real build. It contains the v3 datas and project-local paths.
- **Not bundled:** `docx` and `openpyxl` are not installed in the venv. The build printed `(not installed, skipped: docx)` / `(… openpyxl)`, and the earlier build's spec had no entries for them either. The capture-session DOCX/XLSX exports are therefore not in this exe. This is not new, but it is still open.
- **Build log errors:** `ERROR: Hidden import 'tensorflow.__internal__…' not found` comes from PyInstaller's TensorFlow collection. The launched exe loads TensorFlow and the model normally (below).
- **`chipi.ico`:** the build rewrites it from `static/assets/chipi-logo.jpg`. It was already modified before this task and is left uncommitted.

## 5. Real exe build and launch check

**Previous build:**
- The old `dist\CHIPI-IDPS` contained runtime databases (`idps.db`, `incidents.db`, `firewall.db`, `soc_events.db`, `capture_sessions\sessions.db`) and a WebView profile from someone running it.
- It was **moved aside unchanged** to `D:\ECC_IDPS\_ecc_tmp\dist_CHIPI-IDPS_before_task5` (gitignored), not deleted. Delete it when it is no longer needed.
- `dist\CHIPI-IDPS.zip` from before task 4 is still in `dist\` and was not opened.

**Build:** `python Build_exe.py` (the real build, not `--dry-run`) exited 0 in 217 s. As every previous build has, it also refreshed the "CHIPI SOC" desktop shortcut.

**Launch setup:**
- The exe itself, `CHIPI-IDPS.exe`, not `python app.py`, run from a copy of `dist\CHIPI-IDPS` in the session scratchpad so `dist\` stays clean.
- Environment:
  - `__COMPAT_LAYER=RunAsInvoker`, because the shell is not elevated and the exe requests admin;
  - `IDPS_FIREWALL_MODE=off`;
  - `IDPS_AI_SELFTEST=true`.
- `data\runtime_config.json`: `{"capture_interface": "CHIPI_NO_SUCH_INTERFACE", "auto_detect_interface": false}`.

**Launch results** (start 22:00:51; lines quoted from the exe's `logs\app_runtime.log`):

| Check | Result |
|---|---|
| Dashboard | `GET http://127.0.0.1:5050/` returned **HTTP 200**, 93,095 bytes, `<title>CHIPI — AI SOC / IDS / IPS</title>`, about 8 s after launch. `/api/auth/me` returned **401** (no login), as expected |
| Firewall | `Firewall mode=off (source: os-env), elevated=False, allowlist=0 entries, active_blocks=0` |
| Capture | Not started: `Configured capture interface 'CHIPI_NO_SUCH_INTERFACE' not found or unavailable` with `(no substitute interface is selected)` |
| v3 loaded | `22:01:45 detect: AI model loaded: advanced_ids_model_v3.h5 (mode v3)` and `app: AI engine: mode=v3 available=True model=advanced_ids_model_v3.h5 error=None` |
| Integrity check | no `NOT loading` line. The frozen exe verifies against the `model_hashes.json` beside it, and the v3 files were accepted |
| AI on synthetic attacks (no longer 0.000) | `AI self-test: synthetic DoS Hulk -> label=DoS score=1.000 (mode v3, advanced_ids_model_v3.h5)` and `AI self-test: synthetic PortScan -> label=PortScan score=0.996 (mode v3, advanced_ids_model_v3.h5)` |
| Clean shutdown | `taskkill /PID` **without** `/F` (a close request) → `app: Stopping AI-IDPS...` → `app: Shutdown complete.`; the exe exited with **code 0**; nothing was listening on 5050 afterwards |

**What the self-test is:** with `IDPS_AI_SELFTEST=true` (default **off**), `ai_selftest.py` scores two synthetic flows through `detect._predict_ai`, the same path live packets use.
- Each feature value is the per-class **median** of the CICIDS2017 CSV rows (inf/NaN dropped). Neither flow is a real capture.
- Medians of other classes are not all classified as attacks. For example, the DDoS median was classified BENIGN in a pre-check. That is why the self-test uses DoS Hulk and PortScan.

**Seen but not caused by this check:** the log shows `POST /api/auth/login` → 403 at 22:04:04. No login request was sent during the check. It most likely came from someone using the dashboard window the exe opened.

**Not covered:**
- The elevated path: UAC, real firewall rules, real capture.
- How v3 performs on live traffic. The v3 metrics in `eval_results_v3.txt` are CICIDS2017 hold-out numbers, not live-network numbers. Web Attack recall there is very low (Brute Force 4.51 %, XSS 0 %, SQL Injection 0 %).

## Commits

```
3255856 build: bundle advanced_ids_model_v3.h5 and scaler_v3.pkl in the exe
1236a6a test(ai): v3 loading, 14 outputs, category mapping, spot-check vs eval_results_v3, legacy unchanged
698ea65 feat(app): log the AI engine status at warm-up; opt-in AI self-test
318d09a chore(integrity): list the v3 model and scaler in model_hashes.json
1ef4c7f feat(detect): use the v3 AI model by default, switchable with IDPS_AI_MODEL
8fc710f feat(model): add the v3 CICIDS2017 classifier, its scaler, training script and results
```

Left untracked on purpose (earlier evaluation rounds, not part of this change): `eval_model.py`, `eval_results.txt`, `train_eval_v2.py`, `eval_results_v2.txt`, `advanced_ids_model_v2.h5` (`scaler_v2.pkl` is gitignored).
