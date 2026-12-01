"""Task 4 / Problem 7: the exe build never ships .env or data/ (dry run only, no PyInstaller run)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _dry_run() -> str:
    out = subprocess.run([sys.executable, str(REPO / "Build_exe.py"), "--dry-run"], cwd=REPO,
                         capture_output=True, text=True, timeout=180)
    assert out.returncode == 0, out.stderr[-800:]
    return out.stdout


def test_dry_run_excludes_env_and_data():
    text = _dry_run()
    copied = next(line for line in text.splitlines() if line.startswith("Copied beside the exe:"))
    items = [x.strip() for x in copied.split(":", 1)[1].split(",")]
    assert ".env" not in items and ".env.example" in items
    assert "model_hashes.json" in items and "best_model.keras" in items
    assert not any(x.startswith("data") for x in items)
    assert "NOT copied (by design): .env; data/" in text
    assert "Empty folders created beside the exe: data, data" in text


def test_build_script_has_no_env_or_data_copy():
    source = (REPO / "Build_exe.py").read_text(encoding="utf-8")
    assert 'shutil.copy2(".env"' not in source
    assert 'copytree("data"' not in source



def test_no_upx_and_version_metadata():
    text = _dry_run()
    assert "--noupx" in text and "--version-file version_info.txt" in text
    spec = (REPO / "CHIPI-IDPS.spec").read_text(encoding="utf-8")
    assert "upx=True" not in spec and spec.count("upx=False") == 2 and "version='version_info.txt'" in spec


def test_version_info_has_the_required_fields():
    """Evaluated with stand-ins for PyInstaller's version classes (PyInstaller is not a test dependency)."""
    fields = {}

    def StringStruct(key, value):
        fields[key] = value

    def ctor(*a, **k):
        return (a, k)

    namespace = {name: ctor for name in ("VSVersionInfo", "FixedFileInfo", "StringFileInfo", "StringTable",
                                         "VarFileInfo", "VarStruct")}
    namespace["StringStruct"] = StringStruct
    eval(compile((REPO / "version_info.txt").read_text(encoding="utf-8"), "version_info.txt", "eval"), namespace)
    for key in ("CompanyName", "FileDescription", "ProductName", "ProductVersion", "OriginalFilename"):
        assert fields.get(key), key
    assert fields["OriginalFilename"] == "CHIPI-IDPS.exe"
