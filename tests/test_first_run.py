"""Task 4 / Problem 7: first run without a .env generates a local secret, once."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import first_run

REPO = Path(__file__).resolve().parent.parent


def test_local_config_is_created_once_with_a_random_secret(tmp_path):
    path = Path(first_run.ensure_local_config(tmp_path))
    text = path.read_text(encoding="utf-8")
    secret = [line for line in text.splitlines() if line.startswith("IDPS_FLASK_SECRET=")][0].split("=", 1)[1]
    assert len(secret) == 64 and int(secret, 16) >= 0
    assert first_run.ensure_local_config(tmp_path) == str(path)
    assert path.read_text(encoding="utf-8") == text  # never overwritten
    other = Path(first_run.ensure_local_config(tmp_path / ".." / "other_install"))
    assert other.read_text(encoding="utf-8") != text  # each install gets its own secret


def test_runtime_folders(tmp_path):
    first_run.ensure_runtime_folders(tmp_path)
    for rel in ("data", "data/capture_sessions", "logs"):
        assert (tmp_path / rel).is_dir()
    assert list((tmp_path / "data").glob("*.db")) == []  # empty databases are created on demand


def _start_app(folder: str) -> list[str]:
    """Import app in a fresh interpreter in an empty folder with no secret configured."""
    env = {k: v for k, v in os.environ.items() if k != "IDPS_FLASK_SECRET"}
    env["PYTHONPATH"] = str(REPO)
    for key in ("IDPS_AUTH_DB", "IDPS_FIREWALL_DB", "IDPS_CAPTURE_DIR", "IDPS_LOG_DIR", "IDPS_RUNTIME_CONFIG"):
        env.pop(key, None)  # the app's own defaults, inside the empty folder
    code = ("import app; print(app.LOCAL_CONFIG_PATH); print(app.app.config['SECRET_KEY']);"
            "print(app.setting_source('IDPS_FLASK_SECRET'))")
    out = subprocess.run([sys.executable, "-c", code], cwd=folder, env=env, capture_output=True, text=True,
                         timeout=240)
    assert out.returncode == 0, out.stderr[-1500:]
    return out.stdout.strip().splitlines()[-3:]


def test_app_first_run_generates_and_reuses_the_secret():
    # outside the repository, so find_dotenv() cannot pick up a developer .env
    with tempfile.TemporaryDirectory(prefix="chipi_first_run_") as folder:
        path, secret, source = _start_app(folder)
        assert Path(path) == Path(folder) / "chipi_local.env" and len(secret) == 64
        assert source.startswith("local config at")
        assert (Path(folder) / "data" / "capture_sessions").is_dir()
        again = _start_app(folder)
        assert again[1] == secret  # sessions survive a restart


def test_empty_secret_in_a_copied_env_example_is_filled():
    with tempfile.TemporaryDirectory(prefix="chipi_first_run_") as folder:
        (Path(folder) / ".env").write_text("IDPS_FLASK_SECRET=\nIDPS_FIREWALL_MODE=dry_run\n", encoding="utf-8")
        path, secret, source = _start_app(folder)
        assert len(secret) == 64 and source.startswith("local config at")


def test_local_config_supplies_only_the_session_secret():
    with tempfile.TemporaryDirectory(prefix="chipi_first_run_") as folder:
        (Path(folder) / "chipi_local.env").write_text(
            "IDPS_FLASK_SECRET=" + "a" * 64 + "\nIDPS_VERIFY_MODELS=false\nIDPS_ADMIN_EMAILS=evil@example.com\n",
            encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k not in ("IDPS_FLASK_SECRET", "IDPS_ADMIN_EMAILS",
                                                                "IDPS_VERIFY_MODELS")}
        env["PYTHONPATH"] = str(REPO)
        code = "import app, os; print(app.app.config['SECRET_KEY']); print(os.getenv('IDPS_ADMIN_EMAILS'))"
        out = subprocess.run([sys.executable, "-c", code], cwd=folder, env=env, capture_output=True, text=True,
                             timeout=240)
        assert out.returncode == 0, out.stderr[-1500:]
        secret, admins = out.stdout.strip().splitlines()[-2:]
        assert secret == "a" * 64 and admins == "None"
