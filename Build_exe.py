"""Build CHIPI-IDPS.exe (PyInstaller, one folder) and optionally add a Desktop shortcut.

Run from the project folder (the one with app.py) with the venv active:
    pip install pyinstaller pywebview pillow
    python build_exe.py            # build
    python build_exe.py --dry-run  # only print what would be bundled
It FINDS the AI model files and static/templates folders itself and bundles them,
and it collects the libraries your venv actually has. Nothing is guessed.
"""
import argparse, importlib.util, os, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
NAME = "CHIPI-IDPS"
ARTIFACTS = ["advanced_ids_model.h5", "scaler.pkl", "label_classes.json",
             "feature_names.json", "clip_thresholds.json"]
SKIP = {"dist", "build", "venv", ".venv", "env", "__pycache__", "node_modules", "site-packages", "logs"}
# Imported dynamically by the app (capture_session exports) or needing data files -> collect everything.
COLLECT_ALL = ["webview", "pythonnet", "clr_loader", "scapy", "docx", "openpyxl",
               "tensorflow", "keras", "sklearn"]


def find_artifacts():
    found = {}
    for dp, dn, fn in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in SKIP and not d.startswith(".")]
        for f in fn:
            if f in ARTIFACTS:
                found.setdefault(f, []).append(dp)
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-shortcut", action="store_true")
    args = ap.parse_args()
    os.chdir(ROOT)
    sep = os.pathsep
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
           "--console", "--uac-admin", "--name", NAME]

    data_dirs = []                                   # (absolute dir, relative name)
    for d in ("templates", "static"):
        if os.path.isdir(d):
            data_dirs.append((os.path.abspath(d), d))
        else:
            print(f"WARNING: folder '{d}' not found -> not bundled")
    found = find_artifacts()
    art_dirs = set()
    for name in ARTIFACTS:
        if name not in found:
            print(f"WARNING: AI artifact '{name}' NOT FOUND in the project -> AI Inspection will stay UNAVAILABLE")
        else:
            if len(found[name]) > 1:
                print(f"NOTE: '{name}' found in several places, using {found[name][0]}")
            art_dirs.add(found[name][0])
    art_rel = []
    root_files = []
    for d in sorted(art_dirs):
        rel = os.path.relpath(d, ROOT)
        if rel == ".":
            print("NOTE: AI files sit in the project root; bundling them inside the app AND beside the exe")
            root_files.extend(n for n in ARTIFACTS if d in found.get(n, [])[:1])
        else:
            data_dirs.append((d, rel))
        art_rel.append(rel)
    for absd, rel in data_dirs:
        cmd += ["--add-data", f"{absd}{sep}{rel}"]
    for name in root_files:                      # lands in the bundle root, where __file__-relative lookups look
        cmd += ["--add-data", f"{os.path.join(ROOT, name)}{sep}."]

    for pkg in COLLECT_ALL:
        if importlib.util.find_spec(pkg):
            cmd += ["--collect-all", pkg]
        else:
            print(f"(not installed, skipped: {pkg})")

    logo = os.path.join("static", "assets", "chipi-logo.jpg")
    if os.path.isfile(logo):
        try:
            from PIL import Image
            Image.open(logo).convert("RGBA").save("chipi.ico", sizes=[(256, 256), (64, 64), (32, 32), (16, 16)])
            cmd += ["--icon", "chipi.ico"]
        except Exception as exc:
            print(f"(icon skipped: {exc})")
    cmd.append("launcher.py")

    print("\nPyInstaller command:\n ", " ".join(f'"{c}"' if " " in c else c for c in cmd), "\n")
    if args.dry_run:
        return
    subprocess.check_call(cmd)

    out = os.path.join(ROOT, "dist", NAME)
    # cwd-relative lookups (the launcher chdirs next to the exe) need these beside the exe too.
    for rel in art_rel:
        dst = out if rel == "." else os.path.join(out, rel)
        for name in ARTIFACTS:
            for d in found.get(name, [])[:1]:
                if os.path.relpath(d, ROOT) == rel:
                    os.makedirs(dst, exist_ok=True)
                    shutil.copy2(os.path.join(d, name), dst)
    if os.path.isfile(".env"):
        shutil.copy2(".env", out)
    if os.path.isdir("data") and not os.path.exists(os.path.join(out, "data")):
        shutil.copytree("data", os.path.join(out, "data"))
        print("Copied existing data/ (accounts, endpoints, runtime_config.json) beside the exe.")
    print(f"\nBuilt: {os.path.join(out, NAME + '.exe')}")

    if os.name == "nt" and not args.no_shortcut:
        exe = os.path.join(out, NAME + ".exe")
        ps = ("$d=[Environment]::GetFolderPath('Desktop');$s=(New-Object -ComObject WScript.Shell)"
              f".CreateShortcut(\"$d\\CHIPI SOC.lnk\");$s.TargetPath='{exe}';$s.WorkingDirectory='{out}';"
              f"$s.IconLocation='{exe}';$s.Save()")
        subprocess.call(["powershell", "-NoProfile", "-Command", ps])
        print("Desktop shortcut created: CHIPI SOC")


if __name__ == "__main__":
    main()