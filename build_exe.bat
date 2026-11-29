@echo off
pip install pyinstaller pywebview pillow || exit /b 1
python build_exe.py