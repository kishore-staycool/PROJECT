# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/templates', 'templates'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/static', 'static'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/advanced_ids_model.h5', '.'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/scaler.pkl', '.'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/label_classes.json', '.'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/feature_names.json', '.'), ('D:/downloads in c/CHIPI_IDPS_Final/CHIPI_IDPS_Final/clip_thresholds.json', '.')]
binaries = []
hiddenimports = []
tmp_ret = collect_all('webview')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('pythonnet')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('clr_loader')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('scapy')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('docx')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('openpyxl')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('tensorflow')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('keras')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('sklearn')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['launcher.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='CHIPI-IDPS',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # task 4: UPX-packed exes are a common antivirus false-positive trigger
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon=['chipi.ico'],
    version='version_info.txt',  # task 4: real Windows file metadata
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='CHIPI-IDPS',
)
