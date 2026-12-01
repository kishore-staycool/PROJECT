"""Encrypt small secrets at rest (the SMTP password set on the Settings page).

Windows: DPAPI (CryptProtectData), bound to the Windows account CHIPI runs as,
so a copied database is useless on another account or machine. Other
platforms are refused: the operator keeps using IDPS_SMTP_PASSWORD in .env.
Standard library only (ctypes).
"""
from __future__ import annotations

import base64
import sys

PREFIX = "dpapi:"
_ENTROPY = b"CHIPI-IDPS secret_store v1"


class SecretStoreUnavailable(RuntimeError):
    pass


def available() -> bool:
    return sys.platform == "win32"


def _blob(data: bytes):
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf, DATA_BLOB


def _call(fn_name: str, data: bytes) -> bytes:
    import ctypes

    blob_in, _keep_in, DATA_BLOB = _blob(data)
    entropy, _keep_e, _ = _blob(_ENTROPY)
    blob_out = DATA_BLOB()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    fn = getattr(crypt32, fn_name)
    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    # CryptProtectData and CryptUnprotectData take the same argument shape here
    ok = fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(blob_out))
    if not ok:
        raise SecretStoreUnavailable(f"{fn_name} failed (Windows error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def protect(plaintext: str) -> str:
    if not available():
        raise SecretStoreUnavailable("encrypted storage needs Windows (DPAPI); set IDPS_SMTP_PASSWORD in .env")
    return PREFIX + base64.b64encode(_call("CryptProtectData", plaintext.encode("utf-8"))).decode("ascii")


def unprotect(token: str) -> str:
    if not token.startswith(PREFIX):
        raise SecretStoreUnavailable("unknown secret format")
    if not available():
        raise SecretStoreUnavailable("encrypted storage needs Windows (DPAPI)")
    return _call("CryptUnprotectData", base64.b64decode(token[len(PREFIX):])).decode("utf-8")
