from pathlib import Path

p = Path("detect.py")
text = p.read_text(encoding="utf-8")

old = '''def ai_status() -> Dict[str, Any]:
    """Return AI engine status."""
    if _ai_model is None and _ai_error is None:
        _load_ai_model()

    return {
        "ai_available": _ai_available,
        "ai_error": _ai_error,
        "model_path": MODEL_PATH,
        "scaler_path": SCALER_PATH,
    }'''

new = '''def ai_status() -> Dict[str, Any]:
    """Return AI engine status."""
    if _ai_model is None and _ai_error is None:
        _load_ai_model()
    if _anomaly_model is None and _anomaly_error is None:
        _load_anomaly_model()

    return {
        "ai_available": _ai_available,
        "ai_error": _ai_error,
        "model_path": MODEL_PATH,
        "scaler_path": SCALER_PATH,
        "anomaly_available": _anomaly_available,
        "anomaly_error": _anomaly_error,
    }'''

count = text.count(old)
print("occurrences found:", count)

if count == 1:
    text = text.replace(old, new)
    p.write_text(text, encoding="utf-8")
    print("PATCHED OK")
elif count == 0:
    print("NO MATCH -- file content differs from expected, need to inspect manually")
else:
    print("MULTIPLE MATCHES -- unsafe to auto-patch, need manual edit")