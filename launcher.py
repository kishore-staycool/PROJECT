"""CHIPI SOC desktop launcher (native window, no browser).

* data/, logs/, .env and the AI model folder live NEXT TO the .exe.
* Flask runs in a background thread; the dashboard opens in a native window
  (Edge WebView2 via pywebview). If that is unavailable it falls back to the browser.
* Closing the window stops the IDS runtime and exits.
"""
import os
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) \
    else os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)  # app.py / detect.py use relative data/, logs/ and .env paths
for d in ("data", "logs"):
    os.makedirs(d, exist_ok=True)

URL = "http://127.0.0.1:5050"


def wait_for_server(timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(URL + "/api/auth/me", timeout=1)
            return True
        except urllib.error.HTTPError:      # 401 means the server is up
            return True
        except Exception:
            time.sleep(0.5)
    return False


def _fail(message):
    """P33: report a start-up failure where a windowed exe user can find it, exit non-zero."""
    try:
        with open(os.path.join(BASE, "logs", "launcher_error.log"), "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + message + "\n")
    except OSError:
        pass
    print(message)
    try:
        input("Press Enter to exit...")
    except (EOFError, RuntimeError):
        pass
    os._exit(1)


def main():
    try:
        import app as chipi                  # after chdir so relative paths resolve beside the exe
    except Exception:                        # noqa: BLE001 - P33: never hide why CHIPI cannot start
        import traceback
        _fail("CHIPI could not start:\n" + traceback.format_exc())
        return
    threading.Thread(target=chipi.main, name="chipi-server", daemon=True).start()

    if not wait_for_server():
        _fail("CHIPI server did not start; see logs\\app_runtime.log")

    try:
        import webview
        try:
            webview.settings["ALLOW_DOWNLOADS"] = True   # PCAP/DOCX/XLSX downloads
        except Exception:
            pass
        webview.create_window("CHIPI SOC — AI IDS / IPS Console", URL,
                              width=1440, height=900, min_size=(1100, 700))
        webview.start(private_mode=False, storage_path=os.path.join(BASE, "data", "webview"))
    except Exception as exc:                 # no WebView2 / pywebview problem
        print(f"Native window unavailable ({exc}); opening the default browser instead.")
        import webbrowser
        webbrowser.open(URL)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    finally:
        try:
            chipi.ids_app.stop()
        except Exception:
            pass
        os._exit(0)


if __name__ == "__main__":
    main()