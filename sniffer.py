"""
sniffer.py

Packet capture layer for the AI-IDPS.

This module owns ONLY packet capture. It knows nothing about detection,
risk scoring, policy, flow tracking, or firewall enforcement, and it must
never import any of those modules. It is intentionally generic and
reusable — any application could import PacketSniffer to get a stream of
raw packets via a callback.
"""

import logging
import time

from scapy.all import AsyncSniffer
from scapy.error import Scapy_Exception

logger = logging.getLogger(__name__)


class PacketSniffer:
    """Thin, fail-safe wrapper around Scapy's AsyncSniffer."""

    def __init__(self, interface=None, filter=None, promisc=True):
        self.interface = interface
        self.filter = filter
        self.promisc = promisc
        self._sniffer = None
        self._running = False
        self._packet_callback = None
        # Populated on a failed start() so callers (AIIDPSApplication.start())
        # can surface *why* capture failed instead of only "sniffer failed to
        # start" -- e.g. distinguishing a missing Npcap/driver (Scapy_Exception),
        # an elevation problem (PermissionError), or the interface having
        # disappeared (OSError) from each other. Previously these exceptions
        # were only ever logged here and the caller got a bare False, with no
        # way to report the real category/reason up through runtime.failed.
        self.last_error_type: str | None = None
        self.last_error_message: str | None = None

    @property
    def running(self):
        """Whether capture is genuinely still active.

        Previously this returned our own `_running` flag, which is only
        ever flipped by start()/stop() -- if the underlying capture thread
        died on its own (NIC disconnected, permissions revoked mid-run,
        an unhandled error in Scapy's capture loop), this stayed True
        forever and the dashboard kept reporting RUNNING with no capture
        actually happening. Prefer the underlying sniffer's own `running`
        flag or thread liveness when available, so a dead capture thread
        is reported as not-running instead of silently masked.
        """
        if not self._running or self._sniffer is None:
            return False
        underlying_running = getattr(self._sniffer, "running", None)
        if underlying_running is not None:
            return bool(underlying_running)
        thread = getattr(self._sniffer, "thread", None)
        if thread is not None:
            return bool(thread.is_alive())
        return self._running

    def start(self, packet_callback):
        """Start asynchronous capture and return whether startup succeeded."""
        self.last_error_type = None
        self.last_error_message = None

        if self._running:
            logger.warning("Sniffer start() called but sniffer is already running; ignoring.")
            return True

        if not callable(packet_callback):
            logger.error("Sniffer start() requires a callable packet_callback.")
            self.last_error_type = "InvalidCallback"
            self.last_error_message = "packet_callback is not callable"
            return False

        self._packet_callback = packet_callback
        self._sniffer = None
        self._running = False
        logger.info("Capture interface: %s", self.interface if self.interface else "<scapy default>")

        try:
            candidate = AsyncSniffer(
                iface=self.interface,
                filter=self.filter,
                store=False,
                promisc=self.promisc,
                prn=self._safe_callback,
            )
            self._sniffer = candidate
            candidate.start()
            self._running = True
            logger.info("Sniffer started")
            return True
        except PermissionError as exc:
            logger.error("Permission denied starting packet capture; admin/root privileges may be required.")
            self.last_error_type = "PermissionError"
            self.last_error_message = (
                "Permission denied opening the capture interface -- this capture method "
                "requires elevated privileges (run as Administrator on Windows / root on "
                "Linux, or install/authorize Npcap in \"WinPcap API-compatible mode\")."
            )
        except Scapy_Exception as exc:
            logger.error("Scapy error starting sniffer: %s", exc)
            self.last_error_type = "Scapy_Exception"
            # Scapy raises this same exception type for both "no such
            # interface" and "no capture driver available" (e.g. Npcap not
            # installed on Windows) -- the message text is the only thing
            # that distinguishes them, so it is preserved verbatim rather
            # than collapsed into a generic phrase.
            self.last_error_message = str(exc)
        except OSError as exc:
            logger.error("OS/interface error starting sniffer (interface=%s): %s", self.interface, exc)
            self.last_error_type = "OSError"
            self.last_error_message = f"interface={self.interface}: {exc}"
        except KeyboardInterrupt:
            logger.info("Sniffer start interrupted by KeyboardInterrupt.")
            self.last_error_type = "KeyboardInterrupt"
            self.last_error_message = "capture startup was interrupted"
        except Exception as exc:  # noqa: BLE001 - capture startup must be fail-safe
            logger.exception("Unexpected error starting sniffer: %s", exc)
            self.last_error_type = type(exc).__name__
            self.last_error_message = str(exc)
        finally:
            if not self._running:
                self._sniffer = None
        return False

    def stop(self):
        """Stop capture safely and always reset internal state."""
        underlying = self._sniffer
        was_running = self._running
        self._running = False
        self._sniffer = None
        self._packet_callback = None

        if underlying is None:
            logger.debug("Sniffer stop() called while no underlying capture is active.")
            return

        try:
            underlying.stop()
        except Exception as exc:  # noqa: BLE001 - stop must never raise
            logger.warning("Error while stopping sniffer: %s", exc)
        finally:
            logger.info("Sniffer stopped")

    def _safe_callback(self, packet):
        """Invoke downstream callback without allowing it to kill capture."""
        callback = self._packet_callback
        if callback is None:
            logger.warning("Captured packet received after callback was cleared.")
            return
        try:
            callback(packet)
        except Exception as exc:  # noqa: BLE001 - callback isolation is required
            logger.warning("Error in packet_callback for captured packet: %s", exc)


# Backward-compatible optional module-level singleton.
sniffer = PacketSniffer()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    def _print_summary(pkt):
        print(pkt.summary())

    test_sniffer = PacketSniffer()
    started = test_sniffer.start(_print_summary)

    if started:
        try:
            print("Sniffing... press Ctrl+C to stop.")
            while test_sniffer.running:
                time.sleep(0.2)  # P34: the demo loop busy-spun a CPU core
        except KeyboardInterrupt:
            print("\nKeyboardInterrupt received, stopping sniffer.")
        finally:
            test_sniffer.stop()
    else:
        print("Sniffer failed to start.")
