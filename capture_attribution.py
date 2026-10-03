"""Decide which users' ACTIVE capture sessions an observed packet belongs to.

Why this exists
---------------
Capture persistence used to depend on ``auth_store.find_endpoint_owner(ip)``
succeeding for the packet's source or destination.  Endpoints store a single
DHCP-assigned IPv4 address, so after the address changed (for example a Wi-Fi
reconnect) *no* packet matched any registered endpoint and the session recorded
nothing, silently.

Rule used here (documented, deterministic, no hard-coded addresses)
-------------------------------------------------------------------
A packet is attributed to a user's active session when EITHER:

1. ``endpoint_ip``       -- its source or destination equals one of the user's
                            currently registered endpoint IPs, OR
2. ``interface_binding`` -- one of the user's registered endpoints is bound to
                            the interface the sniffer is capturing on (stable
                            ``interface_name``), AND the packet touches an IPv4
                            address currently assigned to this machine.

Rule 2 is what keeps capture working after a DHCP change: the interface name
is stable while the IP is not.  An endpoint bound to a *different* interface
never matches through rule 2, so unrelated interfaces are not treated as the
protected endpoint.

Direction is computed honestly from addresses, never guessed:
destination is protected/local -> INBOUND, source is protected/local ->
OUTBOUND, both -> LOCAL, neither -> UNKNOWN.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterable

logger = logging.getLogger(__name__)

SCOPE_TTL_SECONDS = 2.0
SKIP_LOG_INTERVAL_SECONDS = 30.0


@dataclass(frozen=True)
class Attribution:
    user_id: int
    match: str            # "endpoint_ip" | "interface_binding"
    direction: str        # INBOUND | OUTBOUND | LOCAL | UNKNOWN
    protected_ip: str | None


def _norm(name) -> str:
    return str(name or "").strip().casefold()


def compute_direction(src_ip, dst_ip, own_ips: set[str]) -> str:
    src_own = src_ip in own_ips
    dst_own = dst_ip in own_ips
    if src_own and dst_own:
        return "LOCAL"
    if dst_own:
        return "INBOUND"
    if src_own:
        return "OUTBOUND"
    return "UNKNOWN"


class CaptureAttributor:
    """Resolves packet -> active capture sessions.

    scope_loader(user_id)   -> {"ips": set[str], "interfaces": set[str]}
                               (the user's ACTIVE registered endpoints)
    local_ips()             -> iterable of IPv4 strings assigned to this machine NOW
    selected_interface()    -> name of the interface the sniffer captures on
    """

    def __init__(
        self,
        scope_loader: Callable[[int], dict],
        local_ips: Callable[[], Iterable[str]],
        selected_interface: Callable[[], str | None],
        ttl: float = SCOPE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._scope_loader = scope_loader
        self._local_ips = local_ips
        self._selected_interface = selected_interface
        self._ttl = ttl
        self._clock = clock
        self._cache: dict[int, tuple[float, dict]] = {}
        self._last_skip_log: dict[int, float] = {}
        self._lock = threading.Lock()

    def _scope(self, user_id: int) -> dict:
        now = self._clock()
        with self._lock:
            cached = self._cache.get(user_id)
            if cached and cached[0] > now:
                return cached[1]
        try:
            raw = self._scope_loader(user_id) or {}
        except Exception:
            logger.exception("capture.scope.load_failed user_id=%s", user_id)
            raw = {}
        scope = {
            "ips": {str(ip) for ip in raw.get("ips", ()) if ip},
            "interfaces": {_norm(n) for n in raw.get("interfaces", ()) if n},
        }
        with self._lock:
            self._cache[user_id] = (now + self._ttl, scope)
        return scope

    def invalidate(self) -> None:
        with self._lock:
            self._cache.clear()

    def attribute(self, src_ip, dst_ip, active_user_ids: Iterable[int]) -> list[Attribution]:
        """Return one Attribution per active user the packet belongs to."""
        try:
            local = {str(ip) for ip in (self._local_ips() or ())}
        except Exception:
            logger.exception("capture.local_ips.unavailable")
            local = set()
        selected = _norm(self._selected_interface())
        touches_local = src_ip in local or dst_ip in local

        results: list[Attribution] = []
        for user_id in active_user_ids:
            scope = self._scope(user_id)
            endpoint_ips = scope["ips"]

            if src_ip in endpoint_ips or dst_ip in endpoint_ips:
                match = "endpoint_ip"
            elif touches_local and selected and selected in scope["interfaces"]:
                match = "interface_binding"
            else:
                self._log_skip(user_id, src_ip, dst_ip, scope, selected, touches_local)
                continue

            own = endpoint_ips | local
            direction = compute_direction(src_ip, dst_ip, own)
            if dst_ip in own:
                protected = dst_ip
            elif src_ip in own:
                protected = src_ip
            else:
                protected = None
            results.append(Attribution(user_id, match, direction, protected))
        return results

    def _log_skip(self, user_id, src_ip, dst_ip, scope, selected, touches_local) -> None:
        now = self._clock()
        with self._lock:
            last = self._last_skip_log.get(user_id, -1e9)
            if now - last < SKIP_LOG_INTERVAL_SECONDS:
                return
            self._last_skip_log[user_id] = now
        if not scope["ips"] and not scope["interfaces"]:
            reason = "user_has_no_active_endpoints"
        elif not touches_local and scope["interfaces"]:
            reason = "packet_does_not_touch_any_local_address"
        elif selected not in scope["interfaces"]:
            reason = "capture_interface_not_bound_to_any_user_endpoint"
        else:
            reason = "no_match"
        logger.warning(
            "capture.packet.skipped reason=%s user_id=%s src=%s dst=%s capture_interface=%s "
            "endpoint_ips=%s endpoint_interfaces=%s (logged at most once per %ds per user)",
            reason, user_id, src_ip, dst_ip, selected or None,
            sorted(scope["ips"]), sorted(scope["interfaces"]), int(SKIP_LOG_INTERVAL_SECONDS),
        )