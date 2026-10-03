"""Interface selection utility for packet capture.

Selection contract (strict, never substitutes another adapter):

* ``preferred_name`` supplied  -> return the non-loopback interface with exactly
  that name, otherwise ``None``.  The caller must report the registered
  interface as unavailable; it must never be replaced by a different adapter.
* ``preferred_name`` not supplied -> auto-select: the first non-loopback
  interface that has a usable (non loopback / non link-local / non unspecified)
  address, otherwise ``None``.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import List, Optional

from network_identity import NetworkInterface

logger = logging.getLogger(__name__)


def _usable_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).split("%")[0])
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified)


def select_interface(
    interfaces: List[NetworkInterface],
    preferred_name: Optional[str] = None,
) -> Optional[NetworkInterface]:
    """Select the interface for capture. See module docstring for the contract."""
    if not interfaces:
        return None

    usable = [iface for iface in interfaces if not iface.loopback]
    if not usable:
        return None

    if preferred_name is not None and str(preferred_name).strip():
        wanted = str(preferred_name).strip()
        for iface in usable:
            if iface.name == wanted:
                return iface
        logger.warning(
            "interface.select.preferred_unavailable preferred=%s available=%s "
            "(no substitute interface is selected)",
            wanted, [iface.name for iface in usable],
        )
        return None

    for iface in usable:
        if any(_usable_address(addr) for addr in iface.addresses):
            return iface
    return None