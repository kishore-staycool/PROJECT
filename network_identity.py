"""Authoritative local network identity and interface discovery.

This module is intentionally independent of detection and firewall policy. It
provides one source of truth for local IP addresses and best-effort interface
metadata so the rest of the IDPS does not maintain competing local-IP lists.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    addresses: tuple[str, ...]
    up: bool | None = None
    kind: str | None = None
    description: str | None = None

    @property
    def loopback(self) -> bool:
        """Return whether this interface is a loopback interface.

        ``NetworkInterface`` deliberately stores portable metadata rather than
        a platform-specific ``loopback`` field.  Consumers can still make a
        deterministic loopback decision from the authoritative ``kind`` value
        or from the interface addresses themselves.
        """
        if (self.kind or "").lower() == "loopback":
            return True
        if not self.addresses:
            return False
        try:
            return all(ipaddress.ip_address(address).is_loopback for address in self.addresses)
        except ValueError:
            # Invalid/unknown addresses must not be treated as loopback.
            return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def get_local_ips() -> set[str]:
    """Return locally assigned IPv4/IPv6 addresses using stdlib mechanisms.

    Discovery is best-effort. Failure to discover an address must never cause
    security enforcement to guess; callers should retain their configured
    protected-IP policy as an additional safety layer.
    """
    addresses: set[str] = {"127.0.0.1", "::1"}

    try:
        hostname = socket.gethostname()
        _, _, host_addresses = socket.gethostbyname_ex(hostname)
        addresses.update(addr for addr in host_addresses if _is_ip(addr))
    except OSError as exc:
        logger.debug("Hostname IP discovery failed: %s", exc)

    # UDP connect does not send traffic but asks the OS routing stack which
    # local address would be used for the destination.
    for destination in (("8.8.8.8", 80), ("2001:4860:4860::8888", 80, 0, 0)):
        family = socket.AF_INET6 if len(destination) == 4 else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.connect(destination)
                local = probe.getsockname()[0]
                if _is_ip(local):
                    addresses.add(local)
        except OSError as exc:
            logger.debug("Routing probe for %s failed: %s", destination[0], exc)

    # P35: the hostname lookup and the routing probes only see the primary
    # adapter; secondary NICs (VirtualBox/Hyper-V host-only, a second LAN, VPN)
    # were missing, so their addresses were not treated as this host's own.
    addresses.update(_all_interface_addresses())
    return addresses


def _all_interface_addresses() -> set[str]:
    """Every unicast address on every adapter (psutil if installed, else Scapy's table)."""
    found: set[str] = set()
    try:
        import psutil  # optional
    except ImportError:
        psutil = None
    if psutil is not None:
        try:
            for entries in psutil.net_if_addrs().values():
                for entry in entries:
                    if entry.family in (socket.AF_INET, socket.AF_INET6):
                        found.add(str(entry.address).split("%", 1)[0])
        except Exception as exc:  # noqa: BLE001 - discovery is best-effort
            logger.debug("psutil address discovery failed: %s", exc)
    try:
        from scapy.config import conf

        items = getattr(getattr(conf, "ifaces", None), "items", lambda: [])()
        for _key, iface in items:
            found.update(_iface_addresses(iface))
    except Exception as exc:  # noqa: BLE001
        logger.debug("Scapy address discovery failed: %s", exc)
    return {a for a in found if _is_ip(a) and a not in {"0.0.0.0", "::"}}


def _classify_kind(name: str, description: str | None) -> str | None:
    """Best-effort interface-type classification from name/description
    text, for display purposes only (e.g. "Wi-Fi 192.168.1.105" vs
    "VirtualBox 192.168.56.1" in the endpoint registration UI). Never
    used for security decisions -- only loopback/usability matter there.
    Returns None when no keyword match is found, same as before this was
    added, so callers already handling None don't need to change.
    """
    haystack = f"{name} {description or ''}".lower()
    if any(term in haystack for term in ("virtualbox", "vmware", "vethernet", "virtual", "hyper-v", "wsl")):
        return "virtual"
    if any(term in haystack for term in ("wi-fi", "wifi", "wlan", "wireless", "802.11")):
        return "wifi"
    if any(term in haystack for term in ("ethernet", "eth", "lan", "local area connection")):
        return "ethernet"
    return None


def _iface_addresses(iface) -> tuple[str, ...]:
    """Collect every usable address Scapy knows for an interface.

    Scapy's single ``iface.ip`` can miss adapters (e.g. VirtualBox Host-Only)
    whose address is only present in ``iface.ips``. Only addresses are
    returned here; the interface identifier is never derived from them.
    """
    found: list[str] = []

    def add(value) -> None:
        if (
            isinstance(value, str)
            and value not in {"0.0.0.0", "::"}
            and not value.lower().startswith("fe80")
            and _is_ip(value)
            and value not in found
        ):
            found.append(value)

    add(getattr(iface, "ip", None))
    ips = getattr(iface, "ips", None)
    try:
        groups = ips.values() if hasattr(ips, "values") else [ips or ()]
        for group in groups:
            if isinstance(group, str):
                add(group)
            else:
                for value in group or ():
                    add(value)
    except Exception as exc:  # noqa: BLE001 - metadata is best-effort
        logger.debug("Reading iface.ips failed: %s", exc)
    return tuple(found)


def _os_addresses_by_name() -> dict[str, tuple[str, ...]]:
    """OS-reported IPv4 addresses keyed by lowercase adapter name.

    Requires the optional ``psutil`` package; returns an empty mapping when it
    is unavailable or fails.
    """
    try:
        import psutil
    except ImportError:
        return {}
    result: dict[str, tuple[str, ...]] = {}
    try:
        for name, entries in psutil.net_if_addrs().items():
            addrs = tuple(e.address for e in entries if e.family == socket.AF_INET and _is_ip(e.address))
            if addrs:
                result[name.lower()] = addrs
    except Exception as exc:  # noqa: BLE001
        logger.debug("psutil address discovery failed: %s", exc)
    return result


def get_interfaces() -> list[NetworkInterface]:
    """Return capture interfaces using Scapy/Npcap identifiers when available.

    On Windows, socket.if_nameindex() exposes names such as wireless_0 and
    ethernet_0, which are not valid Scapy/Npcap capture identifiers. Scapy's
    conf.ifaces keys are the actual NPF capture identifiers.
    """
    try:
        from scapy.all import conf, get_if_addr

        result: list[NetworkInterface] = []
        items = getattr(getattr(conf, "ifaces", None), "items", lambda: [])()
        os_addresses = _os_addresses_by_name()
        for scapy_key, iface in items:
            # Identifier is taken from Scapy exactly as before; never from an IP.
            capture_name = str(getattr(iface, "name", None) or scapy_key)
            address = getattr(iface, "ip", None)
            description = getattr(iface, "description", None)
            addresses = _iface_addresses(iface)
            if not addresses:
                addresses = (
                    os_addresses.get(capture_name.lower())
                    or os_addresses.get(str(description or "").lower())
                    or ()
                )
            is_loop = any(a in {"127.0.0.1", "::1"} for a in addresses) or address in {"127.0.0.1", "::1"}
            kind = "loopback" if is_loop or str(scapy_key).endswith("NPF_Loopback") else _classify_kind(capture_name, str(description) if description else None)
            result.append(NetworkInterface(name=capture_name, addresses=addresses, up=None, kind=kind, description=str(description) if description else None))
        if result:
            return result

        # Some test/runtime environments expose Scapy but not conf.ifaces.
        # Fall back to Scapy's address resolver for the platform interface
        # names rather than returning empty metadata.
        local_ips = sorted(get_local_ips())
        try:
            names = socket.if_nameindex()
        except (AttributeError, OSError):
            names = []
        for _, name in names:
            address = get_if_addr(name)
            addresses = (address,) if isinstance(address, str) and _is_ip(address) and address not in {"0.0.0.0", "::"} else ()
            result.append(NetworkInterface(name=name, addresses=addresses, up=None, kind=_classify_kind(name, None)))
        if result:
            return result
    except Exception as exc:  # noqa: BLE001 - discovery is fail-safe
        logger.debug("Scapy interface metadata unavailable: %s", exc)

    local_ips = sorted(get_local_ips())
    try:
        names = socket.if_nameindex()
    except (AttributeError, OSError):
        names = []
    if not names:
        return [NetworkInterface(name="default", addresses=tuple(local_ips))]
    return [NetworkInterface(name=name, addresses=(), up=None, kind=_classify_kind(name, None)) for _, name in names]


LOCAL_IPS_CACHE_TTL_SECONDS = 5.0
_local_ips_lock = threading.Lock()
_local_ips_cache: tuple[float, frozenset[str]] | None = None


def get_local_ips_cached(max_age: float = LOCAL_IPS_CACHE_TTL_SECONDS) -> set[str]:
    """get_local_ips() memoised for ``max_age`` seconds (returns a fresh set).

    get_local_ips() does a hostname lookup (DNS/NetBIOS, can block for seconds
    on Windows) plus two UDP routing probes; the packet pipeline needs the
    answer for every packet. Address changes are picked up within max_age.
    """
    global _local_ips_cache
    now = time.monotonic()
    cached = _local_ips_cache
    if cached is not None and now - cached[0] < max_age:
        return set(cached[1])
    with _local_ips_lock:
        cached = _local_ips_cache
        if cached is not None and time.monotonic() - cached[0] < max_age:
            return set(cached[1])
        ips = frozenset(get_local_ips())
        _local_ips_cache = (time.monotonic(), ips)
        return set(ips)


def clear_local_ips_cache() -> None:
    global _local_ips_cache
    _local_ips_cache = None


def is_local_ip(ip: str, local_ips: set[str] | None = None) -> bool:
    """Return True when an IP belongs to the local host."""
    if not _is_ip(ip):
        return False
    addresses = local_ips if local_ips is not None else get_local_ips()
    return ip in addresses 