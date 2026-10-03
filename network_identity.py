"""Authoritative local network identity and interface discovery.

This module is intentionally independent of detection and firewall policy. It
provides one source of truth for local IP addresses and best-effort interface
metadata so the rest of the IDPS does not maintain competing local-IP lists.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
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

    return addresses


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
        for scapy_key, iface in items:
            capture_name = str(getattr(iface, "name", None) or scapy_key)
            address = getattr(iface, "ip", None)
            addresses = (address,) if (
                isinstance(address, str)
                and address not in {"0.0.0.0", "::"}
                and _is_ip(address)
            ) else ()
            description = getattr(iface, "description", None)
            kind = "loopback" if address in {"127.0.0.1", "::1"} or str(scapy_key).endswith("NPF_Loopback") else _classify_kind(capture_name, str(description) if description else None)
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


def is_local_ip(ip: str, local_ips: set[str] | None = None) -> bool:
    """Return True when an IP belongs to the local host."""
    if not _is_ip(ip):
        return False
    addresses = local_ips if local_ips is not None else get_local_ips()
    return ip in addresses
