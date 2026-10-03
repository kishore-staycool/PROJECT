# Placeholder: protected_endpoint_registry.py
"""Protected endpoint registry for multi-user IDPS.

This module resolves which IP addresses are registered protected endpoints
and which user owns them. It is the authoritative source for "is this
destination IP a protected asset?" at runtime.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Set

logger = logging.getLogger(__name__)


class ProtectedEndpointRegistry:
    """Registry of protected endpoints owned by authenticated users."""

    def __init__(self, auth_store):
        self.auth_store = auth_store

    def active_protected_ips(self) -> Set[str]:
        """Return all currently active protected IPs across all users."""
        try:
            return set(self.auth_store.list_active_protected_ips())
        except Exception as exc:
            logger.warning("Failed to list active protected IPs: %s", exc)
            return set()

    def match_packet(self, source_ip: str, destination_ip: str) -> Optional[str]:
        """Return the protected IP if either source or destination is protected.

        Returns:
            - The protected IP if exactly one of source/destination is protected.
            - None if neither is protected or both are protected (ambiguous).
        """
        try:
            src_protected = self.auth_store.is_protected_ip(source_ip)
            dst_protected = self.auth_store.is_protected_ip(destination_ip)
        except Exception as exc:
            logger.warning("Protected IP check failed: %s", exc)
            return None

        if src_protected and not dst_protected:
            return source_ip
        if dst_protected and not src_protected:
            return destination_ip
        return None

    def match_endpoint(
        self, source_ip: str, destination_ip: str
    ) -> Optional[Any]:
        """Return endpoint metadata for the protected side of a packet.

        Returns a SimpleNamespace with:
          - endpoint_id
          - protected_ip
          - owner_user_id
          - side ("source" or "destination")
        or None if no protected endpoint matches.
        """
        protected_ip = self.match_packet(source_ip, destination_ip)
        if protected_ip is None:
            return None

        try:
            finder = getattr(self.auth_store, "find_endpoint_match", None)
            if callable(finder):
                found = finder(str(protected_ip))
                if found:
                    return found
            owner_finder = getattr(self.auth_store, "find_endpoint_owner_id", None)
            if callable(owner_finder):
                owner_user_id = owner_finder(str(protected_ip))
                if owner_user_id is not None:
                    from types import SimpleNamespace
                    return SimpleNamespace(
                        endpoint_id=None,
                        protected_ip=str(protected_ip),
                        owner_user_id=owner_user_id,
                        side="source" if source_ip == protected_ip else "destination",
                    )
        except Exception as exc:
            logger.warning("Endpoint match failed: %s", exc)
        return None