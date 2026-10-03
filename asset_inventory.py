# Placeholder: asset_inventory.py
"""Asset inventory for protected endpoints.

This module maintains a simple in-memory inventory of protected assets.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class AssetInventory:
    """Simple in-memory asset inventory."""

    def __init__(self):
        self._lock = threading.RLock()
        self._assets: Dict[str, Dict[str, Any]] = {}

    def upsert(
        self,
        ip: str,
        name: Optional[str] = None,
        criticality: str = "MEDIUM",
        status: str = "PROTECTED",
    ) -> None:
        """Add or update an asset."""
        with self._lock:
            self._assets[ip] = {
                "ip": ip,
                "name": name or ip,
                "criticality": criticality,
                "status": status,
            }

    def get(self, ip: str) -> Optional[Dict[str, Any]]:
        """Get an asset by IP."""
        with self._lock:
            return self._assets.get(ip)

    def list_all(self) -> list[Dict[str, Any]]:
        """List all assets."""
        with self._lock:
            return list(self._assets.values())


asset_inventory = AssetInventory()