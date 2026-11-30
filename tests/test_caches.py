"""TTL caches added for per-packet / per-poll lookups (P2, P3, P17)."""
from __future__ import annotations

import network_identity
from network_identity import NetworkInterface
from protected_endpoint_registry import ProtectedEndpointRegistry


def test_local_ips_cached_memoises_and_expires(monkeypatch):
    calls = []
    monkeypatch.setattr(network_identity, "get_local_ips", lambda: calls.append(1) or {"127.0.0.1", "10.0.0.2"})
    network_identity.clear_local_ips_cache()
    first = network_identity.get_local_ips_cached()
    first.add("mutated-by-caller")
    second = network_identity.get_local_ips_cached()
    assert second == {"127.0.0.1", "10.0.0.2"}  # callers get a copy
    assert len(calls) == 1
    network_identity.get_local_ips_cached(max_age=0)
    assert len(calls) == 2
    network_identity.clear_local_ips_cache()


class _Store:
    def __init__(self):
        self.calls = 0
        self.ips = ("10.0.0.5",)

    def list_active_protected_ips(self):
        self.calls += 1
        return self.ips


def test_registry_caches_and_invalidates():
    store = _Store()
    reg = ProtectedEndpointRegistry(store, cache_ttl=60)
    assert reg.active_protected_ips() == {"10.0.0.5"}
    assert reg.active_protected_ips() == {"10.0.0.5"}
    assert store.calls == 1
    store.ips = ("10.0.0.5", "10.0.0.6")
    reg.invalidate()
    assert reg.active_protected_ips() == {"10.0.0.5", "10.0.0.6"}
    assert store.calls == 2


def test_registry_failure_is_not_cached():
    class Broken(_Store):
        def list_active_protected_ips(self):
            self.calls += 1
            raise RuntimeError("db locked")

    store = Broken()
    reg = ProtectedEndpointRegistry(store, cache_ttl=60)
    assert reg.active_protected_ips() == set()
    assert reg.active_protected_ips() == set()
    assert store.calls == 2


def test_interface_addresses_cached_but_detect_is_live(monkeypatch):
    import app

    calls = []

    def fake_interfaces():
        calls.append(1)
        return [NetworkInterface(name="eth9", addresses=("192.168.9.9",), kind="ethernet")]

    monkeypatch.setattr(app, "get_interfaces", fake_interfaces)
    monkeypatch.setattr(app, "_interface_cache", None)
    a = app.usable_interface_addresses()
    a[0]["ipv4"] = "mutated"
    b = app.usable_interface_addresses()
    assert b[0]["ipv4"] == "192.168.9.9" and len(calls) == 1
    app.usable_interface_addresses(max_age=0)
    assert len(calls) == 2
