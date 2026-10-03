import unittest

from interface_selection import select_interface
from network_identity import NetworkInterface as N


def machine():
    return [
        N("Local Area Connection* 10", (), None, "ethernet"),
        N("Wi-Fi", ("10.202.23.190",), None, "wifi"),
        N("Ethernet 2", ("169.254.192.201",), None, "virtual"),
        N("Loopback Pseudo-Interface 1", ("127.0.0.1",), None, "loopback"),
        N("Ethernet", ("169.254.47.252",), None, "ethernet"),
    ]


class InterfaceSelectionTests(unittest.TestCase):
    def test_missing_preferred_never_substitutes(self):
        self.assertIsNone(select_interface(machine(), "Wi-Fi 2"))

    def test_exact_preferred_is_returned(self):
        self.assertEqual(select_interface(machine(), "Wi-Fi").name, "Wi-Fi")

    def test_loopback_is_never_selected_even_if_preferred(self):
        self.assertIsNone(select_interface(machine(), "Loopback Pseudo-Interface 1"))

    def test_auto_select_skips_link_local_and_addressless(self):
        self.assertEqual(select_interface(machine()).name, "Wi-Fi")

    def test_auto_select_returns_none_when_nothing_usable(self):
        only_apipa = [i for i in machine() if i.name in ("Ethernet", "Ethernet 2")]
        self.assertIsNone(select_interface(only_apipa))

    def test_empty(self):
        self.assertIsNone(select_interface([], "Wi-Fi"))


if __name__ == "__main__":
    unittest.main()