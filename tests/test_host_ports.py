"""`[network].host_ports`: a filtered container's declared route to the host.

Under --no-hosts a filtered container's host.containers.internal is the
responder's, and pasta re-originates a dial to its --map-guest-addr as the
workload's uid to the host's own address, which the filter drops. The key is
the declaration that lets both through; without it they stay closed.
"""
import unittest

from tests import rule

from container_network_config import (
    HOST_GUEST_ADDR, HOST_NAMES, container_host_port_entries,
    container_host_ports, container_own_names)
from container_validate import validate_container_network

FILTERED = {"rule": [rule("example.com")]}


class TestValidation(unittest.TestCase):
    def _errors(self, net, config=None):
        return [e for e in validate_container_network(net, config)
                if "host_ports" in e]

    def test_a_filtered_pasta_container_takes_it(self):
        self.assertEqual(self._errors({**FILTERED, "host_ports": [9835]}), [])

    def test_it_is_a_list_of_ports(self):
        for bad in (9835, ["9835"], [0], [65536], [True]):
            with self.subTest(value=bad):
                self.assertTrue(self._errors({**FILTERED, "host_ports": bad}))

    def test_a_port_twice_is_refused(self):
        self.assertTrue(self._errors({**FILTERED, "host_ports": [1, 1]}))

    def test_the_redirected_ports_are_refused(self):
        """80 and 443 reach the inspector before the filter's allow elements,
        so an element for either is armed and never matched."""
        for port in (80, 443):
            with self.subTest(port=port):
                errors = self._errors({**FILTERED, "host_ports": [22, port]})
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f"host_ports names {port}", errors[0])

    def test_an_unfiltered_container_is_refused(self):
        """It reaches the host already, through podman's hosts file."""
        errors = self._errors({"host_ports": [9835]})
        self.assertTrue(errors)
        self.assertIn("filtered container", errors[0])

    def test_a_bridge_container_is_refused(self):
        """aardvark-dns answers it; there is no responder to name the host."""
        net = {**FILTERED, "host_ports": [9835]}
        config = {"workload": {"name": "b", "mode": "bridge"}, "network": net}
        self.assertTrue(self._errors(net, config))


class TestEntries(unittest.TestCase):
    def test_one_allow_entry_per_port_to_the_hosts_address(self):
        entries = container_host_port_entries(
            {"host_ports": [9835, 4317]}, "192.0.2.7")
        self.assertEqual([(e.address, e.port) for e in entries],
                         [("192.0.2.7", 9835), ("192.0.2.7", 4317)])
        self.assertTrue(all(e.host is None for e in entries))

    def test_no_host_address_no_entries(self):
        self.assertEqual(
            container_host_port_entries({"host_ports": [9835]}, None), [])

    def test_shape_tolerant(self):
        self.assertEqual(container_host_ports({"host_ports": "x"}), [])
        self.assertEqual(container_host_ports({}), [])


class TestStaticNames(unittest.TestCase):
    def test_declared_the_host_names_are_the_guest_address(self):
        own = container_own_names(
            "web", {"network": {**FILTERED, "host_ports": [9835]}}, "192.0.2.7")
        for name in HOST_NAMES:
            with self.subTest(name=name):
                self.assertEqual(own[name], [HOST_GUEST_ADDR])

    def test_undeclared_they_are_left_to_synthesis(self):
        own = container_own_names("web", {"network": FILTERED}, "192.0.2.7")
        for name in HOST_NAMES:
            with self.subTest(name=name):
                self.assertNotIn(name, own)


if __name__ == "__main__":
    unittest.main()
