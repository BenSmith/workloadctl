"""`diagnose`'s drop line: the workload's own count, what it was refused,
and what would admit it, named but not offered as the fix."""
import unittest
from types import SimpleNamespace

import tests  # noqa: F401  (lib/ on sys.path)

from diagnose_drops import egress_drops_check
from tests.test_drop_log import TCP

FILTERED_NET = {"rule": [{"method": "*", "host": "a", "path": "*",
                          "action": "allow"}]}


def container(net=FILTERED_NET):
    return SimpleNamespace(name="web", uid=10001, is_vm=False,
                           config={"network": net},
                           service_name="workload-web.service")


def vm(egress="filtered", bridge=None):
    return SimpleNamespace(name="vm1", uid=10001, is_vm=True, vm_bridge=bridge,
                           vm_network={"egress": egress}, config={},
                           service_name="workload-vm1.service")


def check(config, **kw):
    args = dict(dropped=(0, 0), quic=(0, 0), backstop=0, log_lines=[],
                unlisted={}, host="192.0.2.66")
    args.update(kw)
    return egress_drops_check(config, **args)


class TestDropsCheck(unittest.TestCase):
    def test_not_filtered_no_line(self):
        self.assertIsNone(check(container(net={})))
        self.assertIsNone(check(vm(egress="open")))
        self.assertIsNone(check(vm(bridge="br0")))

    def test_nothing_dropped_is_a_quiet_pass(self):
        name, passed, msg, fix, warning = check(container())
        self.assertEqual(name, "egress_drops")
        self.assertTrue(passed)
        self.assertFalse(warning)
        self.assertIn("0 packet(s) from uid 10001", msg)

    def test_quic_is_counted_beside_the_default_deny_not_within_it(self):
        """The QUIC drop ends the packet ahead of the default deny, so
        wl_quic and wl_dropped count disjoint packets."""
        _, _, msg, _, _ = check(container(), dropped=(3, 180), quic=(2, 120))
        self.assertIn("dropped 5 packet(s) from uid 10001", msg)
        self.assertIn("3 by the default deny, 2 QUIC", msg)

    def test_an_unarmed_element_fails_and_names_the_set(self):
        """The drops still happen, on the backstop, attributed to no one."""
        name, passed, msg, fix, _ = check(container(), dropped=None)
        self.assertFalse(passed)
        self.assertIn("wl_dropped", msg)
        self.assertIn("systemctl restart workload-web.service", fix)

    def test_a_refused_destination_is_named_with_what_would_admit_it(self):
        """Named, not prescribed: the destination is whatever the workload
        dialled, so a fix line would let it choose what the operator is told
        to allow."""
        _, passed, msg, fix, warning = check(container(), dropped=(3, 180),
                                             log_lines=[TCP])
        self.assertTrue(passed)
        self.assertTrue(warning)
        self.assertIsNone(fix)
        self.assertIn("tcp 203.0.113.5:5432 x1", msg)
        self.assertIn('admitted only by [[network.allow]] address = '
                      '"203.0.113.5", port = 5432', msg)

    def test_an_address_allow_refuses_is_not_offered_as_an_allow_line(self):
        """An inspector listener address: the filter would refuse the entry
        the remedy suggested."""
        line = TCP.replace("DST=203.0.113.5", "DST=198.18.0.9")
        _, _, msg, _, _ = check(container(), log_lines=[line])
        self.assertNotIn("[[network.allow]]", msg)
        self.assertIn("no allow entry can admit it", msg)

    def test_a_vms_allow_line_is_under_vm_network(self):
        _, _, msg, _, _ = check(vm(), log_lines=[TCP])
        self.assertIn("[[vm.network.allow]]", msg)

    def test_a_dial_to_the_host_is_pointed_at_host_ports(self):
        line = TCP.replace("DST=203.0.113.5", "DST=192.0.2.66")
        _, _, msg, _, _ = check(container(), log_lines=[line])
        self.assertIn("host_ports = [5432]", msg)
        self.assertNotIn("[[network.allow]]", msg)

    def test_a_lookup_of_the_host_name_is_pointed_at_host_ports(self):
        _, _, msg, fix, warning = check(
            container(), unlisted={"host.containers.internal": 2})
        self.assertTrue(warning)
        self.assertIsNone(fix)
        self.assertIn("host_ports", msg)

    def test_the_backstop_is_reported_as_a_wiring_fault(self):
        _, passed, msg, _, warning = check(container(), backstop=4)
        self.assertTrue(passed)
        self.assertTrue(warning)
        self.assertIn("wiring fault", msg)


if __name__ == "__main__":
    unittest.main()
