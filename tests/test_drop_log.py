"""The default deny's kernel log, read back into destinations.

The lines are the shape nft's `log prefix "wl-drop " flags skuid` writes and
`journalctl -k -o short-unix` prints; a parser that missed a field would
leave `diagnose` naming nothing while the counter climbs.
"""
import unittest

import tests  # noqa: F401  (lib/ on sys.path)

from drop_log import describe, destinations, parse_line

TCP = ("1764280000.120000 tp kernel: wl-drop IN= OUT=enp1s0 SRC=192.0.2.66 "
       "DST=203.0.113.5 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP "
       "SPT=40000 DPT=5432 WINDOW=64240 RES=0x00 SYN URGP=0 UID=10001 "
       "GID=10001")
UDP6 = ("1764280005.500000 tp kernel: wl-drop IN= OUT=enp1s0 SRC=2001:db8::66 "
        "DST=2001:db8::5 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=1 PROTO=UDP SPT=5000 "
        "DPT=123 LEN=40 UID=10001 GID=10001")
ICMP = ("1764280006.000000 tp kernel: wl-drop IN= OUT=enp1s0 SRC=192.0.2.66 "
        "DST=198.51.100.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=3 SEQ=1 "
        "UID=10002 GID=10002")


class TestParse(unittest.TestCase):
    def test_a_tcp_line(self):
        self.assertEqual(parse_line(TCP),
                         (1764280000.12, 10001, "tcp", "203.0.113.5", 5432))

    def test_a_v6_udp_line(self):
        self.assertEqual(parse_line(UDP6)[2:], ("udp", "2001:db8::5", 123))

    def test_a_portless_line(self):
        self.assertEqual(parse_line(ICMP)[3:], ("198.51.100.1", None))

    def test_other_lines_are_not_drops(self):
        for line in ("", "1764280000.1 tp kernel: eth0: link up",
                     "garbage wl-drop DST=1.2.3.4 UID=1"):
            with self.subTest(line=line):
                self.assertIsNone(parse_line(line))


class TestDestinations(unittest.TestCase):
    def test_grouped_by_destination_most_first_for_one_uid(self):
        lines = [TCP, TCP.replace("1764280000.12", "1764280009.00"), UDP6,
                 ICMP]
        got = destinations(lines, 10001)
        self.assertEqual([(d.proto, d.address, d.port, d.count) for d in got],
                         [("tcp", "203.0.113.5", 5432, 2),
                          ("udp", "2001:db8::5", 123, 1)])
        self.assertEqual(got[0].last_seen, 1764280009.0)

    def test_another_uids_drops_are_not_this_ones(self):
        self.assertEqual(destinations([ICMP], 10001), [])

    def test_described_with_brackets_for_v6(self):
        d = destinations([UDP6], 10001)[0]
        self.assertTrue(describe(d).startswith("udp [2001:db8::5]:123 x1"))

    def test_the_last_attempt_carries_its_date(self):
        """The journal reaches back to the unit's start, which can be days."""
        d = destinations([UDP6], 10001)[0]
        self.assertRegex(describe(d), r"\(last \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\)$")


if __name__ == "__main__":
    unittest.main()
