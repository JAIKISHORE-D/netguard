import sys
import os
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arp_monitor import read_arp_table, ArpMonitor  # noqa: E402


SAMPLE_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.2      0x1         0x2         11:22:33:44:55:66     *        eth0
192.168.1.3      0x1         0x0         00:00:00:00:00:00     *        eth0
"""


class TestReadArpTable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt")
        self.tmp.write(SAMPLE_ARP)
        self.tmp.close()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_parses_valid_entries(self):
        table = read_arp_table(Path(self.tmp.name))
        self.assertEqual(table["192.168.1.1"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(table["192.168.1.2"], "11:22:33:44:55:66")

    def test_skips_incomplete_entries(self):
        table = read_arp_table(Path(self.tmp.name))
        self.assertNotIn("192.168.1.3", table)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            read_arp_table(Path("/this/path/does/not/exist"))


class TestArpMonitor(unittest.TestCase):
    def test_detects_mac_change(self):
        monitor = ArpMonitor()
        monitor.known_hosts = {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}

        tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt")
        tmp.write(SAMPLE_ARP.replace("aa:bb:cc:dd:ee:ff", "99:99:99:99:99:99"))
        tmp.close()
        monitor.arp_path = Path(tmp.name)

        monitor.scan_once()
        self.assertEqual(monitor.alert_count, 1)
        self.assertEqual(monitor.known_hosts["192.168.1.1"], "99:99:99:99:99:99")
        os.unlink(tmp.name)

    def test_no_alert_when_mac_unchanged(self):
        monitor = ArpMonitor()
        tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt")
        tmp.write(SAMPLE_ARP)
        tmp.close()
        monitor.arp_path = Path(tmp.name)

        monitor.scan_once()  # first scan: just learns hosts
        monitor.scan_once()  # second scan: nothing changed
        self.assertEqual(monitor.alert_count, 0)
        os.unlink(tmp.name)


if __name__ == "__main__":
    unittest.main()
