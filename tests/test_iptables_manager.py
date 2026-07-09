import sys
import os
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import iptables_manager as im  # noqa: E402


class TestIptablesManager(unittest.TestCase):
    @patch("iptables_manager.shutil.which", return_value="/usr/sbin/iptables")
    @patch("iptables_manager.subprocess.run")
    def test_block_ip_builds_correct_command(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        result = im.block_ip("10.0.0.5")
        called_cmd = mock_run.call_args[0][0]
        self.assertIn("10.0.0.5", called_cmd)
        self.assertIn("DROP", called_cmd)
        self.assertIn("Blocked 10.0.0.5", result)

    @patch("iptables_manager.shutil.which", return_value="/usr/sbin/iptables")
    @patch("iptables_manager.subprocess.run")
    def test_unblock_ip_builds_correct_command(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        result = im.unblock_ip("10.0.0.5")
        called_cmd = mock_run.call_args[0][0]
        self.assertIn("-D", called_cmd)
        self.assertIn("10.0.0.5", called_cmd)
        self.assertIn("Unblocked 10.0.0.5", result)

    @patch("iptables_manager.shutil.which", return_value="/usr/sbin/iptables")
    @patch("iptables_manager.subprocess.run")
    def test_list_rules_calls_expected_command(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="Chain INPUT (policy ACCEPT)", returncode=0)
        output = im.list_rules()
        called_cmd = mock_run.call_args[0][0]
        self.assertIn("-L", called_cmd)
        self.assertEqual(output, "Chain INPUT (policy ACCEPT)")

    @patch("iptables_manager.shutil.which", return_value=None)
    def test_raises_when_iptables_missing(self, mock_which):
        with self.assertRaises(im.IptablesError):
            im.list_rules()

    @patch("iptables_manager.shutil.which", return_value="/usr/sbin/iptables")
    @patch("iptables_manager.subprocess.run")
    def test_command_failure_raises_iptables_error(self, mock_run, mock_which):
        import subprocess
        mock_run.side_effect = subprocess.CalledProcessError(
            returncode=1, cmd=["iptables"], stderr="permission denied"
        )
        with self.assertRaises(im.IptablesError):
            im.block_ip("10.0.0.5")


if __name__ == "__main__":
    unittest.main()
