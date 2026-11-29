import subprocess
import unittest
from unittest.mock import patch

import dependency_inventory as inv


class InventoryTests(unittest.TestCase):
    def test_absent_tools(self):
        with patch.object(inv.shutil, "which", return_value=None), \
             patch.object(inv.subprocess, "run") as run:
            rows = inv.inventory()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(not row["executable_on_path"] for row in rows))
        run.assert_not_called()

    def test_only_package_metadata_is_queried(self):
        result = subprocess.CompletedProcess([], 0, "installed 7.0.6+ds-1", "")
        with patch.object(inv.shutil, "which", side_effect=lambda name: "/usr/bin/" + name), \
             patch.object(inv.subprocess, "run", return_value=result) as run:
            rows = inv.inventory()
        self.assertTrue(all(row["package_version"] == "7.0.6+ds-1" for row in rows))
        self.assertTrue(all(row["compatibility"] == "not_tested" for row in rows))
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertEqual(call.args[0][0], "/usr/bin/dpkg-query")
            self.assertEqual(call.kwargs["timeout"], 2)

    def test_timeout_returns_unknown_version(self):
        with patch.object(inv.shutil, "which", return_value="/usr/bin/dpkg-query"), \
             patch.object(inv.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 2)):
            self.assertIsNone(inv.package_version("gmp-ecm"))

    def test_uninstalled_package_returns_unknown_version(self):
        result = subprocess.CompletedProcess([], 0, "config-files 7.0.6", "")
        with patch.object(inv.shutil, "which", return_value="/usr/bin/dpkg-query"), \
             patch.object(inv.subprocess, "run", return_value=result):
            self.assertIsNone(inv.package_version("gmp-ecm"))


if __name__ == "__main__":
    unittest.main()
