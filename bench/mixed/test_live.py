import asyncio
import subprocess
import sys
import unittest
from pathlib import Path

from live import END, NS, run, summarize
from netns import main
from report import due_ns


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.tx = dict(TOTAL=[24576], TX=[(due_ns(i), "Primary") for i in range(360)])
        self.rx = dict(TOTAL=[24576], FILE=[8192, 24576], RX=[[0, 0, 1]])
        self.events = [self.tx, self.rx]

    def test_standalone_cli_refuses_to_launch_without_isolation(self):
        proc = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("live.py"))],
                              capture_output=True, text=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("use verified private netns.py", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_coordinator_requires_namespace_references_before_starting_children(self):
        with self.assertRaisesRegex(ValueError, "private namespace references required"):
            asyncio.run(run("dual", [], []))

    def test_switch_diagnostic_requires_the_authenticated_relay_before_startup(self):
        with self.assertRaisesRegex(ValueError, "requires an authenticated relay fixture"):
            main("unused", "switch")

    def test_cut_requires_a_new_path_and_counts_unobserved_sends(self):
        self.tx["CUT"] = [END // 2]
        self.rx["RX"].append([180, 1, END // 2 + 9])
        result = summarize("switch", self.events)["stats"]
        self.assertEqual((result["switch_ns"], result["unknown"]), (9, 358))
        self.assertEqual((result["switch_cut_ns"], result["first_relay_rx_ns"], result["first_relay_seq"]),
                         (END // 2, END // 2 + 9, 180))
        self.assertEqual(result["paths"]["direct"], dict(sent=180, received=1, drop=0, unknown=179))
        self.assertEqual(result["paths"]["relay"], dict(sent=180, received=1, drop=0, unknown=179))
        self.assertEqual((result["sent"], result["redundant_bytes"], result["duplicate_arrivals"]), (360, 0, 0))
        self.rx["RX"][1][1] = 0
        with self.assertRaisesRegex(ValueError, "generation"):
            summarize("switch", self.events)

    def test_mismatched_totals_or_unmatched_copy_invalidate_trial(self):
        self.rx["TOTAL"] = [32768]
        with self.assertRaisesRegex(ValueError, "totals"):
            summarize("dual", self.events)
        self.rx["TOTAL"] = self.tx["TOTAL"]
        self.rx["RX"].append([0, 1, 2])
        with self.assertRaisesRegex(ValueError, "unmatched"):
            summarize("duplicate", self.events)

    def test_step_requires_exact_verified_offsets(self):
        self.tx["BULK"] = [[2 * NS, 1], [3 * NS + 7, 1]]
        self.rx["VERIFIED"] = [[3 * NS, 16384], [4 * NS, 24576]]
        stats = summarize("dual", self.events, 3 * NS)["stats"]
        self.assertEqual((stats["bulk_response_ns"], stats["transition_bps"]), (7, 65536))
        self.rx["VERIFIED"].pop(0)
        with self.assertRaisesRegex(ValueError, "missing verified"):
            summarize("dual", self.events, 3 * NS)
