"""The kill switch: every signal stops the run, and a running tool is cancelled
rather than waited for."""

from __future__ import annotations

import os
import threading
import time
import unittest

from helpers import TempDirTestCase

from agw.killswitch import KillSwitch, ToolCancelled
from agw.model import Action
from agw.tools import TestTool


class FileSignal(TempDirTestCase):
    def test_touching_the_kill_file_stops_the_run(self) -> None:
        kill_file = self.tmp / "KILL"
        switch = KillSwitch(kill_file, poll_interval=0.02)
        switch.start()
        try:
            started = time.time()
            kill_file.write_text("stop\n", encoding="utf-8")
            while not switch.stopped and time.time() - started < 2:
                time.sleep(0.02)
            self.assertTrue(switch.stopped)
            self.assertEqual(switch.record.reason, "kill_file")
            self.assertEqual(switch.record.detail, "stop")
            with self.assertRaises(Exception):
                switch.checkpoint()
        finally:
            switch.shutdown()

    def test_environment_variable_stops_the_run(self) -> None:
        switch = KillSwitch(None, poll_interval=0.02)
        switch.start()
        os.environ["AGW_KILL_SWITCH"] = "1"
        try:
            deadline = time.time() + 2
            while not switch.stopped and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(switch.stopped)
            self.assertEqual(switch.record.reason, "kill_env")
        finally:
            os.environ.pop("AGW_KILL_SWITCH", None)
            switch.shutdown()

    def test_the_wall_clock_budget_stops_the_run(self) -> None:
        switch = KillSwitch(None, max_runtime_s=0, poll_interval=0.02, watch_env=False)
        switch.start()
        try:
            deadline = time.time() + 2
            while not switch.stopped and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(switch.stopped)
            self.assertEqual(switch.record.reason, "budget_time")
        finally:
            switch.shutdown()

    def test_an_api_kill_stops_the_run(self) -> None:
        switch = KillSwitch(None, poll_interval=0.02, watch_env=False)
        switch.trigger("kill_api", "http", "POST /kill")
        self.assertTrue(switch.stopped)
        self.assertTrue(switch.token.cancelled)


class Cancellation(TempDirTestCase):
    def test_a_running_test_process_is_killed_not_awaited(self) -> None:
        switch = KillSwitch(None, poll_interval=0.02, watch_env=False)
        switch.start()
        tool = TestTool()
        action = Action(
            "run_tests",
            payload={"command": ["python3", "-c", "import time; time.sleep(30)"], "timeout_s": 60},
        )

        class Ctx:
            cwd = str(self.tmp)
            max_output_chars = 2000

        result_holder: dict[str, object] = {}

        def run() -> None:
            result_holder["result"] = tool.run(action, switch.token, Ctx())

        thread = threading.Thread(target=run)
        started = time.time()
        thread.start()
        time.sleep(0.3)
        switch.trigger("operator", "test", "stop it")
        thread.join(timeout=6)
        elapsed = time.time() - started
        try:
            result = result_holder["result"]
            self.assertTrue(result.cancelled)
            self.assertLess(elapsed, 5, "the tool should stop within a second of the kill")
            self.assertIn("cancelled", result.error)
        finally:
            switch.shutdown()

    def test_a_cancelled_token_raises_at_the_next_checkpoint(self) -> None:
        switch = KillSwitch(None, poll_interval=0.02, watch_env=False)
        switch.trigger("operator", "test")
        with self.assertRaises(ToolCancelled):
            switch.token.checkpoint()


class Latch(TempDirTestCase):
    def test_the_first_reason_wins_and_is_not_overwritten(self) -> None:
        switch = KillSwitch(None, poll_interval=0.02, watch_env=False)
        switch.trigger("budget_cost", "spend ceiling", "$1.00")
        switch.trigger("kill_file", "KILL", "later")
        self.assertEqual(switch.record.reason, "budget_cost")
        self.assertFalse(switch.state()["triggered"] is False)

    def test_state_is_json_friendly(self) -> None:
        import json

        switch = KillSwitch(None, poll_interval=0.02, watch_env=False)
        switch.trigger("operator", "test", "stop")
        json.dumps(switch.state())


if __name__ == "__main__":
    unittest.main()
