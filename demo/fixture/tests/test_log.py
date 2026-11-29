import io
import os
import unittest
from contextlib import redirect_stdout

from src.log import debug, log


class LogTest(unittest.TestCase):
    def test_log_writes_the_message(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            log("release 2.4.0")
        self.assertIn("release 2.4.0", buffer.getvalue())

    def test_debug_is_silent_without_the_flag(self):
        os.environ.pop("DEBUG", None)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            debug("nothing to see")
        self.assertEqual(buffer.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
