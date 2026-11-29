"""A deliberately slow test suite, used to show the kill switch mid-run.

The test itself is honest work — three seconds of it per case — so that a run
which is killed during the suite has something real in flight to cancel.
"""

import time
import unittest


class SlowSuite(unittest.TestCase):
    def test_first_batch(self):
        time.sleep(3)

    def test_second_batch(self):
        time.sleep(3)

    def test_third_batch(self):
        time.sleep(3)


if __name__ == "__main__":
    unittest.main()
