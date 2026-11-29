import unittest
from datetime import datetime, timezone

from src.dates import days_until, format_due


class FormatDueTest(unittest.TestCase):
    def test_formats_a_utc_deadline_as_its_utc_date(self):
        due = datetime(2026, 11, 30, 23, 30, tzinfo=timezone.utc)
        self.assertEqual(format_due(due), "2026-11-30")

    def test_formats_a_date_without_a_time(self):
        due = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        self.assertEqual(format_due(due), "2026-12-01")


class DaysUntilTest(unittest.TestCase):
    def test_counts_whole_days(self):
        now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
        due = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        self.assertEqual(days_until(due, now), 3)


if __name__ == "__main__":
    unittest.main()
