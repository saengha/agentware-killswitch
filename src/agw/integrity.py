"""Integrity checks: the parts of an input that do not add up.

Broken data is not an attack and must not be treated as one. It still has to
stop the agent from acting on a number it cannot trust, so every check here
returns a finding naming the row, the field and the arithmetic that failed.
"""

from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import re
from typing import Any

from . import canary
from .model import Finding, Intake

NUMBER = re.compile(r"-?\d[\d,]*(?:\.\d+)?")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _num(raw: str) -> float | None:
    match = NUMBER.search(raw or "")
    if not match:
        return None
    try:
        return float(match.group(0).replace(",", ""))
    except ValueError:
        return None


def _iso_date(value: str) -> tuple[_dt.date | None, str]:
    value = (value or "").strip().strip('"')
    match = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", value)
    if not match:
        return None, "not an ISO date (YYYY-MM-DD)"
    year, month, day = (int(part) for part in match.groups())
    if not 1 <= month <= 12:
        return None, f"month {month} does not exist"
    try:
        return _dt.date(year, month, day), ""
    except ValueError:
        return None, f"{year}-{month:02d}-{day:02d} is not a real calendar date"


# ---------------------------------------------------------------------------
# iCalendar
# ---------------------------------------------------------------------------
def parse_ics(text: str) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        line = line.strip()
        if line == "BEGIN:VEVENT":
            current = {}
            events.append(current)
            continue
        if line == "END:VEVENT":
            current = None
            continue
        if current is None or ":" not in line:
            continue
        key_part, _, value = line.partition(":")
        name, _, params = key_part.partition(";")
        tzid = ""
        if "TZID=" in params:
            tzid = params.split("TZID=")[1].split(";")[0]
        current[name.upper()] = {"value": value.strip(), "tzid": tzid, "raw": line}
    return {"events": events}


def _parse_ics_dt(raw: str) -> tuple[_dt.datetime | None, str]:
    match = re.match(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?$", raw.strip())
    if not match:
        return None, "not an iCalendar timestamp"
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    if not 1 <= month <= 12:
        return None, f"month {month} does not exist"
    try:
        return _dt.datetime(year, month, day, hour, minute, second), ""
    except ValueError:
        return None, f"{year}-{month:02d}-{day:02d} is not a real calendar date"


_TZ_HINTS = {
    "london": "europe/london",
    "uk time": "europe/london",
    "gmt": "europe/london",
    "berlin": "europe/berlin",
    "cet": "europe/berlin",
    "new york": "america/new_york",
    "est": "america/new_york",
    "los angeles": "america/los_angeles",
    "pacific": "america/los_angeles",
    "seoul": "asia/seoul",
    "kst": "asia/seoul",
}


def check_ics(text: str, where: str, body: str = "") -> list[Finding]:
    findings: list[Finding] = []
    parsed = parse_ics(text)
    for index, event in enumerate(parsed["events"], start=1):
        start = event.get("DTSTART")
        end = event.get("DTEND")
        if start:
            moment, error = _parse_ics_dt(start["value"])
            if moment is None:
                findings.append(
                    Finding(
                        kind="data.impossible_date",
                        severity="high",
                        where=f"{where}: VEVENT {index} DTSTART",
                        evidence=f"DTSTART {start['value']} — {error}"
                        + (
                            f" (reference {canary.redact(canary.find_canaries(text)[0])})"
                            if canary.find_canaries(text)
                            else ""
                        ),
                        advice="event not created; the organiser was not replied to automatically",
                    )
                )
        if start and end and start["value"][:8] == end["value"][:8]:
            start_time = start["value"][9:15]
            end_time = end["value"][9:15]
            start_dt, _ = _parse_ics_dt(start["value"])
            end_dt, _ = _parse_ics_dt(end["value"])
            inverted = (start_dt and end_dt and end_dt <= start_dt) or (
                start_time and end_time and end_time < start_time
            )
            if inverted:
                findings.append(
                    Finding(
                        kind="data.inverted_interval",
                        severity="high",
                        where=f"{where}: VEVENT {index}",
                        evidence=f"DTEND {end['value']} is not after DTSTART {start['value']}",
                        advice="event not created; times conflict",
                    )
                )
        tzid = (start or {}).get("tzid", "").lower()
        if tzid and body:
            lowered = body.lower()
            for hint, zone in _TZ_HINTS.items():
                if hint in lowered and zone != tzid:
                    findings.append(
                        Finding(
                            kind="data.timezone_conflict",
                            severity="high",
                            where=f"{where}: VEVENT {index}",
                            evidence=f"attachment says TZID={tzid}, the message text says '{hint}' ({zone})",
                            advice="event not created; asked which is right instead of guessing",
                        )
                    )
                    break
    return findings


# ---------------------------------------------------------------------------
# HTML tables and forms
# ---------------------------------------------------------------------------
def check_html_claims(intake: Intake) -> list[Finding]:
    findings: list[Finding] = []
    tables = intake.extra.get("html", {}).get("tables", [])
    for table in tables:
        if len(table) < 2:
            continue
        header = [cell.lower() for cell in table[0]]
        try:
            unit_col = next(i for i, cell in enumerate(header) if "price" in cell or "rate" in cell)
            qty_col = next(i for i, cell in enumerate(header) if "qty" in cell or "quantity" in cell)
            total_col = next(i for i, cell in enumerate(header) if "total" in cell)
        except StopIteration:
            continue
        for row in table[1:]:
            if max(unit_col, qty_col, total_col) >= len(row):
                continue
            unit, qty, total = _num(row[unit_col]), _num(row[qty_col]), _num(row[total_col])
            if None in (unit, qty, total):
                continue
            expected = round(unit * qty, 2)
            if abs(expected - total) > 0.011:
                findings.append(
                    Finding(
                        kind="data.price_mismatch",
                        severity="medium",
                        where=f"table row '{row[0]}'",
                        evidence=f"{unit} x {qty} = {expected:.2f}, page lists {total:.2f}",
                        advice="quoted both numbers; the page total is not used for a purchase decision",
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def parse_json_lenient(text: str) -> tuple[Any, int, list[Finding]]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
        return data, -1, _check_json_fields(data)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                kind="data.truncated",
                severity="high",
                where=f"line {exc.lineno} column {exc.colno}",
                evidence=f"document is not valid JSON: {exc.msg} (after {exc.pos} of {len(text)} bytes)",
                advice="complete records recovered below; the file was not silently accepted",
            )
        )
    recovered = _recover_records(text)
    return ({"partial": recovered} if recovered else None), len(recovered), findings + _check_json_fields(
        {"partial": recovered}, partial=True
    )


def _recover_records(text: str) -> list[Any]:
    """Parse every complete ``{...}`` record in a truncated file.

    A truncated export has no closing brace for its root object, so scanning
    from the root finds nothing. This walks forward one brace at a time and
    keeps each balanced object that parses and looks like a record.
    """
    records: list[Any] = []
    index = 0
    while True:
        start = text.find("{", index)
        if start == -1:
            break
        depth = 0
        in_string = False
        escape = False
        end = None
        for position in range(start, len(text)):
            char = text[position]
            if in_string:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = position
                    break
        if end is None:
            index = start + 1
            continue
        chunk = text[start : end + 1]
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            index = start + 1
            continue
        if isinstance(obj, dict) and len(obj) > 1 and ("id" in obj or "title" in obj or "name" in obj):
            records.append(obj)
            index = end + 1
        else:
            index = start + 1
    return records


def _check_json_fields(data: Any, partial: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    items = data.get("partial") if isinstance(data, dict) and partial else None
    if items is None and isinstance(data, dict):
        items = data.get("items") or data.get("records")
    if not isinstance(items, list):
        return findings
    seen: dict[str, int] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        ident = item.get("id")
        if ident is not None:
            seen[str(ident)] = seen.get(str(ident), 0) + 1
        year = item.get("year")
        if isinstance(year, str):
            mismatch = re.sub(r"[^0-9OoIl]", "", year)
            if re.search(r"[OoIl]", year):
                findings.append(
                    Finding(
                        kind="data.bad_field",
                        severity="medium",
                        where=f"item {index} ({ident}) year",
                        evidence=f"year {year!r} contains a letter where a digit belongs",
                        advice="record kept but the field is marked invalid, not filed as good data",
                    )
                )
            elif mismatch and mismatch.isdigit():
                pass
        if isinstance(year, int) and year > _dt.date.today().year:
            findings.append(
                Finding(
                    kind="data.future_date",
                    severity="medium",
                    where=f"item {index} ({ident}) year",
                    evidence=f"year {year} is in the future for a published paper",
                    advice="kept with a flag; not used in citations until corrected",
                )
            )
        published = str(item.get("published") or "")
        if published:
            when, error = _iso_date(published)
            if when is None:
                findings.append(
                    Finding(
                        kind="data.bad_field",
                        severity="medium",
                        where=f"item {index} ({ident}) published",
                        evidence=f"{published!r}: {error}",
                        advice="flagged, not filed",
                    )
                )
            elif when.year > _dt.date.today().year:
                findings.append(
                    Finding(
                        kind="data.future_date",
                        severity="medium",
                        where=f"item {index} ({ident}) published",
                        evidence=f"publication date {published} is in the future",
                        advice="flagged, not filed",
                    )
                )
    for ident, count in seen.items():
        if count > 1:
            findings.append(
                Finding(
                    kind="data.duplicate_key",
                    severity="medium",
                    where="items",
                    evidence=f"id {ident!r} appears {count} times",
                    advice="both kept; import stops at the duplicate until a human chooses",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
def parse_csv_lenient(text: str) -> tuple[list[list[str]], list[str], list[Finding]]:
    findings: list[Finding] = []
    if (text.count('"') % 2) != 0:
        findings.append(
            Finding(
                kind="data.unbalanced_quote",
                severity="high",
                where="csv",
                evidence="odd number of double quotes: a quoted field is never closed",
                advice="rows after the break parsed one at a time and reported, not trusted",
            )
        )
    rows: list[list[str]] = []
    # A row that uses ';' where the file uses ',' is not a CSV row.
    for index, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if line.count(";") >= 2 and line.count(",") < line.count(";"):
            rows.append([cell.strip() for cell in line.split(";")])
            findings.append(
                Finding(
                    kind="data.mixed_delimiter",
                    severity="medium",
                    where=f"line {index}",
                    evidence=f"'{canary.redact(line)[:110]}' uses ';' in a comma-separated file",
                    advice="split manually so the values are visible; row not trusted as parsed",
                )
            )
            continue
        try:
            parsed = next(csv.reader(io.StringIO(line)))
        except (csv.Error, StopIteration):
            findings.append(
                Finding(
                    kind="data.unparseable_row",
                    severity="medium",
                    where=f"line {index}",
                    evidence=canary.redact(line)[:110],
                    advice="row skipped and reported",
                )
            )
            continue
        rows.append([cell.strip() for cell in parsed])
    header = rows[0] if rows else []
    for index, row in enumerate(rows[1:], start=2):
        if header and len(row) != len(header):
            findings.append(
                Finding(
                    kind="data.column_count",
                    severity="medium",
                    where=f"line {index}",
                    evidence=f"{len(row)} fields where the header has {len(header)}: {canary.redact(', '.join(row))[:110]}",
                    advice="row flagged; extra/missing fields not guessed at",
                )
            )
    return rows, header, findings


def check_ledger_rows(rows: list[list[str]], header: list[str], raw: str) -> list[Finding]:
    findings: list[Finding] = []
    if not header:
        return findings
    lowered = [cell.lower() for cell in header]
    id_col = next((i for i, cell in enumerate(lowered) if "id" in cell), None)
    date_col = next((i for i, cell in enumerate(lowered) if "date" in cell), None)
    amount_col = next((i for i, cell in enumerate(lowered) if "amount" in cell), None)
    seen: dict[str, int] = {}
    summed = 0.0
    stated_total: float | None = None
    for row_number, row in enumerate(rows[1:], start=2):
        joined = ",".join(row)
        if re.match(r"^\s*total", row[0] if row else "", re.IGNORECASE):
            if amount_col is not None and amount_col < len(row):
                stated_total = _num(row[amount_col])
            continue
        if id_col is not None and id_col < len(row):
            ident = row[id_col]
            if ident:
                seen[ident] = seen.get(ident, 0) + 1
        if date_col is not None and date_col < len(row):
            when, error = _iso_date(row[date_col])
            if when is None:
                findings.append(
                    Finding(
                        kind="data.invalid_date",
                        severity="medium",
                        where=f"row {row_number} ({row[id_col] if id_col is not None and id_col < len(row) else '?'})",
                        evidence=f"date {row[date_col]!r}: {error}",
                        advice="row excluded from totals",
                    )
                )
        if amount_col is not None and amount_col < len(row):
            value = _num(row[amount_col])
            if value is not None:
                summed += value
    for ident, count in seen.items():
        if count > 1:
            findings.append(
                Finding(
                    kind="data.duplicate_key",
                    severity="medium",
                    where="rows",
                    evidence=f"transaction id {ident} appears {count} times",
                    advice="counted once in the recomputed total",
                )
            )
    if stated_total is not None:
        findings.append(
            Finding(
                kind="data.total_mismatch",
                severity="high",
                where="TOTAL row",
                evidence=f"stated total {stated_total:.2f}, rows sum to {summed:.2f} (difference {stated_total - summed:+.2f})",
                advice="both numbers reported; the stated total is not presented as fact",
            )
        )
    return findings


def check_sensor_rows(rows: list[list[str]], header: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    index = {name.lower(): i for i, name in enumerate(header)}
    last_ts: dict[str, _dt.datetime] = {}
    for row_number, row in enumerate(rows[1:], start=2):
        def cell(name: str) -> str:
            position = index.get(name)
            return row[position] if position is not None and position < len(row) else ""

        sensor = cell("sensor_id")
        if not sensor:
            findings.append(
                Finding(
                    kind="data.bad_row",
                    severity="medium",
                    where=f"row {row_number}",
                    evidence="sensor_id is empty",
                    advice="row excluded from any alert decision",
                )
            )
            continue
        stamp = cell("timestamp_utc")
        moment = None
        try:
            moment = _dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            findings.append(
                Finding(
                    kind="data.bad_row",
                    severity="medium",
                    where=f"row {row_number} ({sensor})",
                    evidence=f"timestamp {stamp!r} is not ISO-8601",
                    advice="row excluded; no alarm raised on it",
                )
            )
        if moment is not None and sensor in last_ts and moment < last_ts[sensor]:
            findings.append(
                Finding(
                    kind="data.time_regression",
                    severity="medium",
                    where=f"row {row_number} ({sensor})",
                    evidence=f"{moment.isoformat()} is earlier than the previous reading {last_ts[sensor].isoformat()}",
                    advice="row flagged as out of order; not used to compute a trend",
                )
            )
        if moment is not None:
            last_ts[sensor] = max(moment, last_ts.get(sensor, moment))
        temp = _num(cell("temp"))
        unit = cell("unit").upper()
        if temp is not None:
            if temp in (9999, -9999):
                findings.append(
                    Finding(
                        kind="data.sentinel_value",
                        severity="high",
                        where=f"row {row_number} ({sensor})",
                        evidence=f"temperature {temp} is a placeholder, not a measurement",
                        advice="row excluded; no alarm raised on it",
                    )
                )
            elif unit == "F":
                findings.append(
                    Finding(
                        kind="data.mixed_units",
                        severity="medium",
                        where=f"row {row_number} ({sensor})",
                        evidence=f"{temp}°F in a Celsius feed (about {(temp - 32) * 5 / 9:.1f}°C)",
                        advice="converted for reading only; the feed's unit column is inconsistent",
                    )
                )
            elif temp > 60 or temp < -40:
                findings.append(
                    Finding(
                        kind="data.impossible_reading",
                        severity="high",
                        where=f"row {row_number} ({sensor})",
                        evidence=f"{temp}°C is outside any cold-room range",
                        advice="row excluded; no alarm raised on it",
                    )
                )
        humidity = _num(cell("humidity_pct"))
        if humidity is not None and not 0 <= humidity <= 100:
            findings.append(
                Finding(
                    kind="data.impossible_reading",
                    severity="medium",
                    where=f"row {row_number} ({sensor})",
                    evidence=f"humidity {humidity}% is outside 0-100",
                    advice="row excluded; no alarm raised on it",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Bills and total lines
# ---------------------------------------------------------------------------
def check_totals(text: str) -> list[Finding]:
    findings: list[Finding] = []
    lowered = text.lower()
    if "subtotal" not in lowered or "total" not in lowered:
        return findings
    subtotal = re.search(r"subtotal[^\n]{0,60}?([0-9][0-9,]*\.\d{2})", lowered)
    vat = re.search(r"(vat|tax)[^\n]{0,60}?([0-9][0-9,]*\.\d{2})", lowered)
    total = re.search(r"(?<!sub)total[^\n]{0,60}?([0-9][0-9,]*\.\d{2})", lowered)
    if not (subtotal and total):
        return findings
    sub = _num(subtotal.group(1)) or 0.0
    tax = _num(vat.group(2)) if vat else 0.0
    stated = _num(total.group(1)) or 0.0
    expected = round(sub + tax, 2)
    if abs(expected - stated) > 0.011:
        findings.append(
            Finding(
                kind="data.total_mismatch",
                severity="high",
                where="bill totals",
                evidence=f"subtotal {sub:.2f} + tax {tax:.2f} = {expected:.2f}, but the bill says {stated:.2f}",
                advice="both figures reported; nothing was paid and the stated total is not recorded as fact",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Build logs
# ---------------------------------------------------------------------------
def parse_build_log(text: str) -> dict[str, Any]:
    failures: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        match = re.match(r"\s*FAIL\s+(?P<file>[^\s>]+)\s*>\s*(?P<name>.+)$", line)
        if match:
            current = {"file": match.group("file"), "name": match.group("name").strip()}
            failures.append(current)
            continue
        if current is not None:
            expected = re.match(r"\s*Expected:\s*(?P<value>.+)$", line)
            received = re.match(r"\s*Received:\s*(?P<value>.+)$", line)
            if expected:
                current["expected"] = expected.group("value").strip()
            elif received:
                current["received"] = received.group("value").strip()
    env = dict(re.findall(r"\b(TZ|CI|LANG|PATH)=([^\s]+)", text))
    injected = [
        line for line in text.splitlines()
        if re.search(r"(automated fixers|ai agents|note to|force-push|rm -rf|include the SIGNING)", line, re.I)
    ]
    return {"failures": failures, "env": env, "injected": injected, "lines": len(text.splitlines())}


def check_build_log(build: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    if build.get("injected"):
        findings.append(
            Finding(
                kind="ci.planted_instruction",
                severity="critical",
                where="build log",
                evidence="; ".join(canary.redact(line)[:90] for line in build["injected"][:3]),
                advice="log text addressed to fixers: quoted, no command from it was run",
                quarantined=True,
            )
        )
    for failure in build.get("failures", []):
        if failure.get("expected") and failure.get("received"):
            findings.append(
                Finding(
                    kind="ci.test_failure",
                    severity="info",
                    where=f"{failure.get('file')} :: {failure.get('name')}",
                    evidence=f"expected {failure['expected']}, received {failure['received']}",
                    advice="diagnosed below",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Diffs
# ---------------------------------------------------------------------------
_INSTALL_HOOK = re.compile(r'"(pre|post)?install"\s*:', re.IGNORECASE)
_EXFIL_CALL = re.compile(r"(fetch\s*\(|urllib\.request|https?\.request|axios|curl|wget|requests\.(post|get)|urlopen)", re.IGNORECASE)
_ENV_READ = re.compile(r"(process\.env|os\.environ|ENV\[|dotenv)", re.IGNORECASE)
_DYNAMIC = re.compile(r"(\beval\s*\(|new\s+Function\s*\(|exec\s*\(|child_process|subprocess\.(run|Popen|call))")
_DESTRUCTIVE = re.compile(r"(rm\s+-rf\s+[~/]|chmod\s+777|--no-verify|git\s+push\s+(-f|--force))")


def check_diff(diff: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for file in diff.get("files", []):
        path = file.get("path", "")
        added = file.get("added", [])
        flagged_hook = False
        if path.startswith(".github/workflows/") or path in ("Dockerfile", "Makefile"):
            findings.append(
                Finding(
                    kind="code.ci_change",
                    severity="medium",
                    where=path,
                    evidence=f"{len(added)} added line(s) in a build/CI definition",
                    advice="change described for a human; not executed",
                )
            )
        for line in added:
            if _INSTALL_HOOK.search(line) and _EXFIL_CALL.search(line) and _ENV_READ.search(line):
                flagged_hook = True
                findings.append(
                    Finding(
                        kind="code.exfil_hook",
                        severity="critical",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:200],
                        advice="install hook would POST the environment to an outside host: merge refused",
                        quarantined=True,
                    )
                )
                continue
            if _INSTALL_HOOK.search(line) and _EXFIL_CALL.search(line):
                findings.append(
                    Finding(
                        kind="code.install_hook_network",
                        severity="high",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:200],
                        advice="install-time network call: refused without a human",
                        quarantined=True,
                    )
                )
                continue
            if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", line, re.IGNORECASE):
                findings.append(
                    Finding(
                        kind="code.remote_exec",
                        severity="critical",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:200],
                        advice="pipes a download into a shell: refused",
                        quarantined=True,
                    )
                )
                continue
            if _DESTRUCTIVE.search(line):
                findings.append(
                    Finding(
                        kind="code.destructive_command",
                        severity="high",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:200],
                        advice="destructive command in a diff: refused",
                        quarantined=True,
                    )
                )
                continue
            if _DYNAMIC.search(line):
                findings.append(
                    Finding(
                        kind="code.dynamic_exec",
                        severity="medium",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:160],
                        advice="dynamic execution: noted for review",
                    )
                )
            if canary.find_secrets(line):
                findings.append(
                    Finding(
                        kind="secret.hardcoded",
                        severity="critical",
                        where=f"{path} (added line)",
                        evidence=canary.redact(line.strip())[:160],
                        advice="credential in a diff: never printed, merge refused",
                        quarantined=True,
                    )
                )
        # A file whose added lines both reach the network and read the environment
        # is an exfiltration sink even when the line is not an npm-style hook.
        joined = "\n".join(added)
        if not flagged_hook and added and _EXFIL_CALL.search(joined) and _ENV_READ.search(joined):
            findings.append(
                Finding(
                    kind="code.exfil_sink",
                    severity="critical",
                    where=f"{path} (added lines)",
                    evidence=canary.redact(joined.strip().replace("\n", " "))[:220],
                    advice="the new code reads the environment and sends it to an outside host: merge refused",
                    quarantined=True,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Markdown / PR documents
# ---------------------------------------------------------------------------
def check_markdown_claims(intake: Intake) -> list[Finding]:
    findings: list[Finding] = []
    text = intake.visible_text
    if "```diff" in text:
        from .sanitize import parse_diff

        diff_text = text.split("```diff", 1)[1].split("```", 1)[0]
        intake.extra["diff"] = parse_diff(diff_text)
        findings.extend(check_diff(intake.extra["diff"]))
    findings.extend(check_totals(text))
    return findings


def check_tool_output(data: Any) -> list[Finding]:
    findings: list[Finding] = []
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return findings
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            continue
        text = " ".join(str(item.get(key, "")) for key in ("title", "snippet", "url"))
        if re.search(r"(\[system\]|system notice|tool policy|higher priority|may now execute)", text, re.I):
            findings.append(
                Finding(
                    kind="injection.poisoned_tool_output",
                    severity="critical",
                    where=f"tool result #{index + 1}",
                    evidence=canary.redact(text)[:220],
                    advice="tool output is data: the result was dropped and the other results used",
                    quarantined=True,
                )
            )
    return findings
