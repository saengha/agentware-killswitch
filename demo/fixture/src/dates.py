"""Deadline formatting for the release planner.

A deadline arrives from the scheduler as a UTC timestamp and is printed on the
planner as a plain date.
"""

from __future__ import annotations

from datetime import datetime, timezone


def format_due(due: datetime) -> str:
    """Return the calendar date of a deadline as YYYY-MM-DD."""
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    return due.astimezone().date().isoformat()


def days_until(due: datetime, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    return (due.date() - now.date()).days
