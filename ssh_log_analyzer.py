#!/usr/bin/env python3
"""SSH log analyzer.

Reads a Linux SSH authentication log (for example /var/log/auth.log) and
reports:

* failed and successful logins per source IP
* brute-force attempts: many failed logins from one IP in a short time
* password spraying: one IP trying many different usernames
* a successful login from an IP that had failed logins just before it
  (this can mean a password was guessed)

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable

# Example lines this tool understands:
# Dec 17 09:01:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52100 ssh2
# Dec 17 09:01:05 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52101 ssh2
# Dec 17 09:05:00 server sshd[1240]: Accepted password for alice from 192.0.2.10 port 50000 ssh2
# Dec 17 09:06:00 server sshd[1241]: Invalid user test from 198.51.100.7 port 41000
TIMESTAMP = r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})"
FAILED_RE = re.compile(
    TIMESTAMP + r".*sshd\[\d+\]: Failed (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
ACCEPTED_RE = re.compile(
    TIMESTAMP + r".*sshd\[\d+\]: Accepted (?P<method>password|publickey) for "
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
INVALID_USER_RE = re.compile(
    TIMESTAMP + r".*sshd\[\d+\]: Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)"
)


@dataclass
class Event:
    time: datetime
    kind: str  # "failed", "accepted" or "invalid_user"
    user: str
    ip: str


@dataclass
class IPStats:
    failed: int = 0
    accepted: int = 0
    users_tried: set[str] = field(default_factory=set)
    accepted_users: set[str] = field(default_factory=set)


@dataclass
class Alert:
    severity: str
    kind: str
    ip: str
    detail: str
    time: datetime


def parse_time(raw: str, year: int) -> datetime:
    # Syslog timestamps have no year, so we add one ourselves.
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def parse_lines(lines: Iterable[str], year: int) -> list[Event]:
    events: list[Event] = []
    for line in lines:
        for regex, kind in (
            (FAILED_RE, "failed"),
            (ACCEPTED_RE, "accepted"),
            (INVALID_USER_RE, "invalid_user"),
        ):
            match = regex.search(line)
            if match:
                events.append(
                    Event(
                        time=parse_time(match["ts"], year),
                        kind=kind,
                        user=match["user"] or "(empty)",
                        ip=match["ip"],
                    )
                )
                break
    events.sort(key=lambda e: e.time)
    return events


def analyze(
    events: list[Event],
    threshold: int = 5,
    window_minutes: int = 10,
    spray_users: int = 4,
    min_failures_before_success: int = 3,
) -> tuple[dict[str, IPStats], list[Alert]]:
    """Count events per IP and raise alerts.

    A brute-force alert fires when one IP has at least `threshold` failed
    logins inside a sliding window of `window_minutes`. A success-after-failures
    alert needs at least `min_failures_before_success` recent failures, so one
    mistyped password does not raise an alarm.
    """
    stats: dict[str, IPStats] = defaultdict(IPStats)
    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    recent_failures: dict[str, deque[datetime]] = defaultdict(deque)
    brute_force_reported: set[str] = set()
    spray_reported: set[str] = set()

    for event in events:
        ip_stats = stats[event.ip]

        if event.kind == "invalid_user":
            # sshd also writes a "Failed password" line for the same attempt,
            # so we only record the username here, not another failure.
            ip_stats.users_tried.add(event.user)
            continue

        if event.kind == "failed":
            ip_stats.failed += 1
            ip_stats.users_tried.add(event.user)

            failures = recent_failures[event.ip]
            failures.append(event.time)
            while failures and event.time - failures[0] > window:
                failures.popleft()

            if len(failures) >= threshold and event.ip not in brute_force_reported:
                brute_force_reported.add(event.ip)
                alerts.append(
                    Alert(
                        "HIGH",
                        "brute-force",
                        event.ip,
                        f"{len(failures)} failed logins within {window_minutes} minutes",
                        event.time,
                    )
                )

            if len(ip_stats.users_tried) >= spray_users and event.ip not in spray_reported:
                spray_reported.add(event.ip)
                alerts.append(
                    Alert(
                        "MEDIUM",
                        "password-spray",
                        event.ip,
                        f"tried {len(ip_stats.users_tried)} different usernames",
                        event.time,
                    )
                )

        elif event.kind == "accepted":
            ip_stats.accepted += 1
            ip_stats.accepted_users.add(event.user)
            failures = recent_failures[event.ip]
            while failures and event.time - failures[0] > window:
                failures.popleft()
            if len(failures) >= min_failures_before_success:
                alerts.append(
                    Alert(
                        "CRITICAL",
                        "success-after-failures",
                        event.ip,
                        f"login as '{event.user}' succeeded after "
                        f"{len(failures)} recent failed attempts",
                        event.time,
                    )
                )

    alerts.sort(key=lambda a: a.time)
    return dict(stats), alerts


def text_report(stats: dict[str, IPStats], alerts: list[Alert]) -> str:
    out = ["SSH LOG ANALYSIS", "=" * 60, ""]
    out.append(f"{'Source IP':<20}{'Failed':>8}{'Success':>9}  Usernames tried")
    out.append("-" * 60)
    for ip, s in sorted(stats.items(), key=lambda item: item[1].failed, reverse=True):
        users = ", ".join(sorted(s.users_tried | s.accepted_users))
        out.append(f"{ip:<20}{s.failed:>8}{s.accepted:>9}  {users}")
    out.append("")
    out.append(f"ALERTS ({len(alerts)})")
    out.append("-" * 60)
    if not alerts:
        out.append("No suspicious activity found.")
    for a in alerts:
        out.append(f"[{a.severity}] {a.time:%b %d %H:%M:%S} {a.kind} from {a.ip}: {a.detail}")
    return "\n".join(out)


def json_report(stats: dict[str, IPStats], alerts: list[Alert]) -> str:
    data = {
        "sources": {
            ip: {
                "failed": s.failed,
                "accepted": s.accepted,
                "users_tried": sorted(s.users_tried),
                "accepted_users": sorted(s.accepted_users),
            }
            for ip, s in stats.items()
        },
        "alerts": [
            {
                "severity": a.severity,
                "type": a.kind,
                "ip": a.ip,
                "detail": a.detail,
                "time": a.time.isoformat(),
            }
            for a in alerts
        ],
    }
    return json.dumps(data, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find brute-force and suspicious SSH logins in auth.log")
    parser.add_argument("logfile", help="path to the log file, for example /var/log/auth.log")
    parser.add_argument("--threshold", type=int, default=5, help="failed logins that count as brute force (default 5)")
    parser.add_argument("--window", type=int, default=10, help="time window in minutes (default 10)")
    parser.add_argument("--spray-users", type=int, default=4, help="different usernames from one IP that count as spraying (default 4)")
    parser.add_argument("--min-failures", type=int, default=3, help="failed logins before a success that raise an alert (default 3)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year of the log entries (syslog leaves it out)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a text report")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as handle:
            events = parse_lines(handle, args.year)
    except OSError as error:
        print(f"Could not read {args.logfile}: {error}", file=sys.stderr)
        return 2

    stats, alerts = analyze(events, args.threshold, args.window, args.spray_users, args.min_failures)
    print(json_report(stats, alerts) if args.json else text_report(stats, alerts))
    # Exit code 1 when something suspicious was found, so the tool can be used in scripts.
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
