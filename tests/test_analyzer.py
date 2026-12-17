import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ssh_log_analyzer import analyze, parse_lines  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "sample_logs" / "auth.log"


def line(time, msg):
    return f"Dec 17 {time} host sshd[100]: {msg}"


class ParseTests(unittest.TestCase):
    def test_parses_failed_accepted_and_invalid(self):
        lines = [
            line("09:00:00", "Failed password for root from 203.0.113.1 port 1 ssh2"),
            line("09:00:01", "Failed password for invalid user admin from 203.0.113.1 port 2 ssh2"),
            line("09:00:02", "Invalid user admin from 203.0.113.1 port 2"),
            line("09:00:03", "Accepted publickey for alice from 192.0.2.5 port 3 ssh2"),
            "Dec 17 09:00:04 host CRON[5]: unrelated line",
        ]
        events = parse_lines(lines, 2026)
        self.assertEqual([e.kind for e in events], ["failed", "failed", "invalid_user", "accepted"])
        self.assertEqual(events[1].user, "admin")
        self.assertEqual(events[3].ip, "192.0.2.5")


class AnalyzeTests(unittest.TestCase):
    def test_brute_force_alert(self):
        lines = [line(f"09:00:{i:02d}", f"Failed password for root from 203.0.113.9 port {i} ssh2") for i in range(5)]
        _, alerts = analyze(parse_lines(lines, 2026), threshold=5)
        self.assertEqual([a.kind for a in alerts], ["brute-force"])

    def test_failures_outside_window_do_not_alert(self):
        lines = [line(f"{9 + i}:00:00", f"Failed password for root from 203.0.113.9 port {i} ssh2") for i in range(5)]
        _, alerts = analyze(parse_lines(lines, 2026), threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])

    def test_single_typo_then_success_is_not_critical(self):
        lines = [
            line("09:00:00", "Failed password for bob from 192.0.2.20 port 1 ssh2"),
            line("09:00:05", "Accepted password for bob from 192.0.2.20 port 2 ssh2"),
        ]
        _, alerts = analyze(parse_lines(lines, 2026))
        self.assertEqual(alerts, [])

    def test_success_after_many_failures_is_critical(self):
        lines = [line(f"09:00:0{i}", f"Failed password for deploy from 203.0.113.99 port {i} ssh2") for i in range(3)]
        lines.append(line("09:00:09", "Accepted password for deploy from 203.0.113.99 port 9 ssh2"))
        _, alerts = analyze(parse_lines(lines, 2026))
        self.assertEqual(alerts[-1].kind, "success-after-failures")
        self.assertEqual(alerts[-1].severity, "CRITICAL")

    def test_sample_log(self):
        with open(SAMPLE, encoding="utf-8") as handle:
            stats, alerts = analyze(parse_lines(handle, 2026))
        self.assertEqual(stats["203.0.113.45"].failed, 8)
        kinds = sorted(a.kind for a in alerts)
        self.assertEqual(kinds, ["brute-force", "brute-force", "password-spray", "success-after-failures"])


if __name__ == "__main__":
    unittest.main()
