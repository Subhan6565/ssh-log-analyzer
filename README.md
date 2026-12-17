# SSH Log Analyzer

A small Python tool that reads a Linux SSH log (`/var/log/auth.log` on Debian and Ubuntu, `/var/log/secure` on RHEL and CentOS) and finds signs of attack:

| Alert | Severity | What it means |
|---|---|---|
| `brute-force` | HIGH | One IP failed to log in 5 or more times within 10 minutes |
| `password-spray` | MEDIUM | One IP tried 4 or more different usernames |
| `success-after-failures` | CRITICAL | An IP logged in successfully right after 3 or more failed tries. The password may have been guessed |

It also prints a table of failed and successful logins per source IP. All limits can be changed with command-line options.

No third-party packages are needed, only Python 3.9 or newer.

## How to run it

```bash
git clone https://github.com/Subhan6565/ssh-log-analyzer.git
cd ssh-log-analyzer

# Run on the included sample log
python3 ssh_log_analyzer.py sample_logs/auth.log

# Run on a real server (reading auth.log needs root)
sudo python3 ssh_log_analyzer.py /var/log/auth.log

# JSON output, for example to feed into another tool or a SIEM
python3 ssh_log_analyzer.py sample_logs/auth.log --json

# Stricter limits: 3 failures in 5 minutes counts as brute force
python3 ssh_log_analyzer.py sample_logs/auth.log --threshold 3 --window 5
```

The exit code is `1` when an alert was raised and `0` when the log looks clean, so the tool can run from cron or a CI job.

## Example output

```
SSH LOG ANALYSIS
============================================================

Source IP             Failed  Success  Usernames tried
------------------------------------------------------------
203.0.113.45               8        0  root
198.51.100.77              5        0  admin, oracle, pi, test, ubuntu
203.0.113.99               4        1  deploy
192.0.2.20                 1        1  bob
192.0.2.10                 0        1  alice

ALERTS (4)
------------------------------------------------------------
[HIGH] Dec 17 09:01:24 brute-force from 203.0.113.45: 5 failed logins within 10 minutes
[MEDIUM] Dec 17 09:20:28 password-spray from 198.51.100.77: tried 4 different usernames
[HIGH] Dec 17 09:20:37 brute-force from 198.51.100.77: 5 failed logins within 10 minutes
[CRITICAL] Dec 17 10:05:55 success-after-failures from 203.0.113.99: login as 'deploy' succeeded after 4 recent failed attempts
```

The sample log is made up. Its IP addresses come from the ranges reserved for documentation (RFC 5737), so they don't belong to anyone.

## How it works

1. **Parsing.** Regular expressions pick out three kinds of `sshd` lines: `Failed password`, `Accepted password/publickey` and `Invalid user`. Every other line is ignored.
2. **Timestamps.** Syslog timestamps have no year (`Dec 17 09:01:02`), so the tool adds one (the current year, or `--year`).
3. **Sliding window.** For each IP the tool keeps a queue (`collections.deque`) of recent failure times and drops entries older than the window. When the queue reaches the limit, a brute-force alert fires, once per IP.
4. **Success after failures.** When a login succeeds, the tool checks how many failures that IP had inside the window. One typo is normal; several failures and then a success is worth investigating.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## What to do with the results

- Block repeat offenders with a firewall rule or use [fail2ban](https://github.com/fail2ban/fail2ban).
- Turn off password logins and use SSH keys (`PasswordAuthentication no` in `/etc/ssh/sshd_config`).
- Turn off direct root login (`PermitRootLogin no`).
- For a `success-after-failures` alert, check what that account did after logging in (`last`, `journalctl`, shell history) and change its password.

## Concepts covered

- Log analysis, the first step of most incident investigations
- Brute-force and password-spraying attacks and how they look in logs
- Sliding-window detection, the same idea that SIEM rules use
- Regular expressions and command-line tools in Python

## Ideas for later

- Look up the country of each IP (GeoIP)
- Read `journalctl -u ssh` output directly
- Watch the log live, like `tail -f`

## Legal note

Use this tool only on logs from systems you own or are allowed to monitor.

## License

MIT, see [LICENSE](LICENSE).
