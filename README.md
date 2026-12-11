# wp-login-doctor

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/aamirtechs/wp-login-doctor/blob/main/LICENSE) [![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/aamirtechs/wp-login-doctor/issues)

A zero-dependency Python CLI that audits a WordPress
login activity CSV export for the login abuse
patterns that WordPress hardening guides and
security plugins flag: brute-force bursts from one
IP, credential stuffing from one IP across many
usernames, password spraying of one username from
many IPs, a successful login preceded by many
failures, failures against usernames that do not
exist, successful admin logins outside business
hours or on weekends, successful logins from an IP
never seen before for that user, and IPs that kept
failing after a lockout event without being blocked,
plus bad data. It also prints risk-ranked per-IP
and per-username offender tables and totals for
successes, failures, lockouts, and distinct IPs, so
a site owner can see which IPs to block and which
accounts to check before anything is changed.

WordPress powers about 39 percent of all websites,
and login abuse is the most common attack against
it: Wordfence alone blocks millions of brute-force
and credential stuffing attempts every day, and the
wp-login.php endpoint is probed on nearly every
public WordPress site. Security plugins such as
Wordfence, Limit Login Attempts Reloaded, and
Wordfence Login Security run live inside WordPress
and need site access, so this tool audits the login
activity offline, before anything is touched, and
ranks which IPs and usernames are the risk.

## Install

Requires Python 3.9 or newer. No dependencies beyond the
standard library.

```bash
pip install wp-login-doctor
```

Or run it straight from the source checkout:

```bash
python3 wp_login_doctor.py examples/sample.csv
```

## Input format

A CSV export with a header row, one row per login
event. Columns used: `timestamp` (or `time`, `date`,
`login_time`), `username` (or `user`, `login`),
`result` (or `status`, `outcome`), `ip` (or
`ip_address`, `source_ip`), `user_agent` (or
`user-agent`, `ua`), `country`, `role`,
`failure_reason` (or `reason`, `failure reason`), and
`event_type` (or `event`, `type`). Extra columns are
ignored, so a full login activity export works as-is.
A UTF-8 BOM header is handled. Only `timestamp`,
`username`, `result`, and `ip` are required; the
other columns are optional, and the checks that need
a missing column are skipped.

The `result` column accepts success, successful, and
succeeded as success, failure, failed, and fail as
failure, and lockout, locked, locked out, and blocked
as lockout, case-insensitively. Any other value is an
invalid-result error and the row is skipped.

The `role` column holds the WordPress role, such as
administrator, editor, or subscriber. The admin
check treats administrator and admin as admin roles.

## Checks

| Rule | Severity | What it flags |
| ---- | -------- | ------------- |
| brute-force-burst | error | IP with at least `--burst-count` (default 10) failures in `--burst-minutes` (default 60) minutes |
| credential-stuffing | error | IP trying at least `--stuffing-users` (default 5) distinct usernames in the burst window |
| password-spraying | error | Username tried from at least `--spray-ips` (default 5) distinct IPs in `--spray-hours` (default 24) hours |
| success-after-failures | error | Successful login preceded by at least 10 failures for the same username in the previous 24 hours |
| unknown-username | error | Failure against a username that does not exist: a built-in probe name without `--users-file`, any name not in the file with it |
| lockout-aftermath | error | IP with at least 3 failures in the 60 minutes after a lockout event |
| malformed-row | error | Row with the wrong number of fields, skipped |
| missing-username | error | Row with no username, skipped |
| invalid-timestamp | error | Row with an unreadable timestamp, skipped |
| invalid-result | error | Row with a result that is not success, failure, or lockout, skipped |
| admin-outside-hours | warning | Successful admin login outside `--business-hours` (default 08:00-18:00) or on a weekend |
| new-ip-login | warning | Successful login from an IP never seen before for that user |
| empty-user-agent | warning | Successful login with no user agent recorded |

## Example: sample audit

```bash
python3 wp_login_doctor.py examples/sample.csv --as-of 2026-12-06
```

```
ERROR [malformed-row] row 108: row has 3 fields but the header has 9, so the row was skipped
ERROR [invalid-timestamp] row 109: timestamp 'not-a-date' is not a readable date, so the row was skipped
ERROR [invalid-result] row 110: result 'maybe' is not success, failure, or lockout, so the row was skipped
ERROR [missing-username] row 111: row has no username, so it was skipped
ERROR [brute-force-burst] 45.33.22.11: IP 45.33.22.11 had 12 failed logins in 60 minutes, ending 2026-12-04 12:11, so it looks like a brute-force attack and should be blocked
ERROR [brute-force-burst] 45.33.22.12: IP 45.33.22.12 had 10 failed logins in 60 minutes, ending 2026-12-04 13:09, so it looks like a brute-force attack and should be blocked
ERROR [credential-stuffing] 91.198.5.20: IP 91.198.5.20 tried 6 distinct usernames in 60 minutes, ending 2026-12-04 17:05, so it looks like credential stuffing and should be blocked
ERROR [credential-stuffing] 91.198.5.21: IP 91.198.5.21 tried 5 distinct usernames in 60 minutes, ending 2026-12-04 17:14, so it looks like credential stuffing and should be blocked
ERROR [password-spraying] erin: username erin was tried from 5 distinct IPs in 24 hours, ending 2026-12-04 17:00, so it looks like password spraying and the account should be checked
ERROR [success-after-failures] bob: username bob logged in successfully at 2026-12-04 12:35 after 12 failed logins in the previous 24 hours, so the account may be compromised and its password should be reset
ERROR [success-after-failures] heidi: username heidi logged in successfully at 2026-12-04 20:00 after 10 failed logins in the previous 24 hours, so the account may be compromised and its password should be reset
ERROR [unknown-username] admin: username admin does not exist and had 1 failed login, so it looks like a bot probing for accounts
ERROR [unknown-username] administrator: username administrator does not exist and had 1 failed login, so it looks like a bot probing for accounts
ERROR [unknown-username] root: username root does not exist and had 1 failed login, so it looks like a bot probing for accounts
ERROR [unknown-username] test: username test does not exist and had 1 failed login, so it looks like a bot probing for accounts
ERROR [unknown-username] user: username user does not exist and had 1 failed login, so it looks like a bot probing for accounts
WARNING [admin-outside-hours] alice: administrator alice logged in successfully at 07:59, outside business hours 08:00-18:00, so check whether that login was expected
WARNING [admin-outside-hours] alice: administrator alice logged in successfully at 18:00, outside business hours 08:00-18:00, so check whether that login was expected
WARNING [admin-outside-hours] alice: administrator alice logged in successfully on a Saturday, so check whether that login was expected
WARNING [new-ip-login] alice: username alice logged in successfully from IP 198.51.100.7 at 2026-12-04 11:00, an IP never seen before for that user, so check whether that login was expected
ERROR [lockout-aftermath] 103.21.5.9: IP 103.21.5.9 had 4 failed logins in the 60 minutes after a lockout at 2026-12-04 18:00, so the lockout did not block it and it should be blocked

Events: 106, findings: 21, errors: 17, warnings: 4
Successes: 10, failures: 94, lockouts: 2, distinct IPs: 27, distinct usernames: 20, future events: 0
Brute-force bursts: 2, credential stuffing: 2, password spraying: 1, success after failures: 2, unknown usernames: 5, admin outside hours: 3, new IP logins: 1, lockout aftermath: 1, bad data: 4

IP offender table:
ip              failures successes lockouts users findings   risk
103.21.5.9             4         0        1     1        1   high
45.33.22.11           12         1        0     1        1   high
45.33.22.12           10         0        0     1        1   high
91.198.5.20            6         0        0     6        1   high
91.198.5.21            5         0        0     5        1   high
103.21.5.10            1         0        1     1        0  clean
185.220.1.5            1         0        0     1        0  clean
185.220.1.6            1         0        0     1        0  clean
185.220.1.7            1         0        0     1        0  clean
185.220.1.8            1         0        0     1        0  clean
185.220.1.9            1         0        0     1        0  clean
198.51.100.30         10         1        0     1        0  clean
198.51.100.31          9         1        0     1        0  clean
198.51.100.7           0         1        0     1        0  clean
203.0.113.10           0         6        0     1        0  clean
203.0.113.50           1         0        0     1        0  clean
203.0.113.51           1         0        0     1        0  clean
203.0.113.52           1         0        0     1        0  clean
203.0.113.53           1         0        0     1        0  clean
203.0.113.54           1         0        0     1        0  clean
203.0.113.60           1         0        0     1        0  clean
203.0.113.61           1         0        0     1        0  clean
203.0.113.62           1         0        0     1        0  clean
203.0.113.63           1         0        0     1        0  clean
45.33.22.13            9         0        0     1        0  clean
45.33.22.14           10         0        0     1        0  clean
91.198.5.22            4         0        0     4        0  clean

Username offender table:
username        failures successes ips findings   risk
admin                  1         0   1        1   high
administrator          1         0   1        1   high
bob                   12         1   1        1   high
erin                   5         0   5        1   high
heidi                 10         1   1        1   high
root                   1         0   1        1   high
test                   1         0   1        1   high
user                   1         0   1        1   high
alice                  0         7   2        4 medium
carol                 10         0   1        0  clean
dave                   9         0   1        0  clean
eve                   10         0   1        0  clean
frank                  4         0   4        0  clean
grace                  9         1   1        0  clean
mallory                3         0   3        0  clean
oscar                  7         0   4        0  clean
peggy                  4         0   4        0  clean
trent                  3         0   3        0  clean
victor                 2         0   2        0  clean
walter                 1         0   1        0  clean
```

The sample file holds 110 data rows. Four are skipped
(row 108 is malformed, row 109 has a bad timestamp,
row 110 has an unknown result value, row 111 has no
username), so 106 events are audited: 10 successes,
94 failures, and 2 lockouts, from 27 distinct IPs and
20 distinct usernames. The headline cases are
45.33.22.11, 12 failures against bob in 12 minutes
followed by a successful login; 91.198.5.20, 6
distinct usernames tried in 6 minutes; erin, tried
from 5 distinct IPs; and 103.21.5.9, 4 failures in
the hour after a lockout, so the lockout did not
block it. Alice, the administrator, logged in at
07:59, at 18:00, and on a Saturday, and once from a
new IP, 198.51.100.7. The boundary rows pass on
purpose: dave with 9 failures, eve with a failure
exactly 60 minutes before the rest of her window,
frank tried from 4 IPs, grace with 9 prior failures
before her success, 91.198.5.22 trying 4 usernames,
103.21.5.10 with 1 failure after its lockout, and
alice logging in at exactly 08:00. The boundary rows
that fail on purpose are carol with exactly 10
failures, 91.198.5.21 trying exactly 5 usernames,
heidi with exactly 10 prior failures before her
success, and erin tried from exactly 5 IPs.

## Example: clean run

`examples/clean.csv` holds four healthy events: two
admin successes inside business hours from the same
IP, and one failure plus one success for a second
user from one IP. It passes at the default "now" on
2026-12-07 as well as with the pinned date.

```bash
python3 wp_login_doctor.py examples/clean.csv --as-of 2026-12-06
```

```

Events: 4, findings: 0, errors: 0, warnings: 0
Successes: 3, failures: 1, lockouts: 0, distinct IPs: 2, distinct usernames: 2, future events: 0
Brute-force bursts: 0, credential stuffing: 0, password spraying: 0, success after failures: 0, unknown usernames: 0, admin outside hours: 0, new IP logins: 0, lockout aftermath: 0, bad data: 0

IP offender table:
ip              failures successes lockouts users findings   risk
203.0.113.10           0         2        0     1        0  clean
203.0.113.20           1         1        0     1        0  clean

Username offender table:
username        failures successes ips findings   risk
alice                  0         2   1        0  clean
bob                    1         1   1        0  clean

All logins clean.
```

## Example: warnings only

`examples/warnings-only.csv` holds the admin with
two warnings and nothing else: one login at 07:59
and one from a new IP. That is 2 findings, 0 errors,
2 warnings. It passes `--check` and fails
`--check --strict`.

```bash
python3 wp_login_doctor.py examples/warnings-only.csv --as-of 2026-12-06 --check
```

```
WARNING [admin-outside-hours] alice: administrator alice logged in successfully at 07:59, outside business hours 08:00-18:00, so check whether that login was expected
WARNING [new-ip-login] alice: username alice logged in successfully from IP 198.51.100.7 at 2026-12-04 11:00, an IP never seen before for that user, so check whether that login was expected

Events: 3, findings: 2, errors: 0, warnings: 2
Successes: 3, failures: 0, lockouts: 0, distinct IPs: 2, distinct usernames: 1, future events: 0
Brute-force bursts: 0, credential stuffing: 0, password spraying: 0, success after failures: 0, unknown usernames: 0, admin outside hours: 1, new IP logins: 1, lockout aftermath: 0, bad data: 0

IP offender table:
ip              failures successes lockouts users findings   risk
198.51.100.7           0         1        0     1        0  clean
203.0.113.10           0         2        0     1        0  clean

Username offender table:
username        failures successes ips findings   risk
alice                  0         3   2        2 medium
```

Exit code 0 with `--check`, exit code 1 with
`--check --strict`.

## Example: with a users file

`examples/users.txt` lists the 9 real usernames on
the site: alice, bob, carol, dave, eve, erin, frank,
grace, and heidi. With it, any failing username not
in the file is flagged, so mallory, oscar, peggy,
trent, victor, and walter join the 5 probe names as
unknown usernames:

```bash
python3 wp_login_doctor.py examples/sample.csv --as-of 2026-12-06 \
  --users-file examples/users.txt
```

```
Events: 106, findings: 27, errors: 23, warnings: 4
Successes: 10, failures: 94, lockouts: 2, distinct IPs: 27, distinct usernames: 20, future events: 0
Brute-force bursts: 2, credential stuffing: 2, password spraying: 1, success after failures: 2, unknown usernames: 11, admin outside hours: 3, new IP logins: 1, lockout aftermath: 1, bad data: 4
```

Without the file, only the 5 probe names are
flagged, because the tool cannot know the real
usernames from the export alone.

## Example: flag variations

Raising the burst threshold to 13 clears both
brute-force findings:

```bash
python3 wp_login_doctor.py examples/sample.csv --as-of 2026-12-06 \
  --burst-count 13
```

```
Events: 106, findings: 19, errors: 15, warnings: 4
Successes: 10, failures: 94, lockouts: 2, distinct IPs: 27, distinct usernames: 20, future events: 0
Brute-force bursts: 0, credential stuffing: 2, password spraying: 1, success after failures: 2, unknown usernames: 5, admin outside hours: 3, new IP logins: 1, lockout aftermath: 1, bad data: 4
```

Widening business hours to 07:00-19:00 clears the
07:59 and 18:00 admin warnings, leaving only the
Saturday one:

```bash
python3 wp_login_doctor.py examples/sample.csv --as-of 2026-12-06 \
  --business-hours 07:00-19:00
```

```
Events: 106, findings: 19, errors: 17, warnings: 2
Successes: 10, failures: 94, lockouts: 2, distinct IPs: 27, distinct usernames: 20, future events: 0
Brute-force bursts: 2, credential stuffing: 2, password spraying: 1, success after failures: 2, unknown usernames: 5, admin outside hours: 1, new IP logins: 1, lockout aftermath: 1, bad data: 4
```

Shortening the spray window to 1 hour clears the
erin password spraying finding, since her 5 IPs are
spread across the day:

```bash
python3 wp_login_doctor.py examples/sample.csv --as-of 2026-12-06 \
  --spray-hours 1
```

```
Events: 106, findings: 20, errors: 16, warnings: 4
Successes: 10, failures: 94, lockouts: 2, distinct IPs: 27, distinct usernames: 20, future events: 0
Brute-force bursts: 2, credential stuffing: 2, password spraying: 0, success after failures: 2, unknown usernames: 5, admin outside hours: 3, new IP logins: 1, lockout aftermath: 1, bad data: 4
```

## Flags

```bash
python3 wp_login_doctor.py logins.csv [options]
cat logins.csv | python3 wp_login_doctor.py
```

| Flag | Default | Meaning |
| ---- | ------- | ------- |
| `csv_file` | stdin | CSV file to audit, or `-` to read stdin |
| `--burst-count` | 10 | Failures from one IP inside the burst window that count as a brute-force burst |
| `--burst-minutes` | 60 | Minutes in the brute-force and credential stuffing window |
| `--stuffing-users` | 5 | Distinct usernames tried by one IP inside the burst window that count as credential stuffing |
| `--spray-ips` | 5 | Distinct IPs trying one username inside the spray window that count as password spraying |
| `--spray-hours` | 24 | Hours in the password spraying window |
| `--users-file` | none | File of real usernames, one per line; without it only the built-in probe names are flagged as unknown usernames |
| `--business-hours` | 08:00-18:00 | Business hours as HH:MM-HH:MM, for the admin login check |
| `--as-of` | now | Audit reference time; events after it are out of scope |
| `--json` | off | Emit JSON instead of text |
| `--check` | off | Exit 1 when any error is found |
| `--strict` | off | With `--check`, also exit 1 on warnings |
| `--out` | none | Write the report to a file instead of stdout |

Exit codes: 0 means the audit ran and, with `--check`,
no error was found; 1 means `--check` found an error
(or a warning with `--strict`); 2 means the input, the
`--as-of` date, the `--users-file`, or a flag value
could not be read.

## Judgment calls

* A brute-force burst is an IP with at least
  `--burst-count` failures inside any `--burst-minutes`
  window. The window is (t - burst-minutes, t], so a
  failure exactly `--burst-minutes` before the last
  failure in the window is outside it and does not
  count. One finding is reported per IP, for the
  window with the most failures.
* Credential stuffing is an IP trying at least
  `--stuffing-users` distinct usernames among its
  failures inside any `--burst-minutes` window, using
  the same window edge rule. One finding is reported
  per IP, for the window with the most distinct
  usernames.
* Password spraying is one username tried from at
  least `--spray-ips` distinct IPs among its failures
  inside any `--spray-hours` window, using the same
  window edge rule. One finding is reported per
  username, for the window with the most distinct IPs.
* Success after failures is a successful login
  preceded by at least 10 failures for the same
  username, from any IP, in the 24 hours before the
  success. Failures exactly 24 hours before the
  success are outside the window. One finding is
  reported per success event. The threshold of 10 is
  fixed, matching the brute-force default.
* Failures against usernames that do not exist are
  checked against an optional `--users-file` of real
  usernames, one per line, compared case-insensitively.
  Without it, only failures against a built-in probe
  list (admin, administrator, test, root, user) are
  flagged, because those are the names bots try first
  and a site cannot know its real users from the
  export alone. With the file, the file is the
  authority: any failing username not in the file is
  flagged, including the probe names when they are
  not in the file. Only failures are flagged, never
  successes or lockouts. One finding is reported per
  distinct unknown username, with its failure count.
* An admin login outside business hours is a
  successful login by a user whose role is
  administrator (or admin) outside `--business-hours`
  or on a Saturday or Sunday. Business hours are
  start-inclusive and end-exclusive, so 08:00 passes
  and 18:00 warns. Times are read as recorded in the
  export, with a naive timestamp read as UTC. One
  finding is reported per success event.
* A new IP login is a successful login from an IP
  that never appeared in any earlier event for that
  user, when the user already has earlier events
  from a different IP. The very first event for a
  user never triggers it, since there is no baseline
  yet. Earlier means earlier in time, with file order
  breaking ties. Failures and lockouts count as
  earlier events for the baseline. One finding is
  reported per success event.
* Lockout aftermath is an IP with at least 3
  failures in the 60 minutes after a lockout event,
  meaning the lockout did not block the IP. A
  failure exactly 60 minutes after the lockout is
  inside the window. One finding is reported per IP,
  for the lockout with the most failures after it.
  The threshold of 3 and the 60 minute window are
  fixed.
* `--as-of` is the audit reference time. Events
  timestamped after it are out of scope: they are
  excluded from the audit and counted as future
  events in the summary. A date-only value means
  midnight UTC at the start of that day, so use the
  day after your last event, for example `--as-of
  2026-12-06` for an export ending 2026-12-05.
* Rows with a bad timestamp, an unknown result
  value, a missing username, or the wrong number of
  fields are reported as bad-data errors and
  skipped, one finding each, so one bad row never
  crashes the run. A row with a blank IP address is
  still audited: its IP-based checks are skipped
  and it counts in the totals with no IP.
* The result column accepts success, successful,
  and succeeded as success, failure, failed, and
  fail as failure, and lockout, locked, locked out,
  and blocked as lockout, case-insensitively. Any
  other value is an invalid-result error and the row
  is skipped.
* Dates are parsed defensively: ISO 8601 with or
  without a timezone, plus common day/month/year
  forms. A naive date is read as UTC.
* Findings attach to one subject: brute-force,
  credential stuffing, and lockout aftermath attach
  to the IP; password spraying, success after
  failures, unknown usernames, admin outside hours,
  and new IP logins attach to the username; bad-data
  findings attach to the row number and appear in
  neither offender table.

## Tests

117 tests, covering every check, the boundary cases
(an IP with exactly 10 failures in 60 minutes fails
and 9 passes, a failure exactly 60 minutes before
the window edge passes, a success after exactly 10
prior failures fails and 9 passes, one IP trying
exactly 5 distinct usernames fails and 4 passes,
one username tried from exactly 5 distinct IPs fails
and 4 passes, an admin login at exactly 08:00 passes
and at 07:59 warns, and a weekend admin login warns,
without `--users-file` only the built-in probe names
are flagged as unknown usernames), malformed rows,
the sample files with their exact counts, and the
CLI exit codes.

```bash
python3 -m unittest discover -s tests
python3 -m pytest tests/
```
