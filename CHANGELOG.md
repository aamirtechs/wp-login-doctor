# Changelog

## [Unreleased]

### Added

* `empty-user-agent` warning for a successful login with no user
  agent recorded (skipped when the export has no user agent
  column).

## 1.0.0 - 2026-12-07

Initial release.

* WordPress login activity audit over a login CSV
  export: brute-force bursts (an IP with at least
  --burst-count, default 10, failures in
  --burst-minutes, default 60, minutes), credential
  stuffing (an IP trying at least --stuffing-users,
  default 5, distinct usernames in the burst window),
  password spraying (one username tried from at least
  --spray-ips, default 5, distinct IPs in
  --spray-hours, default 24, hours), a successful
  login preceded by at least 10 failures for the same
  username in the previous 24 hours, failures against
  usernames that do not exist, successful admin
  logins outside --business-hours (default
  08:00-18:00) or on weekends, successful logins from
  an IP never seen before for that user, and IPs with
  at least 3 failures in the 60 minutes after a
  lockout event, plus bad data.
* Risk-ranked per-IP and per-username offender tables
  (one row per distinct IP or username, ranked by
  errors, then warnings, then IP or username, with a
  high, medium, or clean risk label) and totals for
  successes, failures, lockouts, distinct IPs, and
  distinct usernames, plus per-rule counts.
* Thresholds are strict: an IP with exactly
  --burst-count failures in the window fails and one
  fewer passes, a failure exactly --burst-minutes
  before the last failure in the window is outside
  it, a success after exactly 10 prior failures
  fails and 9 passes, one IP trying exactly
  --stuffing-users distinct usernames fails and one
  fewer passes, one username tried from exactly
  --spray-ips distinct IPs fails and one fewer
  passes, an admin login at exactly 08:00 passes and
  at 07:59 warns, and a weekend admin login warns.
  The burst, stuffing, and spraying windows are
  (t - window, t], so an event exactly one window
  before the last event in the window is outside it.
* Judgment calls: without --users-file only failures
  against a built-in probe list (admin,
  administrator, test, root, user) are flagged as
  unknown usernames, and with --users-file the file
  is the authority; business hours are
  start-inclusive and end-exclusive, so 18:00 warns;
  a new IP login needs a baseline, so the very first
  event for a user never triggers it, and failures
  and lockouts count as earlier events for the
  baseline; lockout aftermath needs at least 3
  failures in the 60 minutes after a lockout, with a
  failure exactly 60 minutes after the lockout
  inside the window; --as-of is the audit reference
  time and events after it are out of scope, counted
  as future events; a row with a blank IP address is
  still audited, with its IP-based checks skipped.
* Data quality checks: malformed rows, missing
  usernames, invalid timestamps, and unknown result
  values. A bad row is reported and skipped, one
  finding each, so one bad row never crashes the run.
  The result column accepts success, successful, and
  succeeded as success, failure, failed, and fail as
  failure, and lockout, locked, locked out, and
  blocked as lockout, case-insensitively.
* Text and --json output, --out file output, --as-of,
  --burst-count, --burst-minutes, --stuffing-users,
  --spray-ips, --spray-hours, --users-file, and
  --business-hours flags, CSV input from a file
  argument or stdin, and a --check CI gate that exits
  1 on errors (and on warnings with --strict).
* Zero dependencies, Python 3.9 or newer.
