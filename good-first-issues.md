# Good first issues

Seeded issues for new contributors. File each one on GitHub with
the `good first issue` and `help wanted` labels.

## 1. Add a --lockout-failures flag

Title: Let the lockout aftermath threshold be tuned

Description: Add a `--lockout-failures` flag (default 3)
that sets how many failures in the 60 minutes after a
lockout event count as lockout aftermath, so a site
with a strict lockout plugin can fail on a single
post-lockout failure and a noisy site can raise the
bar. The flag only changes the threshold, never the
60 minute window or the finding message shape. An
invalid value is an argument error, exit code 2.

Difficulty: Easy

Acceptance criteria: the sample file with
`--lockout-failures 1` shows two lockout-aftermath
findings, one for 103.21.5.9 and one for
103.21.5.10, because that second IP has 1
post-lockout failure; with `--lockout-failures 5`
the sample shows zero lockout-aftermath findings;
the default counts are unchanged; a test checks
both values.

## 2. Show the country in the IP offender table

Title: Add a country column to the IP offender table

Description: Add a `country` column to the IP
offender table showing the country recorded for
that IP, so a site owner can see at a glance
whether the attacking IPs sit in unexpected
countries. When an IP appears with more than one
country in the export, show the most frequent one,
ties broken alphabetically. An IP with no country
recorded shows `(unknown)`.

Difficulty: Easy

Acceptance criteria: the sample file shows
103.21.5.9 with country US and 45.33.22.11 with
country US; the column appears in text output and
in JSON as `country`; a test builds a small CSV
with one IP in two countries and checks the most
frequent one wins.

## 3. Add a --since flag to ignore old events

Title: Let the audit start from a given date

Description: Add a `--since` flag taking a date or
datetime, so a site owner can audit only recent
login activity instead of a whole export. Events
timestamped before it are excluded from the audit
and counted as `skipped events` in the summary,
the same way `--as-of` counts future events.
A date-only value means midnight UTC at the start
of that day.

Difficulty: Easy

Acceptance criteria: the sample file with
`--since 2026-12-06` audits 0 events and reports
106 skipped events, since every sample event is
on 2026-12-04 or 2026-12-05; the clean
file is unchanged without the flag; the README
flags table and CHANGELOG gain the new flag; a
test checks the skipped count.

## 4. Warn on successful logins with an empty user agent

Title: Flag successful logins with no user agent recorded

Description: Add an `empty-user-agent` warning for
a successful login whose user agent column is
blank, so logins from scripts and bots that send
no user agent are easy to spot. A successful login
with a user agent recorded is not flagged, and a
missing user agent column means the check is
skipped, the same way other checks skip a missing
column. Failures and lockouts are not flagged.

Difficulty: Easy

Acceptance criteria: a test builds a CSV with one
successful login with a blank user agent and one
with a user agent recorded; only the blank one
gets the warning; the sample file has a user agent
on every audited event, so its counts are
unchanged; the README checks table and CHANGELOG
gain the new rule.
