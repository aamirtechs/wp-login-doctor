"""Tests for wp_login_doctor."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import wp_login_doctor as wld

AS_OF = datetime(2026, 12, 6, tzinfo=timezone.utc)

HEADER = ("timestamp,username,result,ip,user_agent,country,role,"
          "failure_reason,event_type\n")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_PATH = os.path.join(BASE_DIR, "examples", "sample.csv")
CLEAN_PATH = os.path.join(BASE_DIR, "examples", "clean.csv")
WARNINGS_PATH = os.path.join(BASE_DIR, "examples",
                             "warnings-only.csv")
USERS_PATH = os.path.join(BASE_DIR, "examples", "users.txt")


def row(ts="2026-12-04 09:00", user="alice", result="success",
        ip="203.0.113.10", agent="Mozilla/5.0", country="US",
        role="subscriber", reason="", event="login"):
    """Build one CSV data row."""
    return ",".join((ts, user, result, ip, agent, country, role,
                     reason, event)) + "\n"


def failures(user, ip, times, role="subscriber"):
    """Build failure rows for one user and IP at given times."""
    return "".join(row(ts=moment, user=user, result="failure",
                       ip=ip, role=role,
                       reason="incorrect password")
                   for moment in times)


def parse_text(text, as_of=AS_OF):
    """Parse CSV text and return (events, findings, future)."""
    return wld.parse_csv(io.StringIO(text), as_of)


def audit_text(text, as_of=AS_OF, **kwargs):
    """Parse and audit CSV text, returning (events, findings)."""
    events, findings, future = parse_text(text, as_of)
    audit_findings = wld.audit(events, **kwargs)
    findings.extend(audit_findings)
    return events, findings


def findings_by_rule(findings, rule):
    """Return the findings with the given rule name."""
    return [item for item in findings if item.rule == rule]


def run_cli(argv):
    """Run main with argv, capturing stdout, returning (code, out)."""
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = wld.main(argv)
    return code, buffer.getvalue()


class TestParseDate(unittest.TestCase):
    """Date parsing accepts the export formats and rejects junk."""

    def test_iso_date(self):
        self.assertEqual(wld.parse_date("2026-12-04"),
                         datetime(2026, 12, 4, tzinfo=timezone.utc))

    def test_iso_datetime(self):
        self.assertEqual(
            wld.parse_date("2026-12-04 10:30:00"),
            datetime(2026, 12, 4, 10, 30, tzinfo=timezone.utc))

    def test_iso_with_z(self):
        self.assertEqual(
            wld.parse_date("2026-12-04T10:30:00Z"),
            datetime(2026, 12, 4, 10, 30, tzinfo=timezone.utc))

    def test_day_month_year(self):
        self.assertEqual(wld.parse_date("04/12/2026"),
                         datetime(2026, 12, 4, tzinfo=timezone.utc))

    def test_junk_is_none(self):
        self.assertIsNone(wld.parse_date("not-a-date"))

    def test_blank_is_none(self):
        self.assertIsNone(wld.parse_date(""))
        self.assertIsNone(wld.parse_date(None))


class TestParseResult(unittest.TestCase):
    """Result parsing normalizes the export spellings."""

    def test_success_spellings(self):
        for value in ("success", "successful", "succeeded",
                      "Success", "SUCCESS"):
            self.assertEqual(wld.parse_result(value), "success")

    def test_failure_spellings(self):
        for value in ("failure", "failed", "fail", "Failed"):
            self.assertEqual(wld.parse_result(value), "failure")

    def test_lockout_spellings(self):
        for value in ("lockout", "locked", "locked out",
                      "blocked", "Lockout"):
            self.assertEqual(wld.parse_result(value), "lockout")

    def test_unknown_is_none(self):
        self.assertIsNone(wld.parse_result("maybe"))
        self.assertIsNone(wld.parse_result(""))
        self.assertIsNone(wld.parse_result(None))


class TestParseBusinessHours(unittest.TestCase):
    """Business hours parsing accepts HH:MM-HH:MM ranges."""

    def test_plain_range(self):
        self.assertEqual(
            wld.parse_business_hours("08:00-18:00"), (480, 1080))

    def test_single_digit_hour(self):
        self.assertEqual(
            wld.parse_business_hours("9:00-17:00"), (540, 1020))

    def test_end_not_after_start_is_none(self):
        self.assertIsNone(wld.parse_business_hours("18:00-08:00"))
        self.assertIsNone(wld.parse_business_hours("08:00-08:00"))

    def test_bad_format_is_none(self):
        self.assertIsNone(wld.parse_business_hours("8-18"))
        self.assertIsNone(wld.parse_business_hours("08:00"))
        self.assertIsNone(wld.parse_business_hours("25:00-26:00"))
        self.assertIsNone(wld.parse_business_hours("08:60-18:00"))
        self.assertIsNone(wld.parse_business_hours(None))

    def test_format_round_trip(self):
        self.assertEqual(
            wld.format_business_hours((480, 1080)),
            "08:00-18:00")


class TestParseCsv(unittest.TestCase):
    """CSV parsing reports bad rows and keeps the good ones."""

    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            parse_text("")

    def test_missing_timestamp_column_raises(self):
        with self.assertRaises(ValueError):
            parse_text("username,result,ip\nalice,success,1.2.3.4\n")

    def test_missing_username_column_raises(self):
        with self.assertRaises(ValueError):
            parse_text("timestamp,result,ip\n2026-12-04 09:00,"
                       "success,1.2.3.4\n")

    def test_missing_result_column_raises(self):
        with self.assertRaises(ValueError):
            parse_text("timestamp,username,ip\n2026-12-04 09:00,"
                       "alice,1.2.3.4\n")

    def test_missing_ip_column_raises(self):
        with self.assertRaises(ValueError):
            parse_text("timestamp,username,result\n2026-12-04 "
                       "09:00,alice,success\n")

    def test_malformed_row_is_skipped(self):
        text = HEADER + row() + "2026-12-04 09:00,alice,success\n"
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(future, 0)
        malformed = findings_by_rule(findings, "malformed-row")
        self.assertEqual(len(malformed), 1)
        self.assertEqual(malformed[0].severity, "error")
        self.assertEqual(malformed[0].subject, "row 3")

    def test_missing_username_is_skipped(self):
        text = HEADER + row() + row(user="")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        missing = findings_by_rule(findings, "missing-username")
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].severity, "error")

    def test_invalid_timestamp_is_skipped(self):
        text = HEADER + row() + row(ts="not-a-date")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        invalid = findings_by_rule(findings, "invalid-timestamp")
        self.assertEqual(len(invalid), 1)
        self.assertIn("not-a-date", invalid[0].message)

    def test_invalid_result_is_skipped(self):
        text = HEADER + row() + row(result="maybe")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        invalid = findings_by_rule(findings, "invalid-result")
        self.assertEqual(len(invalid), 1)
        self.assertIn("maybe", invalid[0].message)

    def test_blank_ip_is_audited_not_skipped(self):
        text = HEADER + row(ip="")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(findings, [])
        self.assertEqual(events[0]["ip"], "")

    def test_bom_header_is_handled(self):
        text = "\ufeff" + HEADER + row()
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(findings, [])

    def test_column_aliases(self):
        header = ("time,user,status,ip_address\n")
        text = header + ("2026-12-04 09:00,alice,success,"
                         "203.0.113.10\n")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(findings, [])
        self.assertEqual(events[0]["username"], "alice")
        self.assertEqual(events[0]["result"], "success")
        self.assertEqual(events[0]["ip"], "203.0.113.10")

    def test_extra_columns_are_ignored(self):
        header = HEADER.rstrip("\n") + ",extra_column\n"
        text = header + row().rstrip("\n") + ",ignored\n"
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(findings, [])

    def test_future_events_are_excluded(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-07 09:00")
        events, findings, future = parse_text(
            text, as_of=datetime(2026, 12, 6,
                                 tzinfo=timezone.utc))
        self.assertEqual(len(events), 1)
        self.assertEqual(future, 1)
        self.assertEqual(findings, [])

    def test_event_at_as_of_is_included(self):
        text = HEADER + row(ts="2026-12-06 00:00")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(future, 0)

    def test_blank_rows_are_ignored(self):
        text = HEADER + row() + "\n" + row(ts="2026-12-04 10:00")
        events, findings, future = parse_text(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(findings, [])


class TestUsersFile(unittest.TestCase):
    """The users file is read with comments and blanks ignored."""

    def test_users_file_parsing(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as handle:
            handle.write("# real users\n\nalice\nBob\n  carol  \n")
            path = handle.name
        try:
            users = wld.parse_users_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(users, {"alice", "bob", "carol"})

    def test_missing_users_file_raises(self):
        with self.assertRaises(ValueError):
            wld.parse_users_file("no-such-users.txt")


class TestBruteForce(unittest.TestCase):
    """The burst check counts failures inside a sliding window."""

    def test_exactly_ten_failures_in_sixty_minutes_fails(self):
        times = ["2026-12-04 13:%02d" % m for m in range(10)]
        text = HEADER + failures("carol", "45.33.22.12", times)
        events, findings = audit_text(text)
        bursts = findings_by_rule(findings, "brute-force-burst")
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0].severity, "error")
        self.assertEqual(bursts[0].subject, "45.33.22.12")
        self.assertIn("10 failed logins", bursts[0].message)

    def test_nine_failures_passes(self):
        times = ["2026-12-04 14:%02d" % m for m in range(9)]
        text = HEADER + failures("dave", "45.33.22.13", times)
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])

    def test_failure_exactly_sixty_minutes_before_edge_passes(self):
        times = ["2026-12-04 15:00"] + [
            "2026-12-04 16:%02d" % m for m in range(9)]
        text = HEADER + failures("eve", "45.33.22.14", times)
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])

    def test_failure_fifty_nine_minutes_before_edge_fails(self):
        times = ["2026-12-04 15:09"] + [
            "2026-12-04 16:%02d" % m for m in range(9)]
        text = HEADER + failures("eve", "45.33.22.14", times)
        events, findings = audit_text(text)
        bursts = findings_by_rule(findings, "brute-force-burst")
        self.assertEqual(len(bursts), 1)

    def test_successes_do_not_count_toward_burst(self):
        times = ["2026-12-04 13:%02d" % m for m in range(9)]
        text = HEADER + failures("carol", "45.33.22.12", times) \
            + row(ts="2026-12-04 13:09", user="carol",
                  result="success", ip="45.33.22.12")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])

    def test_lockouts_do_not_count_toward_burst(self):
        times = ["2026-12-04 13:%02d" % m for m in range(9)]
        text = HEADER + failures("carol", "45.33.22.12", times) \
            + row(ts="2026-12-04 13:09", user="carol",
                  result="lockout", ip="45.33.22.12")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])

    def test_one_finding_per_ip(self):
        times = ["2026-12-04 13:%02d" % m for m in range(12)]
        text = HEADER + failures("bob", "45.33.22.11", times)
        events, findings = audit_text(text)
        bursts = findings_by_rule(findings, "brute-force-burst")
        self.assertEqual(len(bursts), 1)
        self.assertIn("12 failed logins", bursts[0].message)

    def test_burst_count_flag_changes_the_threshold(self):
        times = ["2026-12-04 13:%02d" % m for m in range(10)]
        text = HEADER + failures("carol", "45.33.22.12", times)
        events, findings = audit_text(text, burst_count=11)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])
        events, findings = audit_text(text, burst_count=9)
        self.assertEqual(
            len(findings_by_rule(findings, "brute-force-burst")),
            1)

    def test_burst_minutes_flag_changes_the_window(self):
        times = ["2026-12-04 13:%02d" % m for m in range(10)]
        text = HEADER + failures("carol", "45.33.22.12", times)
        events, findings = audit_text(text, burst_minutes=5)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])

    def test_blank_ip_failures_do_not_burst(self):
        times = ["2026-12-04 13:%02d" % m for m in range(12)]
        text = HEADER + failures("carol", "", times)
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "brute-force-burst"), [])


class TestCredentialStuffing(unittest.TestCase):
    """Stuffing counts distinct usernames per IP in a window."""

    def test_exactly_five_usernames_fails(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 17:1%d" % i, user=user,
                result="failure", ip="91.198.5.21",
                reason="incorrect password")
            for i, user in enumerate(
                ["mallory", "oscar", "peggy", "trent", "victor"]))
        events, findings = audit_text(text)
        stuffing = findings_by_rule(findings,
                                    "credential-stuffing")
        self.assertEqual(len(stuffing), 1)
        self.assertEqual(stuffing[0].severity, "error")
        self.assertIn("5 distinct usernames", stuffing[0].message)

    def test_four_usernames_passes(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 17:2%d" % i, user=user,
                result="failure", ip="91.198.5.22",
                reason="incorrect password")
            for i, user in enumerate(
                ["mallory", "oscar", "peggy", "trent"]))
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "credential-stuffing"), [])

    def test_same_username_many_times_is_not_stuffing(self):
        times = ["2026-12-04 13:%02d" % m for m in range(6)]
        text = HEADER + failures("carol", "45.33.22.12", times)
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "credential-stuffing"), [])

    def test_stuffing_users_flag_changes_the_threshold(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 17:1%d" % i, user=user,
                result="failure", ip="91.198.5.21",
                reason="incorrect password")
            for i, user in enumerate(
                ["mallory", "oscar", "peggy", "trent", "victor"]))
        events, findings = audit_text(text, stuffing_users=6)
        self.assertEqual(
            findings_by_rule(findings, "credential-stuffing"), [])


class TestPasswordSpraying(unittest.TestCase):
    """Spraying counts distinct IPs per username in a window."""

    def test_exactly_five_ips_fails(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 %02d:00" % (9 + 2 * i),
                user="erin", result="failure", ip=ip,
                reason="incorrect password")
            for i, ip in enumerate(
                ["203.0.113.50", "203.0.113.51", "203.0.113.52",
                 "203.0.113.53", "203.0.113.54"]))
        events, findings = audit_text(text)
        spraying = findings_by_rule(findings, "password-spraying")
        self.assertEqual(len(spraying), 1)
        self.assertEqual(spraying[0].severity, "error")
        self.assertEqual(spraying[0].subject, "erin")
        self.assertIn("5 distinct IPs", spraying[0].message)

    def test_four_ips_passes(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 %02d:30" % (9 + 2 * i),
                user="frank", result="failure", ip=ip,
                reason="incorrect password")
            for i, ip in enumerate(
                ["203.0.113.60", "203.0.113.61", "203.0.113.62",
                 "203.0.113.63"]))
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "password-spraying"), [])

    def test_ip_exactly_twenty_four_hours_before_edge_passes(self):
        text = HEADER \
            + row(ts="2026-12-03 09:00", user="erin",
                  result="failure", ip="203.0.113.50",
                  reason="incorrect password") \
            + "".join(
                row(ts="2026-12-04 09:0%d" % i, user="erin",
                    result="failure", ip=ip,
                    reason="incorrect password")
                for i, ip in enumerate(
                    ["203.0.113.51", "203.0.113.52",
                     "203.0.113.53", "203.0.113.54"]))
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "password-spraying"), [])

    def test_ip_just_inside_twenty_four_hours_fails(self):
        text = HEADER \
            + row(ts="2026-12-03 09:04", user="erin",
                  result="failure", ip="203.0.113.50",
                  reason="incorrect password") \
            + "".join(
                row(ts="2026-12-04 09:0%d" % i, user="erin",
                    result="failure", ip=ip,
                    reason="incorrect password")
                for i, ip in enumerate(
                    ["203.0.113.51", "203.0.113.52",
                     "203.0.113.53", "203.0.113.54"]))
        events, findings = audit_text(text)
        spraying = findings_by_rule(findings, "password-spraying")
        self.assertEqual(len(spraying), 1)

    def test_spray_ips_flag_changes_the_threshold(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 %02d:00" % (9 + 2 * i),
                user="erin", result="failure", ip=ip,
                reason="incorrect password")
            for i, ip in enumerate(
                ["203.0.113.50", "203.0.113.51", "203.0.113.52",
                 "203.0.113.53", "203.0.113.54"]))
        events, findings = audit_text(text, spray_ips=6)
        self.assertEqual(
            findings_by_rule(findings, "password-spraying"), [])

    def test_spray_hours_flag_changes_the_window(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 %02d:00" % (9 + 2 * i),
                user="erin", result="failure", ip=ip,
                reason="incorrect password")
            for i, ip in enumerate(
                ["203.0.113.50", "203.0.113.51", "203.0.113.52",
                 "203.0.113.53", "203.0.113.54"]))
        events, findings = audit_text(text, spray_hours=1)
        self.assertEqual(
            findings_by_rule(findings, "password-spraying"), [])


class TestSuccessAfterFailures(unittest.TestCase):
    """Success after failures counts prior failures per user."""

    def test_exactly_ten_prior_failures_fails(self):
        times = ["2026-12-04 %02d:00" % h for h in range(8, 18)]
        text = HEADER + failures("heidi", "198.51.100.30", times) \
            + row(ts="2026-12-04 20:00", user="heidi",
                  result="success", ip="198.51.100.30")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "success-after-failures")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "error")
        self.assertIn("10 failed logins", flagged[0].message)

    def test_nine_prior_failures_passes(self):
        times = ["2026-12-04 %02d:00" % h for h in range(8, 17)]
        text = HEADER + failures("grace", "198.51.100.31", times) \
            + row(ts="2026-12-04 20:00", user="grace",
                  result="success", ip="198.51.100.31")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "success-after-failures"),
            [])

    def test_failures_for_another_user_do_not_count(self):
        times = ["2026-12-04 %02d:00" % h for h in range(8, 18)]
        text = HEADER + failures("heidi", "198.51.100.30", times) \
            + row(ts="2026-12-04 20:00", user="grace",
                  result="success", ip="198.51.100.31")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "success-after-failures"),
            [])

    def test_failure_more_than_twenty_four_hours_before_passes(self):
        times = ["2026-12-03 19:59"] + [
            "2026-12-04 %02d:00" % h for h in range(8, 17)]
        text = HEADER + failures("heidi", "198.51.100.30", times) \
            + row(ts="2026-12-04 20:00", user="heidi",
                  result="success", ip="198.51.100.30")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "success-after-failures"),
            [])

    def test_failure_just_inside_twenty_four_hours_fails(self):
        times = ["2026-12-03 20:01"] + [
            "2026-12-04 %02d:00" % h for h in range(8, 17)]
        text = HEADER + failures("heidi", "198.51.100.30", times) \
            + row(ts="2026-12-04 20:00", user="heidi",
                  result="success", ip="198.51.100.30")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "success-after-failures")
        self.assertEqual(len(flagged), 1)

    def test_failures_after_the_success_do_not_count(self):
        times = ["2026-12-04 %02d:00" % h for h in range(8, 18)]
        text = HEADER \
            + row(ts="2026-12-04 07:00", user="heidi",
                  result="success", ip="198.51.100.30") \
            + failures("heidi", "198.51.100.30", times)
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "success-after-failures"),
            [])

    def test_failures_from_any_ip_count(self):
        times = ["2026-12-04 %02d:00" % h for h in range(8, 18)]
        text = HEADER + "".join(
            row(ts=moment, user="heidi", result="failure",
                ip="198.51.100.%d" % (30 + i),
                reason="incorrect password")
            for i, moment in enumerate(times)) \
            + row(ts="2026-12-04 20:00", user="heidi",
                  result="success", ip="198.51.100.99")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "success-after-failures")
        self.assertEqual(len(flagged), 1)


class TestUnknownUsernames(unittest.TestCase):
    """Unknown usernames use the probe list, or the users file."""

    def test_probe_names_are_flagged_without_users_file(self):
        text = HEADER + "".join(
            row(ts="2026-12-04 08:3%d" % i, user=user,
                result="failure", ip="185.220.1.%d" % (5 + i),
                reason="incorrect password")
            for i, user in enumerate(
                ["admin", "root", "test", "user", "administrator"]))
        events, findings = audit_text(text)
        unknown = findings_by_rule(findings, "unknown-username")
        self.assertEqual(len(unknown), 5)
        self.assertEqual(
            sorted(item.subject for item in unknown),
            ["admin", "administrator", "root", "test", "user"])

    def test_non_probe_name_is_not_flagged_without_users_file(self):
        text = HEADER + failures("mallory", "91.198.5.20",
                                 ["2026-12-04 17:00"])
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "unknown-username"), [])

    def test_probe_name_match_is_case_insensitive(self):
        text = HEADER + failures("Admin", "185.220.1.5",
                                 ["2026-12-04 08:30"])
        events, findings = audit_text(text)
        unknown = findings_by_rule(findings, "unknown-username")
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].subject, "Admin")

    def test_users_file_flags_any_name_not_in_the_file(self):
        known = {"alice", "bob", "carol"}
        text = HEADER + failures("mallory", "91.198.5.20",
                                 ["2026-12-04 17:00"])
        events, findings = audit_text(text, known_users=known)
        unknown = findings_by_rule(findings, "unknown-username")
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].subject, "mallory")

    def test_users_file_keeps_known_names_clean(self):
        known = {"alice", "bob", "carol"}
        text = HEADER + failures("alice", "203.0.113.10",
                                 ["2026-12-04 09:00"])
        events, findings = audit_text(text, known_users=known)
        self.assertEqual(
            findings_by_rule(findings, "unknown-username"), [])

    def test_users_file_probe_name_in_file_is_clean(self):
        known = {"admin", "alice"}
        text = HEADER + failures("admin", "185.220.1.5",
                                 ["2026-12-04 08:30"])
        events, findings = audit_text(text, known_users=known)
        self.assertEqual(
            findings_by_rule(findings, "unknown-username"), [])

    def test_one_finding_per_username_with_count(self):
        text = HEADER + failures("admin", "185.220.1.5",
                                 ["2026-12-04 08:30",
                                  "2026-12-04 08:31",
                                  "2026-12-04 08:32"])
        events, findings = audit_text(text)
        unknown = findings_by_rule(findings, "unknown-username")
        self.assertEqual(len(unknown), 1)
        self.assertIn("3 failed logins", unknown[0].message)

    def test_successes_against_unknown_names_are_not_flagged(self):
        text = HEADER + row(ts="2026-12-04 09:00", user="admin",
                            result="success", ip="203.0.113.10")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "unknown-username"), [])


class TestAdminOutsideHours(unittest.TestCase):
    """Admin logins outside business hours or weekends warn."""

    def test_login_at_exactly_0800_passes(self):
        text = HEADER + row(ts="2026-12-04 08:00", role="administrator")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])

    def test_login_at_0759_warns(self):
        text = HEADER + row(ts="2026-12-04 07:59", role="administrator")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "admin-outside-hours")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertIn("07:59", flagged[0].message)

    def test_login_at_1759_passes(self):
        text = HEADER + row(ts="2026-12-04 17:59", role="administrator")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])

    def test_login_at_exactly_1800_warns(self):
        text = HEADER + row(ts="2026-12-04 18:00", role="administrator")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "admin-outside-hours")
        self.assertEqual(len(flagged), 1)

    def test_saturday_login_warns(self):
        text = HEADER + row(ts="2026-12-05 10:00", role="administrator")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "admin-outside-hours")
        self.assertEqual(len(flagged), 1)
        self.assertIn("Saturday", flagged[0].message)

    def test_sunday_login_warns(self):
        text = HEADER + row(ts="2026-11-29 10:00", role="administrator")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings,
                                   "admin-outside-hours")
        self.assertEqual(len(flagged), 1)
        self.assertIn("Sunday", flagged[0].message)

    def test_non_admin_at_0759_does_not_warn(self):
        text = HEADER + row(ts="2026-12-04 07:59", role="editor")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])

    def test_admin_role_spelling_admin_counts(self):
        text = HEADER + row(ts="2026-12-04 07:59", role="admin")
        events, findings = audit_text(text)
        self.assertEqual(
            len(findings_by_rule(findings, "admin-outside-hours")),
            1)

    def test_failed_admin_login_does_not_warn(self):
        text = HEADER + row(ts="2026-12-04 07:59",
                            result="failure", role="administrator")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])

    def test_business_hours_flag_changes_the_window(self):
        text = HEADER + row(ts="2026-12-04 07:59", role="administrator")
        events, findings = audit_text(
            text, business_hours=(420, 1080))
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])

    def test_missing_role_column_skips_the_check(self):
        header = ("timestamp,username,result,ip,user_agent,"
                  "country,failure_reason,event_type\n")
        text = header + ("2026-12-04 07:59,alice,success,"
                         "203.0.113.10,Mozilla/5.0,US,,login\n")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "admin-outside-hours"), [])



class TestEmptyUserAgent(unittest.TestCase):
    def test_blank_user_agent_on_success_warns(self):
        text = HEADER + row(agent="") + row(user="bob")
        _, findings = audit_text(text)
        flagged = findings_by_rule(findings, "empty-user-agent")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(len(findings), 1)

    def test_blank_user_agent_on_failure_not_flagged(self):
        text = HEADER + row(result="failure", agent="",
                            reason="incorrect password")
        _, findings = audit_text(text)
        self.assertEqual(findings_by_rule(findings, "empty-user-agent"), [])

    def test_missing_user_agent_column_skips_check(self):
        header = ("timestamp,username,result,ip,country,role,"
                  "failure_reason,event_type\n")
        text = (header + "2026-12-04 09:00,alice,success,"
                "203.0.113.10,US,subscriber,,login\n")
        _, findings = audit_text(text)
        self.assertEqual(findings_by_rule(findings, "empty-user-agent"), [])

class TestNewIpLogin(unittest.TestCase):
    """New IP logins need a baseline of earlier events."""

    def test_first_event_for_a_user_never_flags(self):
        text = HEADER + row(ts="2026-12-04 09:00")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])

    def test_repeat_login_from_the_same_ip_does_not_flag(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 10:00")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])

    def test_new_ip_after_a_baseline_flags(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 11:00", ip="198.51.100.7")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings, "new-ip-login")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertIn("198.51.100.7", flagged[0].message)

    def test_second_login_from_the_new_ip_does_not_flag(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 11:00", ip="198.51.100.7") \
            + row(ts="2026-12-04 12:00", ip="198.51.100.7")
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings, "new-ip-login")
        self.assertEqual(len(flagged), 1)

    def test_a_failure_establishes_the_baseline(self):
        text = HEADER \
            + row(ts="2026-12-04 08:00", result="failure",
                  ip="198.51.100.7", reason="incorrect password") \
            + row(ts="2026-12-04 09:00", ip="198.51.100.7")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])

    def test_a_failure_from_a_new_ip_does_not_flag(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 09:05", result="failure",
                  ip="198.51.100.7", reason="incorrect password")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])

    def test_baseline_is_per_user(self):
        text = HEADER + row(ts="2026-12-04 09:00", user="alice") \
            + row(ts="2026-12-04 09:05", user="bob",
                  ip="203.0.113.10")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])

    def test_blank_ip_success_does_not_flag(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 11:00", ip="")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "new-ip-login"), [])


class TestLockoutAftermath(unittest.TestCase):
    """Lockout aftermath counts failures after a lockout."""

    def test_three_failures_after_lockout_flags(self):
        text = HEADER \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 18:05", "2026-12-04 18:10",
                        "2026-12-04 18:15"])
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings, "lockout-aftermath")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "error")
        self.assertEqual(flagged[0].subject, "103.21.5.9")
        self.assertIn("3 failed logins", flagged[0].message)

    def test_two_failures_after_lockout_passes(self):
        text = HEADER \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 18:05", "2026-12-04 18:10"])
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "lockout-aftermath"), [])

    def test_failure_sixty_one_minutes_after_lockout_passes(self):
        text = HEADER \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 18:05", "2026-12-04 18:10",
                        "2026-12-04 19:01"])
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "lockout-aftermath"), [])

    def test_failure_exactly_sixty_minutes_after_counts(self):
        text = HEADER \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 18:05", "2026-12-04 18:10",
                        "2026-12-04 19:00"])
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings, "lockout-aftermath")
        self.assertEqual(len(flagged), 1)

    def test_failures_before_the_lockout_do_not_count(self):
        text = HEADER \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 17:50", "2026-12-04 17:55",
                        "2026-12-04 17:58"]) \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts")
        events, findings = audit_text(text)
        self.assertEqual(
            findings_by_rule(findings, "lockout-aftermath"), [])

    def test_one_finding_per_ip_uses_the_worst_lockout(self):
        text = HEADER \
            + row(ts="2026-12-04 18:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 18:05", "2026-12-04 18:10",
                        "2026-12-04 18:15"]) \
            + row(ts="2026-12-04 20:00", user="oscar",
                  result="lockout", ip="103.21.5.9",
                  reason="too many failed attempts") \
            + failures("oscar", "103.21.5.9",
                       ["2026-12-04 20:05", "2026-12-04 20:10",
                        "2026-12-04 20:15", "2026-12-04 20:20"])
        events, findings = audit_text(text)
        flagged = findings_by_rule(findings, "lockout-aftermath")
        self.assertEqual(len(flagged), 1)
        self.assertIn("4 failed logins", flagged[0].message)


class TestOffenderTables(unittest.TestCase):
    """The offender tables rank by errors, then warnings."""

    def test_ranking_and_labels(self):
        text = HEADER \
            + failures("bob", "45.33.22.11",
                       ["2026-12-04 12:%02d" % m
                        for m in range(12)]) \
            + row(ts="2026-12-04 12:35", user="bob",
                  result="success", ip="45.33.22.11",
                  role="editor") \
            + row(ts="2026-12-04 07:59", user="alice",
                  result="success", ip="203.0.113.10",
                  role="administrator") \
            + row(ts="2026-12-04 09:00", user="alice",
                  result="success", ip="203.0.113.10",
                  role="administrator")
        events, findings = audit_text(text)
        summary = wld.summarize(events, findings, 0)
        ip_table = summary["ip_table"]
        self.assertEqual(ip_table[0]["ip"], "45.33.22.11")
        self.assertEqual(ip_table[0]["risk"], "high")
        self.assertEqual(ip_table[0]["failures"], 12)
        self.assertEqual(ip_table[0]["successes"], 1)
        user_table = {item["username"]: item
                      for item in summary["username_table"]}
        self.assertEqual(user_table["bob"]["risk"], "high")
        self.assertEqual(user_table["bob"]["findings"], 1)
        self.assertEqual(user_table["bob"]["errors"], 1)
        self.assertEqual(user_table["alice"]["risk"], "medium")
        self.assertEqual(user_table["alice"]["warnings"], 1)

    def test_clean_rows_are_labelled_clean(self):
        text = HEADER + row(ts="2026-12-04 09:00")
        events, findings = audit_text(text)
        summary = wld.summarize(events, findings, 0)
        self.assertEqual(summary["ip_table"][0]["risk"], "clean")
        self.assertEqual(
            summary["username_table"][0]["risk"], "clean")

    def test_summary_counts(self):
        text = HEADER + row(ts="2026-12-04 09:00") \
            + row(ts="2026-12-04 09:05", user="bob",
                  result="failure", ip="203.0.113.20",
                  reason="incorrect password") \
            + row(ts="2026-12-04 09:10", user="bob",
                  result="lockout", ip="203.0.113.20")
        events, findings = audit_text(text)
        summary = wld.summarize(events, findings, 0)
        self.assertEqual(summary["events"], 3)
        self.assertEqual(summary["successes"], 1)
        self.assertEqual(summary["failures"], 1)
        self.assertEqual(summary["lockouts"], 1)
        self.assertEqual(summary["distinct_ips"], 2)
        self.assertEqual(summary["distinct_usernames"], 2)
        self.assertEqual(summary["future_events"], 0)


class TestSampleFiles(unittest.TestCase):
    """The shipped examples produce their documented counts."""

    def test_sample_file_counts(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06"])
        self.assertEqual(code, 0)
        self.assertIn(
            "Events: 106, findings: 21, errors: 17, warnings: 4",
            out)
        self.assertIn(
            "Successes: 10, failures: 94, lockouts: 2, "
            "distinct IPs: 27, distinct usernames: 20, "
            "future events: 0", out)
        self.assertIn(
            "Brute-force bursts: 2, credential stuffing: 2, "
            "password spraying: 1, success after failures: 2, "
            "unknown usernames: 5, admin outside hours: 3, "
            "new IP logins: 1, lockout aftermath: 1, "
            "bad data: 4", out)

    def test_sample_headline_cases(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06"])
        self.assertIn(
            "IP 45.33.22.11 had 12 failed logins in 60 minutes",
            out)
        self.assertIn(
            "IP 91.198.5.20 tried 6 distinct usernames", out)
        self.assertIn(
            "username erin was tried from 5 distinct IPs", out)
        self.assertIn(
            "username bob logged in successfully at 2026-12-04 "
            "12:35 after 12 failed logins", out)
        self.assertIn(
            "IP 103.21.5.9 had 4 failed logins in the 60 "
            "minutes after a lockout", out)

    def test_sample_boundary_rows_pass(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06"])
        self.assertNotIn(
            "brute-force-burst] 45.33.22.13", out)
        self.assertNotIn(
            "brute-force-burst] 45.33.22.14", out)
        self.assertNotIn("password-spraying] frank", out)
        self.assertNotIn("success-after-failures] grace", out)
        self.assertNotIn(
            "credential-stuffing] 91.198.5.22", out)
        self.assertNotIn(
            "lockout-aftermath] 103.21.5.10", out)
        self.assertNotIn(
            "at 08:00, outside business hours", out)

    def test_sample_boundary_rows_fail(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06"])
        self.assertIn(
            "brute-force-burst] 45.33.22.12", out)
        self.assertIn(
            "credential-stuffing] 91.198.5.21", out)
        self.assertIn("success-after-failures] heidi", out)
        self.assertIn(
            "at 07:59, outside business hours", out)
        self.assertIn(
            "at 18:00, outside business hours", out)
        self.assertIn("on a Saturday", out)

    def test_sample_check_exits_one(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06",
                             "--check"])
        self.assertEqual(code, 1)

    def test_sample_users_file_counts(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06",
                             "--users-file", USERS_PATH])
        self.assertEqual(code, 0)
        self.assertIn(
            "Events: 106, findings: 27, errors: 23, warnings: 4",
            out)
        self.assertIn("unknown usernames: 11", out)

    def test_sample_burst_count_13(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06",
                             "--burst-count", "13"])
        self.assertIn(
            "Events: 106, findings: 19, errors: 15, warnings: 4",
            out)
        self.assertIn("Brute-force bursts: 0", out)

    def test_clean_file_passes(self):
        code, out = run_cli([CLEAN_PATH, "--as-of", "2026-12-06"])
        self.assertEqual(code, 0)
        self.assertIn(
            "Events: 4, findings: 0, errors: 0, warnings: 0", out)
        self.assertIn("All logins clean.", out)

    def test_clean_file_passes_at_default_now(self):
        code, out = run_cli([CLEAN_PATH])
        self.assertIn(
            "Events: 4, findings: 0, errors: 0, warnings: 0", out)

    def test_warnings_only_file(self):
        code, out = run_cli([WARNINGS_PATH, "--as-of", "2026-12-06",
                             "--check"])
        self.assertEqual(code, 0)
        self.assertIn(
            "Events: 3, findings: 2, errors: 0, warnings: 2", out)
        code, out = run_cli([WARNINGS_PATH, "--as-of", "2026-12-06",
                             "--check", "--strict"])
        self.assertEqual(code, 1)


class TestCli(unittest.TestCase):
    """CLI flags, exit codes, JSON, stdin, and file output."""

    def test_check_passes_on_clean(self):
        code, out = run_cli([CLEAN_PATH, "--as-of", "2026-12-06",
                             "--check"])
        self.assertEqual(code, 0)

    def test_strict_fails_on_warnings(self):
        code, out = run_cli([WARNINGS_PATH, "--as-of", "2026-12-06",
                             "--check", "--strict"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out = run_cli([SAMPLE_PATH, "--as-of", "2026-12-06",
                             "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["events"], 106)
        self.assertEqual(report["distinct_ips"], 27)
        self.assertEqual(len(report["ip_table"]), 27)
        self.assertEqual(len(report["username_table"]), 20)
        self.assertEqual(report["findings"][0]["rule"],
                         "malformed-row")
        self.assertEqual(report["ip_table"][0]["ip"],
                         "103.21.5.9")
        self.assertEqual(report["ip_table"][0]["findings"], 1)

    def test_out_writes_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "report.txt")
            code, out = run_cli([CLEAN_PATH, "--as-of", "2026-12-06",
                                 "--out", path])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            with open(path, encoding="utf-8") as handle:
                self.assertIn("All logins clean.", handle.read())

    def test_stdin_input(self):
        with open(SAMPLE_PATH, encoding="utf-8") as handle:
            text = handle.read()
        buffer = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(text)):
            with redirect_stdout(buffer):
                code = wld.main(["-", "--as-of", "2026-12-06"])
        self.assertEqual(code, 0)
        self.assertIn("Events: 106, findings: 21",
                      buffer.getvalue())

    def test_missing_file_exits_two(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = wld.main(["no-such-file.csv"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", buffer.getvalue())

    def test_missing_users_file_exits_two(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = wld.main([CLEAN_PATH, "--as-of", "2026-12-06",
                             "--users-file", "no-such-users.txt"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", buffer.getvalue())

    def test_bad_as_of_exits_two(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = wld.main([CLEAN_PATH, "--as-of", "yesterday"])
        self.assertEqual(code, 2)
        self.assertIn("not a readable date", buffer.getvalue())

    def test_bad_business_hours_exits_two(self):
        with self.assertRaises(SystemExit) as caught:
            wld.main([CLEAN_PATH, "--business-hours", "8-18"])
        self.assertEqual(caught.exception.code, 2)

    def test_zero_burst_count_exits_two(self):
        with self.assertRaises(SystemExit) as caught:
            wld.main([CLEAN_PATH, "--burst-count", "0"])
        self.assertEqual(caught.exception.code, 2)

    def test_empty_input_exits_two(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".csv", delete=False) as handle:
            handle.write("")
            path = handle.name
        try:
            buffer = io.StringIO()
            with redirect_stderr(buffer):
                code = wld.main([path])
            self.assertEqual(code, 2)
            self.assertIn("empty", buffer.getvalue())
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
