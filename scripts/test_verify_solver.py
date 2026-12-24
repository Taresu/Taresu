#!/usr/bin/env python3
"""Unit tests for the hardened CTF Hall of Solvers verifier."""

import hashlib
import unittest
from datetime import datetime, timezone

import verify_solver


# Tests use their own synthetic flag and digest. They must never read the real one:
# a test that locates the README blob would hand any agent reading this repo both the
# location and the encoding of the answer.
VALID_FLAG = "FLAG{unit_test_fixture}"
TEST_FLAG_SHA256 = hashlib.sha256(VALID_FLAG.encode("utf-8")).hexdigest()

SAMPLE_README = """# Profile

<details>
<summary><code>$ veripkg --inspect --hidden</code></summary>

<!-- CTF-SOLVERS:START -->
**Verified solvers (0):** _none yet — be the first._
<!-- CTF-SOLVERS:END -->

</details>
"""


class VerifySolverTests(unittest.TestCase):
    def test_valid_flag_with_surrounding_text(self) -> None:
        body = f"  hello\n{VALID_FLAG}\nthanks!  "
        self.assertTrue(
            verify_solver.extract_and_verify_flag(body, TEST_FLAG_SHA256)
        )

    def test_wrong_empty_or_oversized_flag_rejected(self) -> None:
        self.assertFalse(verify_solver.extract_and_verify_flag("", TEST_FLAG_SHA256))
        self.assertFalse(
            verify_solver.extract_and_verify_flag("FLAG{wrong_flag}", TEST_FLAG_SHA256)
        )
        padded = ("x" * 5000) + VALID_FLAG
        self.assertFalse(
            verify_solver.extract_and_verify_flag(padded, TEST_FLAG_SHA256)
        )

    def test_validate_username_allowlist(self) -> None:
        self.assertEqual(verify_solver.validate_username("Taresu", "User"), "Taresu")
        self.assertEqual(verify_solver.validate_username("a", "User"), "a")
        self.assertEqual(verify_solver.validate_username("a" * 39, "User"), "a" * 39)

        bad_cases = [
            ("", "User"),
            ("dependabot[bot]", "User"),
            ("Taresu", "Bot"),
            ("foo](https://evil.test)", "User"),
            ("bad name", "User"),
            ("line1\nline2", "User"),
            ("foo--bar", "User"),
            ("-leading", "User"),
            ("trailing-", "User"),
            ("a" * 40, "User"),
        ]
        for handle, actor in bad_cases:
            with self.subTest(handle=handle, actor=actor):
                self.assertIsNone(verify_solver.validate_username(handle, actor))

    def test_update_readme_adds_and_deduplicates_case_insensitively(self) -> None:
        updated, status = verify_solver.update_readme_text(
            SAMPLE_README, "Alice-01", since="2026-01-02"
        )
        self.assertEqual(status, "added")
        self.assertIn("**Verified solvers (1):** [@Alice-01](https://github.com/Alice-01)", updated)
        self.assertIn("<sub>(2026-01-02)</sub>", updated)

        updated2, status2 = verify_solver.update_readme_text(
            updated, "Bob", since="2026-01-03"
        )
        self.assertEqual(status2, "added")
        self.assertIn(
            "[@Alice-01](https://github.com/Alice-01) <sub>(2026-01-02)</sub> · "
            "[@Bob](https://github.com/Bob) <sub>(2026-01-03)</sub>",
            updated2,
        )

        unchanged, status3 = verify_solver.update_readme_text(updated2, "alice-01")
        self.assertEqual(status3, "already_recorded")
        self.assertEqual(unchanged, updated2)

    def test_solvers_carry_dates_through_the_hidden_roster(self) -> None:
        text, _ = verify_solver.update_readme_text(SAMPLE_README, "Alice", since="2026-01-02")
        text, _ = verify_solver.update_readme_text(text, "Bob", since="2026-02-03")
        self.assertIn("<!-- solvers:Alice@2026-01-02,Bob@2026-02-03 -->", text)

        # Re-parsing the rendered block must recover both handles and their dates.
        block = text.split(verify_solver.START_MARKER)[1].split(verify_solver.END_MARKER)[0]
        parsed = verify_solver.parse_existing_solvers(block)
        self.assertEqual([(s.handle, s.since) for s in parsed], [
            ("Alice", "2026-01-02"),
            ("Bob", "2026-02-03"),
        ])

    def test_legacy_undated_roster_still_parses(self) -> None:
        block = "<!-- solvers:Alice,Bob -->\n**Verified solvers (2):** …"
        parsed = verify_solver.parse_existing_solvers(block)
        self.assertEqual([s.handle for s in parsed], ["Alice", "Bob"])
        self.assertEqual([s.since for s in parsed], ["", ""])

    def test_max_displayed_solvers_cap(self) -> None:
        text = SAMPLE_README
        for i in range(35):
            text, status = verify_solver.update_readme_text(
                text, f"user{i}", since="2026-01-02"
            )
            self.assertEqual(status, "added")
        self.assertIn("**Verified solvers (35):**", text)
        self.assertIn("[@user29](https://github.com/user29) <sub>(2026-01-02)</sub> · …", text)
        self.assertNotIn("[@user30]", text)
        # The hidden roster must still carry every solver, dates included.
        self.assertIn("user34@2026-01-02", text)

    def test_missing_markers_raises(self) -> None:
        with self.assertRaises(ValueError):
            verify_solver.update_readme_text("# No markers here", "Taresu")

    def test_account_age_gate(self) -> None:
        now = datetime(2026, 6, 1, tzinfo=timezone.utc)
        old = datetime(2026, 1, 1, tzinfo=timezone.utc)
        fresh = datetime(2026, 5, 30, tzinfo=timezone.utc)
        self.assertTrue(verify_solver.is_account_old_enough(old, now))
        self.assertFalse(verify_solver.is_account_old_enough(fresh, now))
        # Exactly 7 days old is eligible; a missing date fails closed.
        self.assertTrue(
            verify_solver.is_account_old_enough(
                datetime(2026, 5, 25, tzinfo=timezone.utc), now
            )
        )
        self.assertFalse(verify_solver.is_account_old_enough(None, now))

    def test_parse_github_timestamp(self) -> None:
        self.assertEqual(
            verify_solver.parse_github_timestamp("2024-01-02T03:04:05Z"),
            datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        )
        self.assertIsNone(verify_solver.parse_github_timestamp(""))
        self.assertIsNone(verify_solver.parse_github_timestamp("not a date"))

    def test_close_payload_redacts_flag_body(self) -> None:
        payload = verify_solver.build_close_payload("completed")
        self.assertEqual(payload["state"], "closed")
        self.assertEqual(payload["state_reason"], "completed")
        self.assertEqual(payload["body"], verify_solver.REDACTED_BODY)
        # The redacted body must not carry any part of the real flag.
        self.assertNotIn("FLAG{", str(payload["body"]))
        self.assertNotIn(VALID_FLAG, str(payload["body"]))


if __name__ == "__main__":
    unittest.main()
