#!/usr/bin/env python3
"""Unit tests for the hardened CTF Hall of Solvers verifier."""

import base64
import hashlib
import re
import unittest
from pathlib import Path

import verify_solver


def _load_flag_from_readme() -> str:
    """Pull the Base64 blob out of README.md so no second copy of the flag lives here."""
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    blob = re.search(r"RkxBR3[A-Za-z0-9+/=]*", readme)
    if blob is None:
        raise RuntimeError("No Base64 flag blob found in README.md")
    return base64.b64decode(blob.group(0)).decode("utf-8")


VALID_FLAG = _load_flag_from_readme()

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
        self.assertTrue(verify_solver.extract_and_verify_flag(body))

    def test_wrong_empty_or_oversized_flag_rejected(self) -> None:
        self.assertFalse(verify_solver.extract_and_verify_flag(""))
        self.assertFalse(verify_solver.extract_and_verify_flag("FLAG{wrong_flag}"))
        padded = ("x" * 5000) + VALID_FLAG
        self.assertFalse(verify_solver.extract_and_verify_flag(padded))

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
        updated, status = verify_solver.update_readme_text(SAMPLE_README, "Alice-01")
        self.assertEqual(status, "added")
        self.assertIn("**Verified solvers (1):** [@Alice-01](https://github.com/Alice-01)", updated)

        updated2, status2 = verify_solver.update_readme_text(updated, "Bob")
        self.assertEqual(status2, "added")
        self.assertIn(
            "**Verified solvers (2):** [@Alice-01](https://github.com/Alice-01) · [@Bob](https://github.com/Bob)",
            updated2,
        )

        unchanged, status3 = verify_solver.update_readme_text(updated2, "alice-01")
        self.assertEqual(status3, "already_recorded")
        self.assertEqual(unchanged, updated2)

    def test_max_displayed_solvers_cap(self) -> None:
        text = SAMPLE_README
        for i in range(35):
            text, status = verify_solver.update_readme_text(text, f"user{i}")
            self.assertEqual(status, "added")
        self.assertIn("**Verified solvers (35):**", text)
        self.assertIn("[@user29](https://github.com/user29) · …", text)
        self.assertNotIn("[@user30]", text)

    def test_missing_markers_raises(self) -> None:
        with self.assertRaises(ValueError):
            verify_solver.update_readme_text("# No markers here", "Taresu")

    def test_readme_flag_matches_expected_digest(self) -> None:
        """The README blob and EXPECTED_FLAG_SHA256 must never drift apart."""
        digest = hashlib.sha256(VALID_FLAG.encode("utf-8")).hexdigest()
        self.assertEqual(digest, verify_solver.EXPECTED_FLAG_SHA256)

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
