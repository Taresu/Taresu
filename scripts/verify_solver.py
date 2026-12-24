#!/usr/bin/env python3
"""Verify CTF flag submissions from GitHub Issues and update README Hall of Solvers."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

EXPECTED_FLAG_SHA256 = "f2c7e957dbe2022b95ad9fb3df0eb01459abf6f6ba21a15cca0e77e091c12ef2"

USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
FLAG_RE = re.compile(r"FLAG\{[A-Za-z0-9_]{1,64}\}")
SOLVER_LINK_RE = re.compile(
    r"\[@([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\]\("
    r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\)"
)
HIDDEN_SOLVERS_RE = re.compile(r"<!--\s*solvers:([A-Za-z0-9,-]+)\s*-->")

START_MARKER = "<!-- CTF-SOLVERS:START -->"
END_MARKER = "<!-- CTF-SOLVERS:END -->"
MAX_DISPLAYED_SOLVERS = 30
MAX_BODY_SCAN_CHARS = 4096

MSG_INVALID_ACTOR = (
    "Verification rejected — submissions are restricted to human GitHub user accounts."
)
MSG_INVALID_FLAG = (
    "Verification failed — the submitted payload did not match the expected SHA-256 digest. "
    "Double-check your Base64 decode and try again."
)
MSG_ADDED = (
    "Verified! Your handle has been added to the Hall of Solvers. "
    "Your submission body was redacted to keep the challenge fair for other solvers."
)
MSG_ALREADY = (
    "Verified! Your handle is already in the Hall of Solvers. "
    "Your submission body was redacted to keep the challenge fair for other solvers."
)

# Submissions carry the plaintext flag in a public issue. The body is overwritten on
# close so a solved challenge does not hand the answer to everyone else.
REDACTED_BODY = (
    "_(Submission redacted — the flag is intentionally not kept in a public issue, "
    "so other solvers still have to find it themselves.)_"
)


def validate_username(username: str, actor_type: str = "User") -> str | None:
    """Return username if it is a valid human GitHub handle, else None."""
    if actor_type != "User" or not isinstance(username, str):
        return None
    if "--" in username or not USERNAME_RE.fullmatch(username):
        return None
    return username


def extract_and_verify_flag(
    issue_body: str, expected_sha256: str | None = None
) -> bool:
    """Verify whether any bounded FLAG{...} candidate matches the expected SHA-256."""
    expected = expected_sha256 or EXPECTED_FLAG_SHA256
    bounded = (issue_body or "")[:MAX_BODY_SCAN_CHARS]
    for candidate in FLAG_RE.findall(bounded):
        digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        if hmac.compare_digest(digest, expected):
            return True
    return False


def parse_existing_solvers(block: str) -> list[str]:
    """Extract deduplicated valid usernames from existing Hall of Solvers Markdown."""
    solvers: list[str] = []
    seen: set[str] = set()
    hidden_match = HIDDEN_SOLVERS_RE.search(block)
    if hidden_match:
        for raw_user in hidden_match.group(1).split(","):
            valid = validate_username(raw_user)
            if valid and valid.lower() not in seen:
                seen.add(valid.lower())
                solvers.append(valid)
        if solvers:
            return solvers
    for label_user, url_user in SOLVER_LINK_RE.findall(block):
        if label_user != url_user:
            continue
        valid = validate_username(label_user)
        if valid and valid.lower() not in seen:
            seen.add(valid.lower())
            solvers.append(valid)
    return solvers


def render_solvers_block(solvers: list[str]) -> str:
    """Render the deterministic Hall of Solvers line from validated handles only."""
    total = len(solvers)
    if total == 0:
        return "**Verified solvers (0):** _none yet — be the first._"
    shown = solvers[:MAX_DISPLAYED_SOLVERS]
    links = " · ".join(f"[@{u}](https://github.com/{u})" for u in shown)
    if total > MAX_DISPLAYED_SOLVERS:
        canonical = ",".join(solvers)
        return f"**Verified solvers ({total}):** {links} · …\n<!-- solvers:{canonical} -->"
    return f"**Verified solvers ({total}):** {links}"


def update_readme_text(readme_text: str, username: str) -> tuple[str, str]:
    """Return (updated_readme, status) where status is 'added' or 'already_recorded'."""
    start_idx = readme_text.find(START_MARKER)
    end_idx = readme_text.find(END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError("Missing or malformed CTF-SOLVERS markers in README.md")

    body_start = start_idx + len(START_MARKER)
    current_block = readme_text[body_start:end_idx]
    solvers = parse_existing_solvers(current_block)

    if any(existing.lower() == username.lower() for existing in solvers):
        return readme_text, "already_recorded"

    solvers.append(username)
    rendered = render_solvers_block(solvers)
    updated = f"{readme_text[:body_start]}\n{rendered}\n{readme_text[end_idx:]}"
    return updated, "added"


def _github_api_request(
    method: str, url: str, token: str, payload: dict[str, object]
) -> None:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Taresu-CTF-Verifier",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()


def build_close_payload(state_reason: str) -> dict[str, object]:
    """Build the issue PATCH payload: close it and redact the flag-bearing body."""
    return {"state": "closed", "state_reason": state_reason, "body": REDACTED_BODY}


def close_issue(
    repo: str, issue_number: int, token: str, comment_body: str, state_reason: str
) -> None:
    """Redact the submission body, post a static comment, and close the issue."""
    if not REPO_RE.fullmatch(repo):
        raise ValueError("Invalid repository slug")
    base_url = f"https://api.github.com/repos/{repo}/issues/{issue_number}"
    _github_api_request("POST", f"{base_url}/comments", token, {"body": comment_body})
    _github_api_request(
        "PATCH", base_url, token, build_close_payload(state_reason)
    )


def main() -> int:
    issue_title = os.environ.get("ISSUE_TITLE", "")
    if not issue_title.startswith("[CTF]"):
        return 0

    issue_body = os.environ.get("ISSUE_BODY", "")
    issue_author = os.environ.get("ISSUE_AUTHOR", "")
    actor_type = os.environ.get("ACTOR_TYPE", "User")
    issue_number_raw = os.environ.get("ISSUE_NUMBER", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    readme_path = Path(os.environ.get("README_PATH", "README.md"))
    dry_run = os.environ.get("DRY_RUN", "") == "1"

    def maybe_close(message: str, reason: str) -> None:
        if token and not dry_run and issue_number_raw.isdigit() and repo:
            try:
                close_issue(repo, int(issue_number_raw), token, message, reason)
            except urllib.error.URLError as exc:
                print(f"GitHub API request failed: {exc}", file=sys.stderr)

    username = validate_username(issue_author, actor_type)
    if not username:
        maybe_close(MSG_INVALID_ACTOR, "not_planned")
        print("status=rejected_actor")
        return 0

    if not extract_and_verify_flag(issue_body):
        maybe_close(MSG_INVALID_FLAG, "not_planned")
        print("status=invalid_flag")
        return 0

    original = readme_path.read_text(encoding="utf-8")
    updated, status = update_readme_text(original, username)
    if status == "added" and not dry_run:
        tmp_path = readme_path.with_suffix(".md.tmp")
        tmp_path.write_text(updated, encoding="utf-8")
        os.replace(tmp_path, readme_path)

    maybe_close(MSG_ADDED if status == "added" else MSG_ALREADY, "completed")
    suffix = " (dry_run, README not written)" if dry_run else ""
    print(f"status={status}{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
