"""Unit tests for .github/CODEOWNERS (Part of #267).

Verifies that .github/CODEOWNERS:
- parses cleanly with valid GitHub CODEOWNERS syntax and owner handles;
- has no duplicate patterns or stale rules that match zero tracked files;
- covers every security-critical path named in #267 and NineLives's
  security boundaries.

Run from the repository root: python3 -m unittest scripts/tests/test_codeowners.py
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CODEOWNERS = REPO / ".github" / "CODEOWNERS"

# GitHub CODEOWNERS allows @user, @org/team, or an email address.
USER_RE = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
TEAM_RE = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9][A-Za-z0-9._-]*$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_owner(token: str) -> bool:
    return bool(USER_RE.fullmatch(token) or TEAM_RE.fullmatch(token) or EMAIL_RE.fullmatch(token))


def parse_codeowners(text: str) -> list[tuple[int, str, list[str]]]:
    """Parse CODEOWNERS lines into (line_number, pattern, owners).

    Raises ValueError on malformed lines (missing owners, inline comments,
    unsupported escapes, or invalid owner tokens).
    """
    rules: list[tuple[int, str, list[str]]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # GitHub CODEOWNERS does not support unescaped inline '#' comments on rule lines.
        if " #" in stripped or "\t#" in stripped:
            raise ValueError(f"line {lineno}: inline comment not allowed in CODEOWNERS rule: {raw!r}")
        parts = stripped.split()
        if len(parts) < 2:
            raise ValueError(f"line {lineno}: rule must have a pattern and at least one owner: {raw!r}")
        pattern, owners = parts[0], parts[1:]
        if pattern.startswith("!"):
            raise ValueError(f"line {lineno}: negation pattern not supported in CODEOWNERS: {pattern!r}")
        for owner in owners:
            if not valid_owner(owner):
                raise ValueError(f"line {lineno}: invalid CODEOWNERS owner {owner!r}")
        rules.append((lineno, pattern, owners))
    return rules


def _glob_to_regex(segment: str) -> str:
    """Convert a single path pattern (with *, **, ?) to a regex body."""
    out: list[str] = []
    i = 0
    n = len(segment)
    while i < n:
        c = segment[i]
        if c == "*":
            if i + 1 < n and segment[i + 1] == "*":
                if i + 2 < n and segment[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a GitHub CODEOWNERS pattern to a regex matching repo-relative paths."""
    dir_only = pattern.endswith("/")
    body = pattern[:-1] if dir_only else pattern
    anchored = body.startswith("/") or "/" in body
    if body.startswith("/"):
        body = body[1:]
    regex_body = _glob_to_regex(body)
    prefix = "^" if anchored else "(?:^|/)"
    if dir_only:
        return re.compile(f"{prefix}{regex_body}/.+$")
    return re.compile(f"{prefix}{regex_body}(?:/.*)?$")


def owners_for_path(rules: list[tuple[int, str, list[str]]], rel_path: str) -> list[str]:
    """Return the effective owners for rel_path (last matching rule wins)."""
    matched: list[str] = []
    for _, pattern, owners in rules:
        if compile_pattern(pattern).search(rel_path):
            matched = owners
    return matched


def tracked_files() -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
    )
    return [line for line in proc.stdout.splitlines() if line]


class TestCodeowners(unittest.TestCase):
    def test_codeowners_exists_and_parses(self) -> None:
        self.assertTrue(CODEOWNERS.is_file(), f"missing {CODEOWNERS}")
        rules = parse_codeowners(CODEOWNERS.read_text(encoding="utf-8"))
        self.assertGreater(len(rules), 0, "CODEOWNERS must define at least one rule")
        seen: set[str] = set()
        for lineno, pattern, owners in rules:
            self.assertNotIn(pattern, seen, f"line {lineno}: duplicate pattern {pattern!r}")
            seen.add(pattern)
            self.assertTrue(owners, f"line {lineno}: no owners for {pattern!r}")

    def test_every_rule_matches_at_least_one_tracked_file(self) -> None:
        rules = parse_codeowners(CODEOWNERS.read_text(encoding="utf-8"))
        files = tracked_files()
        self.assertGreater(len(files), 0)
        unmatched: list[str] = []
        for lineno, pattern, _ in rules:
            rx = compile_pattern(pattern)
            if not any(rx.search(f) for f in files):
                unmatched.append(f"line {lineno}: {pattern}")
        self.assertEqual(unmatched, [], f"CODEOWNERS rules matching no tracked files: {unmatched}")

    def test_required_security_critical_paths_are_covered(self) -> None:
        rules = parse_codeowners(CODEOWNERS.read_text(encoding="utf-8"))
        files = set(tracked_files())

        # Every concrete tracked security-critical file from #267 and NineLives's
        # security boundaries must exist in git and be covered by CODEOWNERS.
        required_files = [
            # Existing kernel pin protection
            "kernel/VERSION",
            "kernel/keys/fingerprints",
            # PID 1 security-critical paths (#267)
            "init/src/sys.rs",
            "init/src/privilege.rs",
            "init/src/privilege/linux.rs",
            "init/src/launcher.rs",
            "init/src/launcher/linux.rs",
            "init/src/filters.rs",
            "init/src/own_filter.rs",
            "init/src/own_filter/linux.rs",
            "init/src/service_filter.rs",
            "init/src/firewall.rs",
            "init/src/firewall/linux.rs",
            "init/src/firewall/guests.rs",
            "init/src/sandbox.rs",
            "init/src/tpm.rs",
            "init/src/data/tpm_seal.rs",
            "init/src/data/crypt.rs",
            "init/src/data/crypt_linux.rs",
            # Cluster join, trust store updates, and A/B updater
            "join/src/main.rs",
            "join/src/sys.rs",
            "trust/src/main.rs",
            "trust/src/sys.rs",
            "update/src/main.rs",
            "update/src/manifest.rs",
            # System security boundaries
            "system/admission/src/lib.rs",
            "system/web-gateway/src/main.rs",
            "system/credentials-service/src/main.rs",
            # CI, governance, and supply-chain checks
            ".github/workflows/ci.yml",
            ".github/CODEOWNERS",
            ".github/rulesets/main.json",
            "scripts/check_unsafe.py",
            "scripts/check_pins.py",
            "scripts/check_workflows.py",
            "scripts/check_ruleset.py",
        ]
        for path in required_files:
            with self.subTest(path=path):
                self.assertIn(path, files, f"expected tracked file {path!r} not found in repo")
                owners = owners_for_path(rules, path)
                self.assertTrue(owners, f"security-critical path {path!r} has no CODEOWNERS coverage")

    def test_parser_rejects_malformed_rules(self) -> None:
        with self.assertRaises(ValueError):
            parse_codeowners("/init/src/sys.rs\n")
        with self.assertRaises(ValueError):
            parse_codeowners("/init/src/sys.rs not-an-owner\n")
        with self.assertRaises(ValueError):
            parse_codeowners("/init/src/sys.rs @el-bri-ga # inline comment\n")
        with self.assertRaises(ValueError):
            parse_codeowners("!/init/src/sys.rs @el-bri-ga\n")

    def test_matcher_semantics(self) -> None:
        rules = parse_codeowners(
            "\n".join(
                [
                    "/init/src/sys.rs @alice",
                    "/init/src/*filter* @bob",
                    "/join/ @org/security-team",
                ]
            )
        )
        self.assertEqual(owners_for_path(rules, "init/src/sys.rs"), ["@alice"])
        self.assertEqual(owners_for_path(rules, "other/init/src/sys.rs"), [])
        self.assertEqual(owners_for_path(rules, "init/src/own_filter.rs"), ["@bob"])
        self.assertEqual(owners_for_path(rules, "join/src/deep/file.rs"), ["@org/security-team"])
        self.assertEqual(owners_for_path(rules, "join_extra/file.rs"), [])


if __name__ == "__main__":
    unittest.main()
