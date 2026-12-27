"""The first-VM guide runs only what the end-to-end test runs.

docs/guides/first-vm.md walks from a fresh cluster to a running Debian VM
with fx. Every `fx` line in its code blocks has to be a command that
tools/fx/tests/cluster.rs runs against a broker (scripts/fx_e2e.py), in the
order the test runs them, so the guide can't show a command or a flag the
test doesn't. Two differences are allowed:

- Names. The test's names begin `e2e-` (images `e2e/`), the ones its
  operator holds grants on; the guide's begin `lab-` (`lab/`), also inside
  a path such as `/net/lab-net/leases`.
- Placeholders. Where the test fills in a value it only knows while it runs
  (`{alice}`, `{cp}`, `{file}`, `--if {then}`), the guide may write anything,
  such as `<principal>` or a file name.

A `FX_*=...` setting in front of a line, and a `> file` after it, are the
shell's and are left out. The test adds `--json` to each line itself.
"""
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guides" / "first-vm.md"
TEST = REPO / "tools" / "fx" / "tests" / "cluster.rs"

# The first word of a literal that is an fx command line in the test.
COMMANDS = ("network", "volume", "vm", "ls", "cat", "grant", "revoke", "image", "why", "at")


def rust_strings(src: str) -> list[str]:
    """Every ordinary string literal in Rust source, in order, with escapes
    and line continuations read. Comments, char literals and lifetimes are
    skipped; raw strings are read as written."""
    out, i, n = [], 0, len(src)
    escapes = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif c == "r" and re.match(r'r(#*)"', src[i:]) and not (i and (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = re.match(r'r(#*)"', src[i:]).group(1)
            start = i + len(hashes) + 2
            end = src.index('"' + hashes, start)
            out.append(src[start:end])
            i = end + 1 + len(hashes)
        elif c == "'":
            m = re.match(r"'(\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'])'", src[i:])
            i += m.end() if m else 1  # else a lifetime
        elif c == '"':
            i += 1
            buf = []
            while src[i] != '"':
                if src[i] == "\\":
                    nxt = src[i + 1]
                    if nxt == "\n":
                        i += 2
                        while i < n and src[i] in " \t\n\r":
                            i += 1
                        continue
                    if nxt == "u":
                        m = re.match(r"u\{([0-9a-fA-F]+)\}", src[i + 1:])
                        buf.append(chr(int(m.group(1), 16)))
                        i += 1 + m.end()
                        continue
                    if nxt == "x":
                        buf.append(chr(int(src[i + 2:i + 4], 16)))
                        i += 4
                        continue
                    buf.append(escapes[nxt])
                    i += 2
                else:
                    buf.append(src[i])
                    i += 1
            out.append("".join(buf))
            i += 1
        else:
            i += 1
    return out


def test_lines(src: str) -> list[str]:
    """The fx command lines the test runs, as written there (with `{...}` for
    what format! fills in), in the order they appear."""
    lines = []
    for s in rust_strings(src):
        s = " ".join(s.split())
        if s.split(" ", 1)[0] in COMMANDS and " " in s:
            lines.append(s)
    return lines


def guide_lines(md: str) -> list[tuple[int, str]]:
    """Each `fx` line in the guide's code blocks, with its line number. Prose
    may name a command; a block is what a reader copies."""
    found, fenced = [], False
    for no, line in enumerate(md.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            continue
        words = stripped.split()
        while words and re.fullmatch(r"[A-Z_][A-Z0-9_]*=\S*", words[0]):
            words.pop(0)
        if words[:1] == ["fx"]:
            found.append((no, " ".join(words)))
    return found


def as_test_writes_it(guide_line: str) -> str:
    """A guide line as the test would write it: no `fx`, no redirect, the
    test's names, and each placeholder as `{}`."""
    line = guide_line.split(" ", 1)[1]
    line = re.sub(r"\s*>\s*\S+$", "", line)
    line = re.sub(r"<[^<>]*>", "{}", line)
    line = re.sub(r"(?<![A-Za-z0-9_-])lab(?=[-/])", "e2e", line)
    return " ".join(line.split())


def matches(template: str, line: str) -> bool:
    """Whether `line` is `template` with each `{...}` filled in."""
    parts = re.split(r"\{[a-z_][a-z0-9_]*\}", template)
    pattern = ".+?".join(re.escape(p) for p in parts)
    return re.fullmatch(pattern, line) is not None


def check(guide: list[tuple[int, str]], tested: list[str]) -> list[str]:
    """What is wrong with the guide's lines against the test's: a line the
    test never runs, or one it runs only before the guide's line above it.
    Consecutive guide lines may match one test line, which a loop runs."""
    problems, at = [], 0
    for no, line in guide:
        want = as_test_writes_it(line)
        later = [i for i in range(at, len(tested)) if matches(tested[i], want)]
        if later:
            # Not past it: one line in the test may run several times, in a loop.
            at = later[0]
        elif any(matches(t, want) for t in tested):
            problems.append(f"line {no}: `{line}` is run by the test, but before the line above it")
        else:
            problems.append(f"line {no}: `{line}` is not a command the test runs (as `{want}`)")
    return problems


class Extraction(unittest.TestCase):
    def test_strings_with_continuations_comments_and_chars(self):
        src = (
            'let a = \'"\'; // "not this"\n'
            '/* "nor this" */ fn f<\'a>(x: &\'a str) {}\n'
            'done("vm create x --vcpus 2 \\\n         --network n", "placed");\n'
            'format!("grant {alice} vm.create e2e-.* --yes {cp}");\n'
            'let r = r#"vm "raw""#;\n'
        )
        self.assertEqual(rust_strings(src), [
            "vm create x --vcpus 2 --network n", "placed",
            "grant {alice} vm.create e2e-.* --yes {cp}", 'vm "raw"',
        ])

    def test_guide_lines_in_code_blocks_only(self):
        md = "```sh\nfx vm start lab-vm\nFX_TOKEN_FILE=a.jwt fx ls /vm\necho fx\n```\n```\nfx vm stop x\n```\nfx ls /vol\n"
        self.assertEqual(guide_lines(md), [(2, "fx vm start lab-vm"), (3, "fx ls /vm"), (7, "fx vm stop x")])

    def test_names_placeholders_and_redirects(self):
        self.assertEqual(as_test_writes_it("fx vm describe lab-vm > lab-vm.json"), "vm describe e2e-vm")
        self.assertEqual(as_test_writes_it("fx ls /net/lab-net/leases"), "ls /net/e2e-net/leases")
        self.assertEqual(as_test_writes_it("fx vm create lab-vm --image lab/debian --disk new:1GiB"),
                         "vm create e2e-vm --image e2e/debian --disk new:1GiB")
        self.assertEqual(as_test_writes_it("fx vm create collab-1"), "vm create collab-1")
        self.assertEqual(as_test_writes_it("fx grant <principal> vm.create lab-alice-.* --yes <control plane>"),
                         "grant {} vm.create e2e-alice-.* --yes {}")
        self.assertTrue(matches("grant {alice} vm.create e2e-alice-.* --yes {cp}",
                                "grant {} vm.create e2e-alice-.* --yes {}"))
        self.assertTrue(matches("vm reconfigure e2e-vm -f {file} --if {then}",
                                "vm reconfigure e2e-vm -f lab-vm.json --if {}"))
        self.assertFalse(matches("vm stop e2e-vm --within 30", "vm stop e2e-vm --within 60"))
        self.assertFalse(matches("vm start e2e-vm", "vm start e2e-vm2"))

    def test_order(self):
        tested = ["vm create e2e-vm", "vm start e2e-vm", "ls /vm", "vm start e2e-vm"]
        self.assertEqual(check([(1, "fx vm create lab-vm"), (2, "fx ls /vm"), (3, "fx vm start lab-vm")], tested), [])
        self.assertEqual(len(check([(1, "fx ls /vm"), (2, "fx vm create lab-vm")], tested)), 1)
        self.assertEqual(len(check([(1, "fx vm stop lab-vm")], tested)), 1)
        loop = ["vm delete {name} --volumes delete", "ls /vol"]
        self.assertEqual(check([(1, "fx vm delete lab-a --volumes delete"), (2, "fx vm delete lab-b --volumes delete"),
                                (3, "fx ls /vol")], loop), [])


class Guide(unittest.TestCase):
    def test_every_fx_line_is_one_the_e2e_test_runs_in_its_order(self):
        tested = test_lines(TEST.read_text(encoding="utf-8"))
        guide = guide_lines(GUIDE.read_text(encoding="utf-8"))
        # Neither side read as empty, which would pass anything.
        self.assertGreater(len(tested), 30, tested)
        self.assertGreater(len(guide), 15, guide)
        self.assertEqual(check(guide, tested), [], "\nThe guide and tools/fx/tests/cluster.rs differ.")


if __name__ == "__main__":
    unittest.main()
