"""Unit tests for scripts/check_workflows.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import contextlib
import importlib.util
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_workflows as cw  # noqa: E402

SHA = "11d5960a326750d5838078e36cf38b85af677262"

# A workflow that keeps every rule; each test below breaks one.
GOOD = f"""\
name: CI

on:
  pull_request:
  push:
    branches: [main]

permissions: {{}}

jobs:
  test:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA} # v4
        with:
          persist-credentials: false
      - name: Install a tool
        env:
          TOOL_SHA256: "{'ab' * 32}"
        run: |
          curl -fsSLo "$RUNNER_TEMP/t.tgz" "https://example.org/t.tgz"
          echo "$TOOL_SHA256  $RUNNER_TEMP/t.tgz" | sha256sum -c -
      - uses: ./.github/actions/local
"""

RELEASE = f"""\
on:
  push:
    tags: ["v*"]
permissions: {{}}
jobs:
  sign:
    permissions:
      contents: read
      id-token: write
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
"""

PAGES = f"""\
on:
  push:
    branches: [main]
permissions: {{}}
jobs:
  deploy:
    permissions:
      pages: write
      id-token: write
    runs-on: ubuntu-24.04
    steps:
      - id: deployment
        uses: actions/deploy-pages@{SHA} # v4
"""


NIGHTLY = f"""\
on:
  schedule:
    - cron: "41 19 * * *"
  workflow_dispatch:
permissions: {{}}
jobs:
  publish:
    if: github.ref == 'refs/heads/main' && vars.NL_NIGHTLY == 'on'
    permissions:
      contents: write
      id-token: write
    uses: ./.github/workflows/release-publish.yml
"""

CALLED = RELEASE.replace('  push:\n    tags: ["v*"]\n', "  workflow_call:\n")


def problems(text: str) -> list[str]:
    return cw.check(cw.load(text, "t.yml"), "t.yml")


class Rules(unittest.TestCase):
    def test_a_good_workflow_passes(self):
        self.assertEqual(problems(GOOD), [])
        self.assertEqual(problems(RELEASE), [])
        self.assertEqual(problems(PAGES), [])
        self.assertEqual(problems(NIGHTLY), [])
        self.assertEqual(problems(CALLED), [])

    def assertOneProblem(self, text: str, words: str):
        found = problems(text)
        self.assertEqual(len(found), 1, found)
        self.assertIn(words, found[0])

    def test_an_action_pinned_by_tag_fails(self):
        self.assertOneProblem(GOOD.replace(f"actions/checkout@{SHA}", "actions/checkout@v4"), "not pinned")
        self.assertOneProblem(GOOD.replace(f"actions/checkout@{SHA}", f"actions/checkout@{SHA[:7]}"), "not pinned")

    def test_docker_images_and_reusable_workflows_must_be_pinned(self):
        step = "      - uses: docker://alpine:3.20\n"
        self.assertOneProblem(GOOD + step, "docker://alpine:3.20 is not pinned")
        self.assertEqual(problems(GOOD + f"      - uses: docker://alpine@sha256:{'0' * 64}\n"), [])
        reusable = "  call:\n    uses: org/repo/.github/workflows/w.yml@main\n"
        self.assertOneProblem(GOOD + reusable, "reusable workflow")
        self.assertEqual(problems(GOOD + f"  call:\n    uses: org/repo/.github/workflows/w.yml@{SHA}\n"), [])

    def test_pull_request_target_fails_in_any_form(self):
        self.assertOneProblem(GOOD.replace("  pull_request:\n", "  pull_request_target:\n"), "pull_request_target")
        self.assertOneProblem(GOOD.replace("on:\n  pull_request:\n  push:\n    branches: [main]\n",
                                           "on: [push, pull_request_target]\n"), "pull_request_target")
        self.assertOneProblem(GOOD.replace("on:\n  pull_request:\n  push:\n    branches: [main]\n",
                                           "on: pull_request_target\n"), "pull_request_target")

    def test_top_level_permissions_must_be_empty(self):
        self.assertOneProblem(GOOD.replace("permissions: {}\n", "permissions:\n  contents: read\n"), "top-level")
        self.assertOneProblem(GOOD.replace("permissions: {}\n", ""), "top-level")
        self.assertOneProblem(GOOD.replace("permissions: {}\n", "permissions: write-all\n"), "top-level")

    def test_checkout_must_drop_its_credentials(self):
        self.assertOneProblem(GOOD.replace("persist-credentials: false", "persist-credentials: true"),
                              "persist-credentials")
        self.assertOneProblem(GOOD.replace("        with:\n          persist-credentials: false\n", ""),
                              "persist-credentials")

    def test_a_nightly_publishes_only_from_main_and_switched_on(self):
        guard = "    if: github.ref == 'refs/heads/main' && vars.NL_NIGHTLY == 'on'\n"
        self.assertIn(guard, NIGHTLY)
        for other in ("", "    if: vars.NL_NIGHTLY == 'on'\n", "    if: github.ref == 'refs/heads/main'\n",
                      guard.replace("&&", "||"), guard.replace("== 'on'", "!= 'off'")):
            with self.subTest(other=other):
                self.assertOneProblem(NIGHTLY.replace(guard, other), "can sign or publish")
        self.assertOneProblem(NIGHTLY.replace("  workflow_dispatch:\n", "  pull_request:\n"), "can sign or publish")
        self.assertOneProblem(NIGHTLY.replace('  schedule:\n    - cron: "41 19 * * *"\n', ""), "can sign or publish")

    def test_a_called_workflow_that_something_else_starts_too_fails(self):
        self.assertOneProblem(CALLED.replace("  workflow_call:\n", "  workflow_call:\n  workflow_dispatch:\n"),
                              "can sign or publish")

    def test_a_signing_job_reachable_from_a_branch_fails(self):
        for on in ("on:\n  push:\n    branches: [main]\n",
                   'on:\n  push:\n    tags: ["v*"]\n  workflow_dispatch:\n',
                   'on:\n  push:\n    tags: ["v*"]\n    branches: [main]\n',
                   'on:\n  push:\n    tags: ["*"]\n'):
            with self.subTest(on=on):
                self.assertOneProblem(RELEASE.replace('on:\n  push:\n    tags: ["v*"]\n', on), "can sign or publish")
        for scope in ("attestations", "packages"):
            text = GOOD.replace("      contents: read\n", f"      contents: read\n      {scope}: write\n")
            self.assertOneProblem(text, "can sign or publish")
        self.assertOneProblem(GOOD.replace("    permissions:\n      contents: read\n", "    permissions: write-all\n"),
                              "can sign or publish")

    def test_the_pages_exception_is_narrow(self):
        extra = f"      - uses: actions/checkout@{SHA}\n        with:\n          persist-credentials: false\n"
        self.assertOneProblem(PAGES + extra, "can sign or publish")
        self.assertOneProblem(PAGES.replace("      id-token: write\n", "      id-token: write\n      contents: write\n"),
                              "can sign or publish")

    def test_a_release_job_that_restores_a_cache_fails(self):
        self.assertOneProblem(RELEASE + f"      - uses: actions/cache@{SHA}\n        with:\n          path: x\n          key: k\n",
                              "restores a cache")
        self.assertOneProblem(RELEASE + f"      - uses: actions/setup-go@{SHA}\n        with:\n          cache: true\n",
                              "restores a cache")
        # Outside a release job a cache is the job's own business.
        self.assertEqual(problems(GOOD + f"      - uses: actions/cache@{SHA}\n        with:\n          path: x\n"), [])

    def test_an_unhashed_download_fails(self):
        self.assertOneProblem(GOOD.replace('          echo "$TOOL_SHA256  $RUNNER_TEMP/t.tgz" | sha256sum -c -\n', ""),
                              "no sha256sum -c")
        self.assertOneProblem(GOOD + "      - run: wget -q https://example.org/x\n", "no sha256sum -c")
        self.assertOneProblem(GOOD + "      - run: curl -fsSL https://example.org/install.sh | bash\n", "piped")
        self.assertOneProblem(GOOD + "      - run: curl -fsSL https://example.org/i.sh | sudo sh -s -- -y\n", "piped")

    def test_job_containers_and_services_must_be_pinned_by_digest(self):
        digest = f"debian@sha256:{'0' * 64}"
        runs_on = "    runs-on: ubuntu-24.04\n"
        forms = ("    container: {}\n", "    container:\n      image: {}\n",
                 "    services:\n      db:\n        image: {}\n")
        for form in forms:
            for image in ("debian:trixie", "debian", "debian@sha256:abc", "${{ matrix.image }}"):
                with self.subTest(form=form, image=image):
                    self.assertOneProblem(GOOD.replace(runs_on, runs_on + form.format(image)), "not pinned by sha256")
            with self.subTest(form=form, image=digest):
                self.assertEqual(problems(GOOD.replace(runs_on, runs_on + form.format(digest))), [])

    def test_a_floating_runner_label_fails(self):
        for label in ("ubuntu-latest", "ubuntu-latest-arm", "macos-latest", "windows-latest", "ubuntu-slim",
                      "self-hosted", "${{ matrix.os }}", "[ubuntu-24.04]", "{group: big}"):
            with self.subTest(label=label):
                self.assertOneProblem(GOOD.replace("ubuntu-24.04", label), "not a runner label with a version")
        self.assertOneProblem(GOOD.replace("    runs-on: ubuntu-24.04\n", ""), "runs-on None")
        for label in ("ubuntu-24.04", "ubuntu-24.04-arm", "macos-15-intel", "windows-2025"):
            with self.subTest(label=label):
                self.assertEqual(problems(GOOD.replace("ubuntu-24.04", label)), [])

    def test_the_repositorys_own_workflows_pass(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cw.main([]), 0, out.getvalue())


class Reader(unittest.TestCase):
    def test_it_reads_what_workflows_use(self):
        text = """\
a: 1
b: 'it''s'
c: "x\\ty"
d: [x, 'y, z', [1, 2]]
e: {}
f: { k: v, n: [] }
g: |
  line one

  line two # not a comment
h: >-
  folded
  text
i: plain that goes
  on over lines
j:
- one
- k: v
  l: w
m: ${{ github.ref }} # a comment
n: |
  cat <<-EOF
  \tindented by a tab
  EOF
"""
        self.assertEqual(cw.load(text), {
            "a": 1, "b": "it's", "c": "x\ty", "d": ["x", "y, z", [1, 2]], "e": {}, "f": {"k": "v", "n": []},
            "g": "line one\n\nline two # not a comment\n", "h": "folded text", "i": "plain that goes on over lines",
            "j": ["one", {"k": "v", "l": "w"}], "m": "${{ github.ref }}",
            "n": "cat <<-EOF\n\tindented by a tab\nEOF\n",
        })

    def test_it_refuses_what_it_does_not_read(self):
        for text in ("a: &x 1\nb: *x\n", "a: !!str 1\n", "---\na: 1\n", "a: 1\na: 2\n", "a:\n\tb: 1\n",
                     "a: 'open\n", "a: [x, y\n", "a: 1\n  b: 2\n", "a: |9\n  x\n"):
            with self.subTest(text=text), self.assertRaises(cw.YamlError):
                cw.load(text)

    def test_ci_ok_waits_for_every_job(self):
        job = "\n  {}:\n    runs-on: ubuntu-24.04\n"
        gate = job.format("ci-ok") + "    needs: [{}]\n"
        first = next(iter(cw.load(GOOD)["jobs"]))
        both = GOOD + job.format("other") + job.format("sizes")
        self.assertEqual(cw.check(cw.load(both + gate.format(f"{first}, other")), "w"), [])
        self.assertEqual(cw.check(cw.load(both + gate.format(first)), "w"), ["w: ci-ok does not wait for job other"])

    def test_a_workflow_it_cannot_read_fails(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "w.yml"
            f.write_text("on: &x push\npermissions: {}\n")
            out = subprocess.run([sys.executable, str(SCRIPTS / "check_workflows.py"), str(f)],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 1)
            self.assertIn("cannot read", out.stdout)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML not installed")
    def test_it_reads_the_repositorys_workflows_as_pyyaml_does(self):
        import yaml
        for f in sorted(cw.WORKFLOWS.glob("*.yml")):
            with self.subTest(f=f.name):
                ref = yaml.safe_load(f.read_text())
                # YAML 1.1 reads the key `on` as true; workflows mean the word.
                if True in ref:
                    ref["on"] = ref.pop(True)
                self.assertEqual(cw.load(f.read_text()), ref)


if __name__ == "__main__":
    unittest.main()
