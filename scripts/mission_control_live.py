#!/usr/bin/env python3
"""Mission control on a real cluster, while it is broken (#481).

  mission_control_live.py --felixd-src DIR --felixd BIN --wasm DIR
                          --follow BIN --fx BIN --module FILE --library DIR
                          [--app BIN] --out DIR

Brings up felixd's deploy/compose.yaml (three brokers, three felixd nodes)
with docker, on a Linux host, submits work through admission, and follows the
cluster with a token that may only read. Then it checks what the reader says
while the cluster is broken:

  - names bound through the name service show, and one that is unbound goes;
  - an entry of the workload library starts with `fx library start`, which
    uploads its module (`--module`), and then again from the desktop app's
    form, and each says when a reading goes past its limit and when it is back;
  - data that is expected each second and does not come is said, until it comes;
  - three entries, each reading the one before, act on what is sent to the first,
    also after a node is lost, and the app draws them;
  - killing the node that holds a workload shows that node gone within the
    lease time and a few seconds, and then the workload on another node;
  - stopping every broker shows the cluster as lost, and starting them again
    brings it back with nothing restarted here;
  - revoking the token is said in so many words, and a new token in the same
    file is taken up.

`--follow` is the reader's `follow` example, the same loop the desktop app
runs. With `--app`, the desktop app is open on the same cluster meanwhile,
under Xvfb, and a screenshot is taken at each step. DIR in `--out` gets those,
follow.txt and the containers' logs. The status is 0 only if every check held.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time

IMAGE = "localhost/felixd:local"
# The release binary is built on this Ubuntu and needs its libc.
BASES = ("public.ecr.aws/docker/library/ubuntu:24.04", "docker.io/library/ubuntu:24.04")
DOCKERFILE = """FROM {base}
RUN groupadd --gid 65532 felixd && useradd --uid 65532 --gid 65532 --create-home felixd
COPY felixd /usr/local/bin/felixd
COPY *.wasm /usr/local/share/felixd/
USER 65532:65532
WORKDIR /home/felixd
ENTRYPOINT ["felixd"]
"""
WASM = "/usr/local/share/felixd"
# The name service is a system workload: it reads its own sys.names.in, and its
# spec takes no request.
NAMES_IN, NAMES_NAMESPACE = "sys.names.in", "default.sys"
# The nodes in deploy/compose.yaml run with a lease of four seconds.
LEASE_S = 4
# Two looks, and felixd's clocks not all being the same.
SLACK_S = 6


# The app asks the desktop for a file, or zenity where there is no desktop, as
# here. This one keeps what it was asked and picks the module.
PICKER = """#!/bin/sh
printf '%s\\n' "$*" >> '{asked}'
echo '{module}'
"""


def run(*args, check=True, **kwargs):
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True, **kwargs)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(map(str, args[:8]))}: {done.stdout}\n{done.stderr}")
    return done.stdout


class Follow:
    """The follow example, and each line it printed with its time."""

    def __init__(self, binary, env, out):
        self.lines, self.file = [], open(out, "w")
        self.process = subprocess.Popen(
            [binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            print(f"  {line}", end="", flush=True)
            self.file.write(line)
            self.file.flush()
            at, _, rest = line.strip().partition(" ")
            if re.fullmatch(r"[0-9.]+", at):
                self.lines.append((float(at), rest))

    def wait(self, what, pattern, within, since=0.0):
        """The time of the first line from `since` on that matches."""
        until = time.time() + within
        while True:
            for at, line in list(self.lines):
                if at >= since and re.search(pattern, line):
                    print(f"ok: {what}, {max(at - since, 0) if since else 0:.1f} s", flush=True)
                    return at
            if time.time() > until:
                raise SystemExit(f"FAILED: {what}: nothing said {pattern!r} in {within} s")
            if self.process.poll() is not None:
                raise SystemExit(f"FAILED: {what}: follow stopped")
            time.sleep(0.2)


def pulled(images):
    """The first of these that a registry gives, asked more than once."""
    for wait in (0, 10, 30):
        time.sleep(wait)
        for image in images:
            if subprocess.run(["docker", "pull", "-q", image]).returncode == 0:
                return image
    sys.exit(f"no registry gave any of {images}")


class Stack:
    def __init__(self, src):
        self.base = ["docker", "compose", "-f", f"{src}/deploy/compose.yaml"]

    def __call__(self, *args, **kwargs):
        return run(*self.base, *args, **kwargs)

    def cli(self, *args):
        return self("run", "--rm", "-T", "felixd", *args)

    def post(self, port, path, body, *headers):
        """POST from inside the control plane, where bootstrap listens."""
        sent = [a for h in headers for a in ("--header", h)]
        answer = self(
            "exec", "-T", "felix-controlplane", "wget", "-qO-",
            "--header", "Content-Type: application/json", *sent,
            "--post-data", json.dumps(body), f"http://127.0.0.1:{port}{path}",
        )
        return json.loads(answer) if answer.strip() else {}

    def token(self, principal, audience, *requested):
        body = {"principal": principal, "audience": audience}
        if requested:
            body["requested"] = list(requested)
        return self.post(
            9095, "/internal/bootstrap/tenants/dev/dev-token", body,
            "X-Felix-Bootstrap-Token: felix-dev-only-bootstrap-token",
        )["felix_token"]


def viewer(stack, path):
    """A new token for p:viewer, in `path`."""
    new = path.with_suffix(".new")
    new.touch(mode=0o600)
    new.write_text(stack.token("p:viewer", "felix-broker"))
    new.replace(path)


def ask(stack, *requests):
    """Sends requests to the name service as the operator its module names."""
    publish(stack, "p:operator", NAMES_IN,
            "\n".join(json.dumps(r, separators=(",", ":")) for r in requests))


def publish(stack, principal, stream, lines):
    namespace = "default.sys" if stream.startswith("sys.") else "default"
    stack(
        "--profile", "producer", "run", "--rm", "-T", "-e", "TOKEN", "-e", "LINES",
        "-e", f"FELIX_NAMESPACE={namespace}", "producer",
        'umask 077; printf %s "$TOKEN" > /tmp/token; '
        f'printf "%s\\n" "$LINES" | FELIX_AUTH_TOKEN_FILE=/tmp/token felixctl pub {stream}',
        env=os.environ | {"TOKEN": stack.token(principal, "felix-broker"), "LINES": lines},
    )


def bind(path, **target):
    return {"format": 1, "op": "bind", "view": "root", "path": path, "target": target}


def start_entries(a, stack, env, work, admin, follow, processes):
    """Starts the library's threshold alert twice: with fx, then in the app."""
    for action in ("stream.subscribe", "stream.publish", "cache.read", "cache.write"):
        thing = action.partition(".")[0]
        rule = {"subject": "p:starter", "object": f"{thing}:dev/*/*", "action": action}
        stack.post(8443, "/v1/tenants/dev/rbac/policies", rule, admin)
    token = work / "starter.jwt"
    token.touch(mode=0o600)
    token.write_text(stack.token("p:starter", "felix-broker"))
    env = env | {"FX_TOKEN_FILE": str(token)}
    fx = a.fx.resolve()

    start = [fx, "library", "start", "getfelix/threshold-alert", "--as", "kiln",
             "--set", "above=80", "--module", a.module]
    typo = subprocess.run([*start, "--in", "in=inn"], env=env, capture_output=True, text=True)
    said = typo.stdout + typo.stderr
    if typo.returncode != 1 or "inn" not in said:
        raise SystemExit(f"FAILED: a stream that is not there: {typo.returncode}: {said}")
    said = run(*start, env=env)
    print(said, flush=True)
    if "not checked" in said:
        raise SystemExit("FAILED: a new name on a cluster that is up left something unchecked")
    follow.wait("the entry fx started runs", r"kiln-alert@node-\d:running", 60)
    alerts(stack, fx, env, "kiln-alert")
    silence(stack, fx, env, follow, "kiln-alert")
    stop_entry(stack, fx, env, follow)
    start_chain(a, fx, env, follow)
    send_through(stack, fx, env, [(1, 70), (2, 70), (3, 91), (4, 60)], ["alert", "ok"])
    if not a.app:
        return env
    picker = work / "bin" / "zenity"
    picker.parent.mkdir(exist_ok=True)
    picker.write_text(PICKER.format(asked=picker.parent / "asked", module=(a.wasm / "counter.wasm").resolve()))
    picker.chmod(0o755)
    shot = screens(a, env | {"PATH": f"{picker.parent}:{env['PATH']}"}, processes, ":98")
    shot("9-library-entry", "threshold alert", "Threshold alert")
    # "Start", beside "See all", then the form: its name, and by Tab past the
    # stream, the copies, the number to read and the thing's name to the limit.
    shot("9a-form", (1288, 157), "Start Threshold alert")
    # The page asks the cluster whether it can start.
    time.sleep(10)
    shot("9b-ready", (634, 294))
    # Over the name the form suggests.
    run("xdotool", "key", "ctrl+a", env=shot.env)
    run("xdotool", "type", "boiler", env=shot.env)
    run("xdotool", "key", "--delay", "200", *["Tab"] * 5, env=shot.env)
    run("xdotool", "type", "80", env=shot.env)
    # Start is off until the page has asked about the new name.
    time.sleep(10)
    shot("9c-filled")
    run("xdotool", "key", "Return", env=shot.env)
    follow.wait("the entry the app started runs", r"boiler-alert@node-\d:running", 60)
    shot("9d-started", page="boiler is started")
    alerts(stack, fx, env, "boiler-alert")
    shot("9e-running", "boiler-alert", "Programs")
    # "Hide" folds the requests away from over the program; filtering to it
    # keeps its panel above the fold however many programs are running. Then
    # "Stop", which asks first: its question has the focus, and Tab goes to its
    # button.
    shot("9f-room", (267, 717))
    run("xdotool", "mousemove", "350", "352", "click", "1", env=shot.env)
    run("xdotool", "type", "boiler-alert", env=shot.env)
    time.sleep(1)
    shot("9g-stop", (1210, 580))
    since = time.time()
    run("xdotool", "key", "--delay", "200", "Tab", "Return", env=shot.env)
    follow.wait("no node has what the app stopped", r"boiler-alert@none:stopped", 30, since)
    shot("9h-stopped", page="Programs")
    shot("9n-connections", "connections", "Connections")
    run_module(shot, follow, picker.parent / "asked")
    shot.close()
    return env


def run_module(shot, follow, asked):
    """Runs the counter's module from its file, with the form on Run."""
    # "Choose File".
    shot("9i-module", "run", "Run")
    shot("9j-picked", (338, 505))
    if "*.wasm" not in (asked.read_text() if asked.exists() else ""):
        raise SystemExit("FAILED: the app did not ask for a .wasm file")
    # Over the name the file suggests, then the stream it reads.
    run("xdotool", "key", "--delay", "200", "Tab", "ctrl+a", env=shot.env)
    run("xdotool", "type", "tally", env=shot.env)
    run("xdotool", "key", "Tab", env=shot.env)
    run("xdotool", "type", "in", env=shot.env)
    # Back in the name, where Return sends. Run is off until the page has asked
    # the cluster about all of it.
    run("xdotool", "key", "shift+Tab", env=shot.env)
    time.sleep(10)
    shot("9k-ready")
    run("xdotool", "key", "Return", env=shot.env)
    follow.wait("the module the app ran runs", r"tally@node-\d:running", 60)
    shot("9l-accepted", page="Run")


def start_chain(a, fx, env, follow):
    """Three entries of the library, each on the output of the one before."""
    for name, id, module, *more in (
        ("remove-duplicates", "clean-dedupe", a.library / "remove-duplicates.wasm"),
        ("only-changes", "moves-changes", a.library / "only-changes.wasm",
         "--in", "in=/proc/clean-dedupe", "--set", "value=/value"),
        ("threshold-alert", "oven-alert", a.module,
         "--in", "in=/proc/moves-changes", "--set", "above=80"),
    ):
        print(run(fx, "library", "start", f"getfelix/{name}", "--as", id.partition("-")[0],
                  *more, "--module", module, env=env), flush=True)
        follow.wait(f"{id} runs", rf"{id}@node-\d:running", 60)


def send_through(stack, fx, env, readings, want):
    """Sends readings to the first of the chain, each twice as a sender that lost
    an answer does, and waits for all that the last has said by then."""
    lines = "\n".join(json.dumps({"n": n, "value": value}) for n, value in readings for _ in range(2))
    publish(stack, "p:starter", "wl.clean-dedupe.in", lines)
    alerts_are(fx, env, "oven-alert", want)
    # Each stage took out what it is there for, or the alert would hold anyway.
    for id, count in (("clean-dedupe", readings[-1][0]), ("moves-changes", len(want) + 1)):
        seen = run(fx, "cat", f"/proc/{id}", "--last", "100", "--json", env=env)
        got = len(re.findall(r'value\W+\d+', seen))
        if got != count:
            raise SystemExit(f"FAILED: {id} wrote {got} records, not {count}: {seen}")


def stop_entry(stack, fx, env, follow):
    """Stops what fx started, starts it again from where it stopped, and is refused somebody else's."""
    other = subprocess.run([fx, "stop", "/proc/counter"], env=env, capture_output=True, text=True)
    if other.returncode != 1 or "not_owner" not in other.stdout:
        raise SystemExit(f"FAILED: another's program: {other.returncode}: {other.stdout}{other.stderr}")
    since = time.time()
    print(run(fx, "stop", "/proc/kiln-alert", env=env), flush=True)
    follow.wait("no node has the stopped entry", r"kiln-alert@none:stopped", 30, since)
    if "stopped already" not in run(fx, "stop", "/proc/kiln-alert", env=env):
        raise SystemExit("FAILED: a stopped program was asked for again")
    since = time.time()
    print(run(fx, "start", "/proc/kiln-alert", env=env), flush=True)
    follow.wait("the stopped entry starts again", r"kiln-alert@node-\d:running", 60, since)
    if "running already" not in run(fx, "start", "/proc/kiln-alert", env=env):
        raise SystemExit("FAILED: a running program was asked to start again")
    lines = "\n".join(json.dumps({"value": v}) for v in (91, 60))
    publish(stack, "p:starter", "wl.kiln-alert.in", lines)
    until = time.time() + 60
    while True:
        seen = run(fx, "cat", "/proc/kiln-alert", "--json", env=env)
        said = re.findall(r'state\W+(alert|ok)\b', seen)
        if said == ["alert", "ok", "alert", "ok"]:
            print(f"ok: kiln-alert went on after restart: {said}", flush=True)
            break
        if time.time() > until:
            raise SystemExit(f"FAILED: kiln-alert after restart said {said}: {seen}")
        time.sleep(2)
    since = time.time()
    print(run(fx, "stop", "/proc/kiln-alert", env=env), flush=True)
    follow.wait("no node has the re-stopped entry", r"kiln-alert@none:stopped", 30, since)


def silence(stack, fx, env, follow, workload):
    """Has data expected each second where none comes, then sends some."""
    since = time.time()
    print(run(fx, "expect", f"/proc/{workload}", "1s", env=env), flush=True)
    follow.wait("data that stopped is said", rf"{workload}@node-\d:running( behind=\?)? no-data", 40, since)
    if "STOPPED" not in run(fx, "expect", f"/proc/{workload}", env=env):
        raise SystemExit("FAILED: fx does not say that the data stopped")
    since = time.time()
    publish(stack, "p:starter", f"wl.{workload}.in", json.dumps({"value": 61}))
    follow.wait("data that is back is said", rf"{workload}@node-\d:running(?!( behind=\?)? no-data)", 40, since)
    print(run(fx, "expect", f"/proc/{workload}", "nothing", env=env), flush=True)


def alerts(stack, fx, env, workload):
    """Sends readings, and waits for the alert and for the one that ends it."""
    lines = "\n".join(json.dumps({"value": v}) for v in (70, 91, 95, 60))
    publish(stack, "p:starter", f"wl.{workload}.in", lines)
    alerts_are(fx, env, workload, ["alert", "ok"])


def alerts_are(fx, env, workload, want):
    until = time.time() + 60
    while True:
        seen = run(fx, "cat", f"/proc/{workload}", "--last", "100", "--json", env=env)
        said = re.findall(r'state\W+(alert|ok)\b', seen)
        if said == want:
            print(f"ok: {workload} said {said}", flush=True)
            return
        if time.time() > until:
            raise SystemExit(f"FAILED: {workload} said {said}: {seen}")
        time.sleep(2)


def main():
    cli = argparse.ArgumentParser()
    for name in ("felixd-src", "felixd", "wasm", "follow", "fx", "module", "library", "out"):
        cli.add_argument(f"--{name}", required=True, type=pathlib.Path)
    cli.add_argument("--app", type=pathlib.Path)
    a = cli.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    work = a.out.parent / "live-work"
    build = work / "image"
    build.mkdir(parents=True, exist_ok=True)
    shutil.copy(a.felixd, build / "felixd")
    for module in a.wasm.glob("*.wasm"):
        shutil.copy(module, build)
    stack = Stack(a.felixd_src)
    base = pulled(BASES)
    (build / "Dockerfile").write_text(DOCKERFILE.format(base=base))
    run("docker", "build", "-q", "-t", IMAGE, build)
    # Does it start at all? Said here in a second, and by the nodes only in minutes.
    run("docker", "run", "--rm", IMAGE, "--version")

    processes = []
    try:
        check(a, stack, work, processes)
        print("live-result: ok")
    finally:
        for process in processes:
            process.terminate()
        logs = stack("--profile", "producer", "logs", "--no-color", check=False)
        (a.out / "containers.txt").write_text(logs)
        stack("--profile", "producer", "down", "-v", check=False)


def check(a, stack, work, processes):
    stack("up", "-d", "--wait", "broker-1", "broker-2", "broker-3")
    stack("run", "--rm", "-T", "felix-fleet")
    stack("up", "-d", "--no-build", "felixd-1", "felixd-2", "felixd-3")
    print(stack.cli("init", "--grant-wide-publish", f"{WASM}/admission.wasm"), flush=True)
    admin = f"Authorization: Bearer {stack.token('p:admin', 'felix-controlplane')}"
    for id, module, source, *more in (
        ("counter", "counter", "in"),
        ("windows", "window", "wl.counter.out"),
        ("names", "names", NAMES_IN, "--render"),
    ):
        every = "2" if id == "names" else "25"
        print(stack.cli(
            "run", "--id", id, "--input", source, "--replication-factor", "3",
            "--snapshot-every", every, *more, f"{WASM}/{module}.wasm",
        ), flush=True)
    stack("--profile", "producer", "up", "-d", "producer")

    for thing, action in (("stream", "stream.subscribe"), ("cache", "cache.read")):
        rule = {"subject": "p:viewer", "object": f"{thing}:dev/*/*", "action": action}
        stack.post(8443, "/v1/tenants/dev/rbac/policies", rule, admin)
    rule = {"subject": "p:operator", "object": f"stream:dev/{NAMES_NAMESPACE}/{NAMES_IN}", "action": "stream.publish"}
    stack.post(8443, "/v1/tenants/dev/rbac/policies", rule, admin)
    token = work / "viewer.jwt"
    viewer(stack, token)
    ca = work / "ca.pem"
    ca.write_text(stack("exec", "-T", "broker-1", "cat", "/var/lib/felix/ca.pem"))
    home = work / "home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "FX_BROKERS": "172.29.0.11:5000,172.29.0.12:5000,172.29.0.13:5000",
        "FX_SERVER_NAME": "localhost",
        "FX_TENANT": "dev",
        "FX_TOKEN_FILE": str(token),
        "FX_CA_FILE": str(ca),
    }
    follow = Follow(a.follow, env, a.out / "follow.txt")
    processes.append(follow.process)
    follow.wait("the workloads run on three nodes",
                r"nodes=\[node-1,node-2,node-3\].*counter@node-\d:running.*windows@node-\d:running", 90)
    follow.wait("every request is accepted",
                "^requests windows:Accepted:p:dev counter:Accepted:p:dev", 30)
    follow.wait("the name service runs and holds nothing", r"^names \[\]", 60)
    ask(stack, bind("/svc/counts", workload="counter"), bind("/svc/raw", stream="in"),
        bind("/plant/windows", workload="windows"))
    follow.wait("three names are bound",
                r"^names \[/plant/windows=workload:windows /svc/counts=workload:counter /svc/raw=stream:in\]", 60)

    shot = screens(a, env, processes)
    shot("1-overview")
    shot("1a-names", "/svc/", "/svc/")
    ask(stack, {"format": 1, "op": "unbind", "view": "root", "path": "/svc/raw"},
        bind("/plant/numbers", cache="views", key="n"))
    follow.wait("one is unbound and another bound",
                r"^names \[/plant/numbers=cache:views/n /plant/windows=workload:windows /svc/counts=workload:counter\]", 60)
    shot("1b-names-later")
    shot("1c-name", "/plant/windows", "/plant/windows")
    shot("2-programs", "counter", "Programs")
    # "Why its last output" on the program's page.
    shot("2a-why", (1317, 691), "Why")
    # Pages by name, the last a tab whose page has nothing from a cluster yet.
    shot("2b-requests", "requests", "Requests")
    shot("2c-run", "run", "Run")
    shot("2d-cluster", "cluster", "Cluster")
    shot("2e-machines", "machines", "Machines")
    # The name of the first machine of the list.
    shot("2f-machine", (447, 329), "node-1")
    shot("2g-audit", "audit", "Audit")
    save_audit(a, env, shot)

    starter = start_entries(a, stack, env, work, admin, follow, processes)

    state = [line for _, line in follow.lines if line.startswith("cluster nodes")][-1]
    victim = re.search(r"counter@(node-\d)", state)[1]
    others = "[" + "".join(n for n in "123" if n != victim[-1]) + "]"
    since = time.time()
    run("docker", "kill", f"felixd-{victim}")
    follow.wait(f"{victim}, killed, is gone within the lease time",
                rf"nodes=\[(?!.*{victim}.*\])", LEASE_S + SLACK_S, since)
    shot("3-node-lost", "home")
    follow.wait("another node runs the counter", rf"counter@node-{others}:running", 60, since)
    shot("4-moved")
    send_through(stack, a.fx.resolve(), starter, [(5, 60), (6, 95), (7, 95), (8, 50)],
                 ["alert", "ok", "alert", "ok"])
    # Its claims on both nodes, below the program.
    shot("4a-records", "counter", "Programs")
    shot("4a-records", "down")

    since = time.time()
    stack("stop", "-t", "2", "broker-1", "broker-2", "broker-3")
    follow.wait("the brokers' stop is said", r"^cluster (lost|unread|slow)", 45, since)
    time.sleep(3)
    shot("5-brokers-stopped", "home")
    since = time.time()
    stack("start", "broker-1", "broker-2", "broker-3")
    follow.wait("the cluster is back", r"counter@node-\d:running", 180, since)
    time.sleep(3)
    shot("6-brokers-back")

    since = time.time()
    stack.post(8443, "/v1/tenants/dev/refresh-tokens/revoke", {"principal_id": "p:viewer"}, admin)
    follow.wait("the token's end is said", r"^cluster lost .*token.*revoked", 60, since)
    time.sleep(3)
    shot("7-token-revoked")
    # A token minted in the second of the revocation counts as revoked.
    time.sleep(2)
    since = time.time()
    viewer(stack, token)
    follow.wait("a new token is taken up", r"counter@node-\d:running", 60, since)
    time.sleep(3)
    shot("8-new-token")


def save_audit(a, env, shot):
    """Exports the audit as CSV and looks for the file, whole."""
    if not a.app:
        return
    # Export CSV. Export JSON Lines and then Download follow it by the keyboard.
    shot("2h-export", (1214, 412), "Audit")
    run("xdotool", "key", "Tab", "Tab", "Return", env=shot.env)
    shot("2i-saved", page="Audit")
    files = list(pathlib.Path(env["HOME"]).glob("ninelives-audit-*.csv"))
    if len(files) != 1 or "counter" not in files[0].read_text():
        raise SystemExit(f"FAILED: the audit was not saved: {files}")


def screens(a, env, processes, display=":97"):
    """Opens the app and returns what takes a screenshot of it."""
    if not a.app:
        return lambda *_: None
    env = env | {
        "DISPLAY": display,
        "XDG_RUNTIME_DIR": env["HOME"],
        "LIBGL_ALWAYS_SOFTWARE": "1",
        "WEBKIT_DISABLE_COMPOSITING_MODE": "1",
    }
    screen = subprocess.Popen(["Xvfb", display, "-screen", "0", "1440x900x24"])
    processes.append(screen)
    time.sleep(2)
    log = open(a.out / f"app{display[1:]}.txt", "w")
    app = subprocess.Popen([a.app], env=env, cwd=a.app.parent, stdout=log, stderr=log)
    processes.append(app)
    time.sleep(15)

    def shot(name, go=None, page=None):
        if app.poll() is not None:
            raise SystemExit(f"FAILED: the app stopped with {app.returncode}")
        if go == "home":
            # The logo, at the top left.
            run("xdotool", "mousemove", "60", "25", "click", "1", env=env)
        elif go == "down":
            run("xdotool", "mousemove", "830", "600", "click", "--repeat", "8", "5", env=env)
        elif isinstance(go, tuple):
            # A link, by where it is.
            run("xdotool", "mousemove", *go, "click", "1", env=env)
        elif go:
            run("xdotool", "key", "ctrl+k", env=env)
            run("xdotool", "type", go, env=env)
            run("xdotool", "key", "Return", env=env)
        time.sleep(3)
        run("import", "-window", "root", a.out / f"{name}.png", env=env)
        # The window is named after the page, so a lost key or click shows.
        if page and not run("xdotool", "search", "--name", f"^{page} ", env=env, check=False).strip():
            raise SystemExit(f"FAILED: {name}: the app did not open {page}")

    def close():
        app.terminate()
        app.wait(20)
        screen.terminate()

    shot.env, shot.close = env, close
    return shot


if __name__ == "__main__":
    sys.exit(main())
