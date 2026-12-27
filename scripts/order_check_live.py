#!/usr/bin/env python3
"""The order fraud check and the sample shop on a real cluster, while a
machine dies.

  order_check_live.py --felixd-src DIR --felixd BIN --wasm DIR --fx BIN
                      --out DIR [--keep]

Brings up felixd's deploy/compose.yaml (three brokers, three felixd nodes)
with docker, on a Linux host, as mission_control_live.py does, and then, as a
person with fx:

  - starts the order fraud check from the library, with no module given;
  - opens the sample shop, and kills the node that runs the check while orders
    come in: every order gets one decision, and the check runs elsewhere;
  - places an order that is held, and asks why;
  - tries a lower limit on the orders so far (`fx what-if --set`).

DIR in --wasm holds felixd's admission.wasm. What fx printed is in --out. The
status is 0 only if every check held. `--keep` leaves the cluster up, with fx's
settings in OUT/env.
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import time

from mission_control_live import BASES, DOCKERFILE, IMAGE, WASM, Stack, pulled, run

APP, CHECK = "order", "/proc/order-check"
ORDERS = 60
NODES = [f"felixd-{n}" for n in (1, 2, 3)]


def fail(why):
    raise SystemExit(f"FAILED: {why}")


def settings(stack, work):
    """fx's settings, for a person who may start things and send orders."""
    admin = f"Authorization: Bearer {stack.token('p:admin', 'felix-controlplane')}"
    for action in ("stream.subscribe", "stream.publish", "cache.read", "cache.write"):
        rule = {"subject": "p:shop", "object": f"{action.partition('.')[0]}:dev/*/*", "action": action}
        stack.post(8443, "/v1/tenants/dev/rbac/policies", rule, admin)
    token, ca = work / "shop.jwt", work / "ca.pem"
    token.touch(mode=0o600)
    token.write_text(stack.token("p:shop", "felix-broker"))
    ca.write_text(stack("exec", "-T", "broker-1", "cat", "/var/lib/felix/ca.pem"))
    (work / "home").mkdir(exist_ok=True)
    return {
        "PATH": os.environ["PATH"], "HOME": str(work / "home"),
        "FX_BROKERS": "172.29.0.11:5000,172.29.0.12:5000,172.29.0.13:5000",
        "FX_SERVER_NAME": "localhost", "FX_TENANT": "dev",
        "FX_TOKEN_FILE": str(token), "FX_CA_FILE": str(ca),
    }


def check(a, stack, work):
    stack("up", "-d", "--wait", "broker-1", "broker-2", "broker-3")
    stack("run", "--rm", "-T", "felix-fleet")
    stack("up", "-d", "--no-build", "felixd-1", "felixd-2", "felixd-3")
    print(stack.cli("init", "--grant-wide-publish", f"{WASM}/admission.wasm"), flush=True)
    env = settings(stack, work)
    (a.out / "env").write_text("".join(f"export {k}={v}\n" for k, v in env.items() if k.startswith("FX_")))
    said = []

    def fx(*args):
        text = run(a.fx.resolve(), *args, env=env)
        said.append(f"$ fx {' '.join(args)}\n{text}\n")
        (a.out / "fx.txt").write_text("".join(said))
        print(said[-1], flush=True)
        return text

    fx("library", "start", "getfelix/order-check", "--as", APP)

    def runs_on():
        """The node that claimed the check last, as the nodes themselves say."""
        lines = stack("logs", "--no-color", "--timestamps", *NODES).splitlines()
        claims = [l.split("|", 1) for l in lines if "claimed workload=order-check" in l]
        last = max(claims, key=lambda c: c[1], default=None)
        return last and re.search(r"\d", last[0]).group(0)

    until = time.time() + 60
    while not (first := runs_on()) and time.time() < until:
        time.sleep(1)
    print(f"the check runs on node {first}", flush=True)
    if not first:
        fail("no node runs the check")

    shop = subprocess.Popen(
        [a.fx.resolve(), "shop", "open", CHECK, "--orders", str(ORDERS), "--every", "500"],
        env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    time.sleep(10)
    stack("kill", f"felixd-{first}")
    print(f"killed node {first}", flush=True)
    text, _ = shop.communicate(timeout=300)
    said.append(f"$ fx shop open {CHECK} --orders {ORDERS}   (node {first} was killed after 10 s)\n{text}\n")
    print(said[-1], flush=True)
    if shop.returncode or f"{ORDERS} orders decided, 0 of them twice" not in text:
        fail(f"the shop's orders: status {shop.returncode}")
    second = runs_on()
    print(f"the check now runs on node {second}", flush=True)
    if second in (None, first):
        fail(f"the check still runs on {second}")

    held = fx("shop", "order", CHECK, "--total", "1450")
    if "HELD" not in held or "is over $500.00" not in held:
        fail("the suspicious order was not held for what it is")
    why = fx("why", re.search(r"fx why (\S+)", held).group(1))
    if "by workload order-check" not in why or "published by \"p:shop\"" not in why:
        fail("fx why says nothing of the check")
    tried = fx("what-if", CHECK, "--set", "first-order-over=50", "--output", "decision")
    if "decision: approved -> held" not in tried:
        fail("a lower limit holds no order that was approved")


def main():
    cli = argparse.ArgumentParser()
    for name in ("felixd-src", "felixd", "wasm", "fx", "out"):
        cli.add_argument(f"--{name}", required=True, type=pathlib.Path)
    cli.add_argument("--keep", action="store_true")
    a = cli.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    work = a.out.parent / "order-work"
    build = work / "image"
    build.mkdir(parents=True, exist_ok=True)
    shutil.copy(a.felixd, build / "felixd")
    shutil.copy(a.wasm / "admission.wasm", build)
    (build / "Dockerfile").write_text(DOCKERFILE.format(base=pulled(BASES)))
    run("docker", "build", "-q", "-t", IMAGE, build)
    stack = Stack(a.felixd_src)
    try:
        check(a, stack, work)
        print("order-check-live: ok")
    finally:
        (a.out / "containers.txt").write_text(stack("logs", "--no-color", check=False))
        if not a.keep:
            stack("down", "-v", check=False)


if __name__ == "__main__":
    main()
