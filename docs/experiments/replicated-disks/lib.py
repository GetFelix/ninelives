import json, os, socket, subprocess, time, shutil

ROOT = os.environ.get("QROOT", "")  # chroot with another QEMU, or ""
W = ROOT + "/tmp/rd"  # work directory as the host sees it


def inner(p):
    return p[len(ROOT) :] if ROOT else p


def sh(*a, **k):
    return subprocess.run(a, check=k.pop("check", True), capture_output=True, text=True, **k)


def netns():
    for n in "ab":
        sh("ip", "netns", "del", n, check=False)
    sh("ip", "netns", "add", "a")
    sh("ip", "netns", "add", "b")
    sh("ip", "link", "add", "va", "netns", "a", "type", "veth", "peer", "name", "vb", "netns", "b")
    for n, ip in (("a", "10.9.0.1"), ("b", "10.9.0.2")):
        sh("ip", "-n", n, "addr", "add", ip + "/24", "dev", "v" + n)
        sh("ip", "-n", n, "link", "set", "v" + n, "up")
        sh("ip", "-n", n, "link", "set", "lo", "up")


def fresh():
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)


def run(ns, *a, chroot=True, **k):
    cmd = ["ip", "netns", "exec", ns] + (["chroot", ROOT] if ROOT and chroot else []) + list(a)
    return subprocess.Popen(
        cmd, stdout=k.pop("stdout", subprocess.DEVNULL), stderr=k.pop("stderr", None), **k
    )


def wait_path(p, t=10):
    e = time.time() + t
    while not os.path.exists(p):
        if time.time() > e:
            raise TimeoutError(p)
        time.sleep(0.02)


class Qmp:
    def __init__(s, path):
        wait_path(path)
        s.s = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                s.s.connect(path)
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        s.f = s.s.makefile("rw")
        s.events = []
        json.loads(s.f.readline())
        s("qmp_capabilities")

    def __call__(s, cmd, **a):
        s.f.write(
            json.dumps({"execute": cmd, "arguments": {k.replace("_", "-"): v for k, v in a.items()}}) + "\n"
        )
        s.f.flush()
        while True:
            r = json.loads(s.f.readline())
            if "event" in r:
                s.events.append(r)
                continue
            if "error" in r:
                raise RuntimeError(f"{cmd}: {r['error']}")
            return r["return"]


def qver():
    return sh(*((["chroot", ROOT] if ROOT else []) + ["qemu-img", "--version"])).stdout.split()[2]
