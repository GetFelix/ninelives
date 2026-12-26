"""The services' seccomp programs, compiled at image build from
images/seccomp/ (docs/components/init.md, "Service profiles").

A profile, images/seccomp/NAME.toml, lists the calls one program may make,
by name, some with conditions on their arguments. `compile_profile` turns
it into the classic BPF program the image installs at
/usr/lib/ninelives/seccomp/NAME.bpf for one architecture, with the numbers
images/seccomp/syscalls.toml gives that architecture. The program starts
from the call's number, as the launcher's fixed rules in front of it leave
it to (init/src/service_filter.rs: "a program loads what it checks"), and
denies everything it does not allow with SECCOMP_RET_ERRNO and EKEYREJECTED
(#85). `check_program` reads a program back and refuses any other way to
end: every RET allows or denies with that errno, the last one denies, and
every jump lands inside the program.

  image_seccomp.py compile NAME --arch ARCH --out FILE   one program, to look at
  image_seccomp.py tables LINUX_RAW_SYS_DIR              rewrite syscalls.toml

Standard library only, like the rest of the image build.
"""
import argparse
import pathlib
import re
import struct
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = ROOT / "images" / "seccomp"
TABLES = PROFILES / "syscalls.toml"
# Where the image installs a profile's program, and the prefix that names one
# in a service's `seccomp`.
INSTALL_DIR = "/usr/lib/ninelives/seccomp"
ARCHES = ("x86_64", "aarch64")

# Classic BPF, as linux/filter.h and linux/bpf_common.h number it.
LD_W_ABS = 0x20    # BPF_LD | BPF_W | BPF_ABS
ALU_AND_K = 0x54   # BPF_ALU | BPF_AND | BPF_K
JMP_JA = 0x05      # BPF_JMP | BPF_JA
JMP_JEQ_K = 0x15   # BPF_JMP | BPF_JEQ | BPF_K
JMP_JGT_K = 0x25
JMP_JGE_K = 0x35
JMP_JSET_K = 0x45
RET_K = 0x06       # BPF_RET | BPF_K
JUMPS_K = (JMP_JEQ_K, JMP_JGT_K, JMP_JGE_K, JMP_JSET_K)
# seccomp_data: nr at 0, arch at 4, instruction_pointer at 8, args at 16, each
# 64 bits, low word first on both architectures (little-endian).
NR = 0
ARGS = 16
RET_ALLOW = 0x7FFF0000
EKEYREJECTED = 129
RET_DENY = 0x00050000 | EKEYREJECTED   # SECCOMP_RET_ERRNO | EKEYREJECTED
# The kernel's limit (BPF_MAXINSNS), and the init's (init/src/sandbox.rs,
# MAX_INSNS), less room for the launcher's rules in front.
MAX_INSNS = 3584
NAME = re.compile(r"[a-z_][a-z0-9_]*")


def load_tables(path: pathlib.Path = TABLES) -> dict[str, dict[str, int]]:
    """syscalls.toml: for each architecture, every call's name and number."""
    tables = tomllib.loads(path.read_text(encoding="utf-8"))
    if sorted(tables) != sorted(ARCHES):
        raise ValueError(f"{path}: architectures {sorted(tables)}, not {sorted(ARCHES)}")
    for arch, table in tables.items():
        if len(set(table.values())) != len(table):
            raise ValueError(f"{path}: {arch} gives two calls one number")
        for name, nr in table.items():
            if not NAME.fullmatch(name) or not isinstance(nr, int) or not 0 <= nr < 1024:
                raise ValueError(f"{path}: {arch}: {name!r} = {nr!r}")
    return tables


def load_profile(name: str, profiles: pathlib.Path = PROFILES) -> dict:
    path = profiles / f"{name}.toml"
    profile = tomllib.loads(path.read_text(encoding="utf-8"))
    if set(profile) - {"program", "allow"} or not isinstance(profile.get("allow"), list):
        raise ValueError(f"{path}: holds `program` and [[allow]] tables only")
    return profile


def parse_rule(rule: dict, where: str) -> list[tuple[int, int, frozenset[int]]]:
    """A rule's argument conditions: (argument, mask, values), every one of
    which must hold. A value is a 64-bit unsigned number; the argument is
    compared whole, after the mask."""
    conds = []
    for c in rule.get("args", []):
        if set(c) - {"arg", "mask", "in"} or "arg" not in c or "in" not in c:
            raise ValueError(f"{where}: an argument condition has `arg`, `in` and an optional `mask`")
        arg, mask, values = c["arg"], c.get("mask", 2**64 - 1), c["in"]
        if not isinstance(arg, int) or not 0 <= arg <= 5:
            raise ValueError(f"{where}: argument {arg!r} is not 0 to 5")
        if not isinstance(mask, int) or not 0 < mask < 2**64:
            raise ValueError(f"{where}: mask {mask!r}")
        if not values or any(not isinstance(v, int) or not 0 <= v < 2**64 or v & ~mask for v in values):
            raise ValueError(f"{where}: values {values!r} under mask {mask:#x}")
        conds.append((arg, mask, frozenset(values)))
    return conds


def rules_for(profile: dict, table: dict[str, int], known: set[str], where: str) -> list[tuple[int, list]]:
    """(number, [conditions for each rule]) for each call the profile allows
    on this architecture, in the profile's order. A call the architecture
    does not have is left out; a name no architecture has is an error."""
    order: list[str] = []
    rules: dict[str, list] = {}
    for i, rule in enumerate(profile["allow"]):
        here = f"{where}: rule {i + 1}"
        if set(rule) - {"calls", "args", "why"} or not rule.get("why") or not rule.get("calls"):
            raise ValueError(f"{here}: a rule has `why`, `calls` and optional `args`")
        conds = parse_rule(rule, here)
        for call in rule["calls"]:
            if call not in known:
                raise ValueError(f"{here}: no architecture has a call {call!r}")
            if call not in table:
                continue
            if call not in rules:
                order.append(call)
                rules[call] = []
            elif not conds or not rules[call] or [] in rules[call]:
                raise ValueError(f"{here}: {call} is allowed twice with nothing to tell the rules apart")
            rules[call].append(conds)
    return [(table[c], rules[c]) for c in order]


def ld(offset: int) -> tuple:
    return (LD_W_ABS, 0, 0, offset)


def compile_rules(rules: list[tuple[int, list]]) -> list[tuple[int, int, int, int]]:
    """The program: the number loaded once, a test per call in order (allowed
    outright, or a jump to its conditions), the default deny, then each
    conditional call's checks. Every jump is forward."""
    head: list = [ld(NR)]
    tails: list[tuple[int, list]] = []   # (index of the JA in head, the block)
    for nr, alternatives in rules:
        if alternatives == [[]]:
            # Allowed whatever the arguments: JEQ falls through to RET ALLOW.
            head += [(JMP_JEQ_K, 0, 1, nr), (RET_K, 0, 0, RET_ALLOW)]
            continue
        head += [(JMP_JEQ_K, 0, 1, nr), None]   # the JA, filled in below
        tails.append((len(head) - 1, block(alternatives)))
    head.append((RET_K, 0, 0, RET_DENY))
    prog = head
    for ja, insns in tails:
        prog[ja] = (JMP_JA, 0, 0, len(prog) - ja - 1)
        prog = prog + insns
    return prog


def block(alternatives: list[list]) -> list:
    """One call's checks: each alternative is a list of conditions, all of
    which must hold; the call passes if any alternative does. Each word of
    an argument is loaded and compared on its own, high word first."""
    out: list = []
    for i, conds in enumerate(alternatives):
        last = i == len(alternatives) - 1
        alt: list = []
        fails: list[int] = []   # indexes of jumps to take when this alternative fails
        for arg, mask, values in conds:
            for word in (1, 0):   # high, then low
                m = (mask >> (32 * word)) & 0xFFFFFFFF
                vals = sorted({(v >> (32 * word)) & 0xFFFFFFFF for v in values})
                if m == 0:
                    continue
                alt.append(ld(ARGS + 8 * arg + 4 * word))
                if m != 0xFFFFFFFF:
                    alt.append((ALU_AND_K, 0, 0, m))
                if word == 1 and len(vals) > 1:
                    # Values whose high words differ: compare the whole value
                    # in one more step would need a tree; profiles keep to
                    # one high word per condition.
                    raise ValueError(f"argument {arg}: values with different high words {[hex(v) for v in values]}")
                for j, v in enumerate(vals):
                    if j < len(vals) - 1:
                        # Equal: skip the rest of this condition's tests.
                        alt.append((JMP_JEQ_K, len(vals) - j - 1, 0, v))
                    else:
                        alt.append((JMP_JEQ_K, 0, None, v))   # false: this alternative fails
                        fails.append(len(alt) - 1)
        alt.append((RET_K, 0, 0, RET_ALLOW))
        # A failed test goes to the next alternative, or to the deny after the last.
        for f in fails:
            code, jt, _, k = alt[f]
            jf = len(alt) - f - 1
            if jf > 255:
                raise ValueError("a condition block is longer than a jump can skip")
            alt[f] = (code, jt, jf, k)
        out += alt
        if last:
            out.append((RET_K, 0, 0, RET_DENY))
    return out


def encode(prog: list[tuple[int, int, int, int]]) -> bytes:
    return b"".join(struct.pack("<HBBI", *insn) for insn in prog)


def decode(data: bytes) -> list[tuple[int, int, int, int]]:
    if not data or len(data) % 8:
        raise ValueError(f"{len(data)} bytes is not a whole number of instructions")
    return [struct.unpack_from("<HBBI", data, i) for i in range(0, len(data), 8)]


def check_program(data: bytes) -> list[str]:
    """What is wrong with a compiled service program, as the image build
    checks it (#85): an instruction it does not know, a jump that leaves the
    program, a RET other than allow or the EKEYREJECTED deny, or a last
    instruction other than that deny. Empty when it is right."""
    try:
        prog = decode(data)
    except ValueError as e:
        return [str(e)]
    problems = []
    if len(prog) > MAX_INSNS:
        problems.append(f"{len(prog)} instructions, more than {MAX_INSNS}")
    known = {LD_W_ABS, ALU_AND_K, JMP_JA, RET_K, *JUMPS_K}
    for i, (code, jt, jf, k) in enumerate(prog):
        if code not in known:
            problems.append(f"instruction {i}: opcode {code:#x}")
        elif code == RET_K and k not in (RET_ALLOW, RET_DENY):
            problems.append(f"instruction {i}: returns {k:#x}, neither allow nor ERRNO|EKEYREJECTED")
        elif code == JMP_JA and i + 1 + k >= len(prog):
            problems.append(f"instruction {i}: jumps past the end")
        elif code in JUMPS_K and i + 1 + max(jt, jf) >= len(prog):
            problems.append(f"instruction {i}: jumps past the end")
        elif code == LD_W_ABS and (k % 4 or k >= ARGS + 48):
            problems.append(f"instruction {i}: loads offset {k}")
    if prog[-1] != (RET_K, 0, 0, RET_DENY):
        problems.append("the last instruction is not the EKEYREJECTED deny")
    return problems


def compile_profile(name: str, arch: str, profiles: pathlib.Path = PROFILES,
                    tables: dict[str, dict[str, int]] | None = None) -> bytes:
    """images/seccomp/NAME.toml's program for arch, checked."""
    if arch not in ARCHES:
        raise ValueError(f"unknown architecture {arch!r}")
    tables = tables or load_tables(profiles / "syscalls.toml")
    known = set().union(*tables.values())
    profile = load_profile(name, profiles)
    data = encode(compile_rules(rules_for(profile, tables[arch], known, f"{name}.toml ({arch})")))
    problems = check_program(data)
    if problems:
        raise ValueError(f"{name}.toml ({arch}): " + "; ".join(problems))
    return data


def profile_names(profiles: pathlib.Path = PROFILES) -> list[str]:
    return sorted(p.stem for p in profiles.glob("*.toml") if p.name != "syscalls.toml")


# What a child pool's program may never allow (decision 0017, "What stays
# forbidden"): joining or making a namespace, and mounting. `clone` and
# `clone3` stay allowed, since threads need them: a CLONE_NEW* flag needs
# CAP_SYS_ADMIN, which no child holds, and user namespaces are off.
POOL_FORBIDDEN = frozenset({"unshare", "setns", "mount", "umount2", "pivot_root", "open_tree",
                            "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr"})


def pool_problems(profile: dict, name: str) -> list[str]:
    """Why a profile cannot be a child pool's program; empty if it can."""
    allowed = {call for rule in profile.get("allow", []) for call in rule.get("calls", [])}
    return [f"{name}.toml is a child pool's program and allows {call}, which 0017 forbids a child"
            for call in sorted(allowed & POOL_FORBIDDEN)]


AF_UNIX = 1
# Families whose sockets cannot listen at all: a listen on one fails with
# EOPNOTSUPP, so it takes no port (net-bridge's and nl-network's netlink,
# a packet socket).
NO_LISTEN_FAMILIES = frozenset({AF_UNIX, 16, 17})   # AF_UNIX, AF_NETLINK, AF_PACKET
SOCK_TYPE_MASK = 0xF
SOCK_DGRAM = 2


def tcp_sockets(profile: dict) -> bool:
    """Whether the profile lets its program make a socket that can listen
    on a port: it allows `socket` with no condition on argument 0, compared
    whole, or with a family there that can listen, unless argument 1, the
    type under SOCK_TYPE_MASK, is held to SOCK_DGRAM, as for QUIC's UDP."""
    for rule in profile.get("allow", []):
        if "socket" not in rule.get("calls", []):
            continue
        family = [c for c in rule.get("args", []) if c.get("arg") == 0 and "mask" not in c]
        kind = [c for c in rule.get("args", []) if c.get("arg") == 1 and c.get("mask") == SOCK_TYPE_MASK]
        if kind and set(kind[0]["in"]) == {SOCK_DGRAM}:
            continue
        if not family or set(family[0]["in"]) - NO_LISTEN_FAMILIES:
            return True
    return False


def listen_problems(service: dict, profile: dict, stem: str) -> list[str]:
    """Why a service may not run under this profile: it allows `listen`,
    makes sockets of a family other than AF_UNIX, and the service lists no
    TCP port in `listen` or `listen_local`. Landlock's bind right covers
    `bind` but not a `listen` on a socket that was never bound, which takes
    a free port of the kernel's choosing (#272), so a service with no
    listener is kept from making one by its filter. A profile whose sockets
    are Unix only, as nl-tpm's, can listen on nothing else. A child pool
    lists no port at all."""
    allowed = {c for rule in profile.get("allow", []) for c in rule.get("calls", [])}
    tcp = [p for key in ("listen", "listen_local") for p in service.get(key, []) if str(p).startswith("tcp/")]
    if "listen" in allowed and not tcp and tcp_sockets(profile):
        return [f"service {service.get('name')!r}: profile {stem} allows listen, but the service lists no TCP port "
                "in listen or listen_local, and an unbound listen takes a port Landlock does not cover"]
    return []


def programs_for(config: dict, arch: str, profiles: pathlib.Path = PROFILES) -> dict[str, bytes]:
    """The compiled program, by install path, for every service in an init
    config whose `seccomp`, or whose child pool's `seccomp`, names one of
    images/seccomp/'s profiles. A pool's profile must also pass
    `pool_problems`, and a service's `listen_problems`."""
    names = set(profile_names(profiles))
    out = {}
    for service in config.get("service", []):
        pool = service.get("children")
        named = [(service.get("seccomp", ""), False)]
        if isinstance(pool, dict):
            named.append((pool.get("seccomp", ""), True))
        for path, for_pool in named:
            stem = path.removeprefix(INSTALL_DIR + "/").removesuffix(".bpf")
            if path != f"{INSTALL_DIR}/{stem}.bpf" or stem not in names:
                continue
            if for_pool:
                profile = load_profile(stem, profiles)
                problems = pool_problems(profile, stem)
                problems += listen_problems({"name": f"{service.get('name')}'s child pool"}, profile, stem)
            else:
                problems = listen_problems(service, load_profile(stem, profiles), stem)
            if problems:
                raise ValueError("; ".join(problems))
            if path not in out:
                out[path] = compile_profile(stem, arch, profiles)
    return out


def tables_from(linux_raw_sys: pathlib.Path) -> str:
    """syscalls.toml from linux-raw-sys's generated bindings: every __NR_
    constant of x86_64 and aarch64."""
    out = ["# Every system call's number on each architecture the image is built for,",
           "# from linux-raw-sys's bindings of the kernel's headers, the crate rustix",
           f"# and with it the init use (init/Cargo.lock): {linux_raw_sys.name}.",
           "# Written by `scripts/image_seccomp.py tables`; do not edit by hand.", ""]
    for arch in ARCHES:
        text = (linux_raw_sys / "src" / arch / "general.rs").read_text(encoding="utf-8")
        calls = sorted(((int(nr), name) for name, nr in
                        re.findall(r"pub const __NR_([a-z0-9_]+): u32 = (\d+);", text)))
        out.append(f"[{arch}]")
        out += [f"{name} = {nr}" for nr, name in calls]
        out.append("")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compile")
    c.add_argument("name")
    c.add_argument("--arch", required=True, choices=ARCHES)
    c.add_argument("--out", type=pathlib.Path, required=True)
    t = sub.add_parser("tables")
    t.add_argument("linux_raw_sys", type=pathlib.Path)
    args = parser.parse_args()
    if args.cmd == "compile":
        data = compile_profile(args.name, args.arch)
        args.out.write_bytes(data)
        print(f"{args.out}: {len(data) // 8} instructions")
    else:
        TABLES.write_text(tables_from(args.linux_raw_sys), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
