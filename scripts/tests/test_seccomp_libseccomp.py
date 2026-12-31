"""Each service program image_seccomp.py compiles, held against libseccomp's
program for the same profile (#271).

image_seccomp.py assembles classic BPF by hand, jump offsets included, and a
wrong offset allows silently. libseccomp builds the same rules its own way.
Both programs run here through one classic BPF interpreter, for every call
number the architecture's table lists and a few past it, and for each call
with argument conditions, the values each condition allows, values next to
them, other high words and the masked bits flipped. Every verdict must
match. libseccomp also resolves each call by name for the architecture, so
a number in images/seccomp/syscalls.toml that differs from its table fails
too.

libseccomp is loaded with ctypes, from the system's libseccomp.so.2, so the
test needs no Python package. Where it is missing the test skips, unless
NL_LIBSECCOMP=required, which CI's python job sets.
"""
import ctypes
import ctypes.util
import itertools
import os
import pathlib
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import image_seccomp as sp  # noqa: E402

# linux/audit.h
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# seccomp.h: SCMP_ARCH_* are the AUDIT_ARCH values.
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_CMP_EQ = 4
SCMP_CMP_MASKED_EQ = 7
NR_SCMP_ERROR = -1

MASK_U32 = 0xFFFFFFFF
X32_BIT = 0x40000000
SYS_FILE_SETATTR = 469

# `own_filter::calls()` in init/src/own_filter.rs.
# Format: (syscall_name, [(arg_index, mask, [allowed_values]), ...]).
OWN_FILTER_COMMON = [
    ("read", []),
    ("write", []),
    ("writev", []),
    ("close", []),
    ("fcntl", [(1, MASK_U32, [1])]),  # F_GETFD
    ("openat", []),
    ("openat2", []),
    ("fstat", []),
    ("newfstatat", []),
    ("statx", []),
    ("pread64", []),
    ("renameat", []),
    ("fsync", []),
    ("syncfs", []),
    ("sync", []),
    ("ppoll", []),
    ("nanosleep", []),
    ("clock_gettime", []),
    ("timerfd_settime", []),
    ("adjtimex", []),
    ("clock_adjtime", []),
    ("restart_syscall", []),
    ("wait4", []),
    ("waitid", []),
    ("kill", [(1, MASK_U32, [9])]),  # SIGKILL
    ("pidfd_send_signal", [(1, MASK_U32, [15])]),  # SIGTERM
    ("capget", []),
    ("capset", []),
    ("reboot", [(2, MASK_U32, [0x01234567, 0x4321FEDC])]),  # RESTART, POWER_OFF
    ("recvmsg", []),
    ("sendto", []),
    ("brk", []),
    ("mmap", [(2, 4, [0])]),  # !PROT_EXEC
    ("mprotect", [(2, 4, [0])]),  # !PROT_EXEC
    ("munmap", []),
    ("mremap", []),
    ("madvise", []),
    ("futex", []),
    ("sched_yield", []),
    ("getrandom", []),
    ("rt_sigprocmask", []),
    ("set_robust_list", []),
    ("rseq", []),
    ("prctl", [(0, MASK_U32, [15])]),  # PR_SET_NAME
    ("exit", []),
    ("getpid", []),
    ("gettid", []),
    ("tgkill", [(2, MASK_U32, [6])]),  # SIGABRT
    ("exit_group", []),
]
OWN_FILTER_ARCH_ONLY = {"x86_64": [("open", [])], "aarch64": []}

# `service_filter::rules()` in init/src/service_filter.rs.
SERVICE_FILTER_ONLY = {
    "prlimit64": [(0, 0)],
    "setpriority": [(0, 0), (1, 0)],  # PRIO_PROCESS, who=0
    "ioprio_set": [(0, 1), (1, 0)],  # IOPRIO_WHO_PROCESS, who=0
    "sched_setattr": [(0, 0)],
    "sched_setscheduler": [(0, 0)],
    "sched_setparam": [(0, 0)],
    "sched_setaffinity": [(0, 0)],
}
SERVICE_FILTER_DENY_IOCTLS = (0x40086602, 0x40046602, 0x401C5820)

# `sandbox::{start_calls, pool_calls, slot_calls}` in init/src/sandbox.rs.
LAUNCHER_START_CALLS = [
    "recvmsg", "sendmsg", "pipe2", "clone3", "read", "write", "close",
    "brk", "mmap", "munmap", "exit_group", "rt_sigprocmask", "rt_sigaction",
    "setsid", "dup3", "close_range", "chdir", "prctl", "capset",
    "landlock_restrict_self", "seccomp", "execve",
]
POOL_CALLS_COMMON = [
    "ppoll", "socketpair", "getsockopt", "fstat", "newfstatat", "statx", "fcntl",
]
POOL_CALLS_ARCH_ONLY = {"x86_64": ["poll"], "aarch64": []}
SLOT_EXTRA_CALLS = [
    "waitid", "getdents64", "openat", "unlinkat", "lseek", "fchmodat", "pread64",
]


class ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def load_libseccomp():
    name = ctypes.util.find_library("seccomp") or "libseccomp.so.2"
    try:
        lib = ctypes.CDLL(name)
    except OSError:
        return None
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.seccomp_arch_remove.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.seccomp_arch_native.restype = ctypes.c_uint32
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name_arch.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    lib.seccomp_rule_add_exact_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                                 ctypes.c_uint, ctypes.POINTER(ArgCmp)]
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    return lib


LIB = load_libseccomp()


def libseccomp_program(lib, profile: dict, arch: str, table: dict[str, int],
                       known: set[str]) -> tuple[bytes, list[str]]:
    """libseccomp's program for the profile on arch, and the calls whose
    number in libseccomp's table differs from ours."""
    token = AUDIT_ARCH[arch]
    ctx = lib.seccomp_init(sp.RET_DENY)
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    differ = []
    try:
        if token != lib.seccomp_arch_native():
            if lib.seccomp_arch_add(ctx, token) or lib.seccomp_arch_remove(ctx, lib.seccomp_arch_native()):
                raise RuntimeError(f"libseccomp cannot build for {arch}")
        for i, rule in enumerate(profile["allow"]):
            conds = sp.parse_rule(rule, f"rule {i + 1}")
            for call in rule["calls"]:
                if call not in table:
                    continue
                theirs = lib.seccomp_syscall_resolve_name_arch(token, call.encode())
                if theirs != table[call]:
                    differ.append(f"{call}: ours {table[call]}, libseccomp's {theirs}")
                    continue
                # libseccomp takes a number in the native architecture's
                # table and translates it by name.
                native = lib.seccomp_syscall_resolve_name(call.encode())
                if native == NR_SCMP_ERROR:
                    differ.append(f"{call}: libseccomp's native table lacks it")
                    continue
                # A condition with several values is several rules: the
                # conditions within one rule all hold.
                choices = [[(arg, mask, v) for v in sorted(values)] for arg, mask, values in conds]
                for combo in itertools.product(*choices):
                    cmps = (ArgCmp * max(len(combo), 1))(
                        *[ArgCmp(arg, SCMP_CMP_MASKED_EQ, mask, v) for arg, mask, v in combo])
                    rc = lib.seccomp_rule_add_exact_array(ctx, SCMP_ACT_ALLOW, native, len(combo), cmps)
                    if rc:
                        raise RuntimeError(f"{call}: seccomp_rule_add_exact_array returned {rc}")
        with tempfile.TemporaryFile() as f:
            if lib.seccomp_export_bpf(ctx, f.fileno()):
                raise RuntimeError("seccomp_export_bpf failed")
            f.seek(0)
            return f.read(), differ
    finally:
        lib.seccomp_release(ctx)


def run_raw_arch(data: bytes, nr: int, arch_token: int, args: tuple[int, ...] = ()) -> int:
    """Classic BPF over a seccomp_data, as the kernel runs a seccomp filter:
    every opcode libseccomp or image_seccomp emits, and a step limit."""
    prog = [struct.unpack_from("<HBBI", data, i) for i in range(0, len(data), 8)]
    args = tuple(args) + (0,) * (6 - len(args))
    seccomp_data = struct.pack("<iIQ6Q", nr, arch_token, 0, *args)
    a = x = 0
    mem = [0] * 16
    pc = 0
    for _ in range(100_000):
        code, jt, jf, k = prog[pc]
        pc += 1
        cls = code & 0x07
        if cls == 0x00:      # LD
            mode, size = code & 0xE0, code & 0x18
            if mode == 0x20 and size == 0x00:      # W ABS
                a = struct.unpack_from("<I", seccomp_data, k)[0]
            elif mode == 0x00:                     # IMM
                a = k
            elif mode == 0x60:                     # MEM
                a = mem[k]
            else:
                raise ValueError(f"ld {code:#x}")
        elif cls == 0x01:    # LDX
            mode = code & 0xE0
            if mode == 0x00:
                x = k
            elif mode == 0x60:
                x = mem[k]
            else:
                raise ValueError(f"ldx {code:#x}")
        elif cls == 0x02:    # ST
            mem[k] = a
        elif cls == 0x03:    # STX
            mem[k] = x
        elif cls == 0x04:    # ALU
            op, src = code & 0xF0, (x if code & 0x08 else k)
            ops = {0x00: a + src, 0x10: a - src, 0x20: a * src, 0x40: a | src, 0x50: a & src,
                   0x60: a << src if src < 32 else 0, 0x70: a >> src if src < 32 else 0, 0x80: -a, 0xA0: a ^ src}
            if op == 0x30:
                a = a // src
            elif op == 0x90:
                a = a % src
            else:
                a = ops[op]
            a &= 0xFFFFFFFF
        elif cls == 0x05:    # JMP
            op, src = code & 0xF0, (x if code & 0x08 else k)
            if op == 0x00:
                pc += k
                continue
            taken = {0x10: a == src, 0x20: a > src, 0x30: a >= src, 0x40: bool(a & src)}[op]
            pc += jt if taken else jf
        elif cls == 0x06:    # RET
            return a if code & 0x18 == 0x10 else k
        elif cls == 0x07:    # MISC
            if code & 0xF8 == 0x00:
                x = a
            else:
                a = x
        if pc >= len(prog):
            raise ValueError("ran past the end")
    raise ValueError("did not end")


def run(data: bytes, nr: int, arch: str, args: tuple[int, ...] = ()) -> int:
    return run_raw_arch(data, nr, AUDIT_ARCH[arch], args)


def allowed_bases(conds: list) -> list[list[int]]:
    """Arguments the conditions allow: each allowed value of each
    condition, with the others at their first."""
    base = [0] * 6
    for arg, _mask, values in conds:
        base[arg] = min(values)
    out = [list(base)]
    for arg, _mask, values in conds:
        for v in values:
            vec = list(base)
            vec[arg] = v
            out.append(vec)
    return out


def breaking(conds: list) -> list[tuple[int, int]]:
    """(argument, value) pairs that break one condition, or sit next to it:
    a value next to an allowed one, another high word, the bits outside the
    mask set, zero and all ones."""
    out = set()
    for arg, mask, values in conds:
        tries = set(values) | {0, mask, 2**64 - 1}
        for v in values:
            tries |= {v ^ 1, (v + 1) % 2**64, (v - 1) % 2**64, v ^ (1 << 32), v ^ (1 << 63),
                      v | (~mask % 2**64)}
        out |= {(arg, t) for t in tries}
    return sorted(out)


def arg_vectors(conds: list) -> list[tuple[int, ...]]:
    """Arguments one call's conditions allow, and arguments that break one
    of its conditions at a time."""
    out = {tuple(b) for b in allowed_bases(conds)}
    base = allowed_bases(conds)[0]
    for arg, t in breaking(conds):
        vec = list(base)
        vec[arg] = t
        out.add(tuple(vec))
    return sorted(out)


def overlay_vectors(all_conds: list[list]) -> list[tuple[int, ...]]:
    """Every call's own vectors, and each call's breaking values laid over
    every call's allowed arguments. A jump that leaves one call's checks
    lands in another's, so a refused call is allowed only where its
    arguments also fit that other call: these are the arguments that show
    it."""
    out: set[tuple[int, ...]] = set()
    for conds in all_conds:
        out |= set(arg_vectors(conds))
    pairs = sorted({p for conds in all_conds for p in breaking(conds)})
    for conds in all_conds:
        for base in allowed_bases(conds):
            out.add(tuple(base))
            for arg, t in pairs:
                vec = list(base)
                vec[arg] = t
                out.add(tuple(vec))
    return sorted(out)


def differences(ours: bytes, theirs: bytes, profile: dict, arch: str, table: dict[str, int],
                known: set[str]) -> list[str]:
    """Where the two programs give different verdicts: every number in the
    table and a few past it with no arguments and its own call's vectors,
    and every conditional call and one unlisted number with every call's
    vectors laid over each other (overlay_vectors)."""
    rules = dict(sp.rules_for(profile, table, known, "profile"))
    conditional = {nr: alts for nr, alts in rules.items() if alts != [[]]}
    unlisted = max(table.values()) + 1
    numbers = sorted(set(table.values()) | {max(table.values()) + n for n in (1, 2, 100)} | {1000, 4095})
    shared = overlay_vectors([conds for alts in conditional.values() for conds in alts])
    out = []
    for nr in numbers:
        vectors = [()]
        if nr in conditional or nr == unlisted:
            vectors += shared
        else:
            for conds in rules.get(nr, []):
                vectors += arg_vectors(conds)
        for args in vectors:
            a, b = run(ours, nr, arch, args), run(theirs, nr, arch, args)
            if a != b:
                out.append(f"nr {nr} args {[hex(v) for v in args]}: ours {a:#x}, libseccomp's {b:#x}")
    return out


@unittest.skipIf(LIB is None and os.environ.get("NL_LIBSECCOMP") != "required", "libseccomp.so.2 not found")
class AgainstLibseccomp(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(LIB, "NL_LIBSECCOMP=required, and libseccomp.so.2 does not load")
        self.tables = sp.load_tables()
        self.known = set().union(*self.tables.values())

    def compare(self, name: str, arch: str):
        table = self.tables[arch]
        profile = sp.load_profile(name)
        ours = sp.compile_profile(name, arch, tables=self.tables)
        theirs, differ = libseccomp_program(LIB, profile, arch, table, self.known)
        self.assertEqual(differ, [], f"{name} ({arch}): call numbers")
        mismatches = differences(ours, theirs, profile, arch, table, self.known)
        self.assertEqual(mismatches[:10], [], f"{name} ({arch}): {len(mismatches)} verdicts differ")

    def test_every_profile_on_both_architectures(self):
        for name in sp.profile_names():
            for arch in sp.ARCHES:
                with self.subTest(profile=name, arch=arch):
                    self.compare(name, arch)

    def broken(self, which) -> tuple[list[str], int]:
        """The differences the comparison finds once the first profile's
        x86_64 program has one false jump made one instruction longer: the
        instruction `which` picks from the decoded program."""
        name, arch = sp.profile_names()[0], "x86_64"
        table = self.tables[arch]
        data = sp.compile_profile(name, arch, tables=self.tables)
        at = which(sp.decode(data))
        code, jt, jf, k = sp.decode(data)[at]
        self.assertIn(code, sp.JUMPS_K)
        ours = bytearray(data)
        struct.pack_into("<HBBI", ours, 8 * at, code, jt, jf + 1, k)
        self.assertEqual(sp.check_program(bytes(ours)), [])
        profile = sp.load_profile(name)
        theirs, _ = libseccomp_program(LIB, profile, arch, table, self.known)
        return differences(bytes(ours), theirs, profile, arch, table, self.known), at

    def test_a_wrong_jump_in_the_head_is_caught(self):
        # The first call's test, and the last one before the default deny,
        # which then falls into the first call's checks.
        deny = lambda prog: prog.index((sp.RET_K, 0, 0, sp.RET_DENY))  # noqa: E731
        for which in (lambda prog: 1,
                      lambda prog: max(i for i in range(deny(prog)) if prog[i][0] == sp.JMP_JEQ_K)):
            differ, at = self.broken(which)
            self.assertNotEqual(differ, [], f"a broken jump at instruction {at} went unseen")

    def test_a_wrong_jump_out_of_a_condition_block_is_caught(self):
        # The first false jump on an argument's low word in the calls'
        # checks: one longer, it skips that call's deny into the next call's
        # checks, which allow other values. (On a high word the next call
        # tests the same word against the same 0, so nothing changes.)
        def which(prog):
            start = prog.index((sp.RET_K, 0, 0, sp.RET_DENY)) + 1
            loaded = None
            for i in range(start, len(prog)):
                code, _jt, jf, k = prog[i]
                if code == sp.LD_W_ABS:
                    loaded = k
                elif code in sp.JUMPS_K and jf and loaded is not None and (loaded - sp.ARGS) % 8 == 0:
                    return i
            raise AssertionError("no false jump on a low word")
        differ, at = self.broken(which)
        self.assertNotEqual(differ, [], f"a broken jump at instruction {at} went unseen")

    def test_a_wrong_value_in_a_condition_is_caught(self):
        # The last comparison in the program is inside a condition block:
        # change the value it allows.
        name, arch = sp.profile_names()[0], "x86_64"
        table = self.tables[arch]
        ours = bytearray(sp.compile_profile(name, arch, tables=self.tables))
        last = max(i for i in range(0, len(ours), 8) if struct.unpack_from("<HBBI", ours, i)[0] == sp.JMP_JEQ_K)
        code, jt, jf, k = struct.unpack_from("<HBBI", ours, last)
        struct.pack_into("<HBBI", ours, last, code, jt, jf, k ^ 0x10)
        profile = sp.load_profile(name)
        theirs, _ = libseccomp_program(LIB, profile, arch, table, self.known)
        rules = dict(sp.rules_for(profile, table, self.known, name))
        differ = [(nr, args) for nr, alternatives in rules.items() for conds in alternatives
                  for args in arg_vectors(conds) if run(bytes(ours), nr, arch, args) != run(theirs, nr, arch, args)]
        self.assertNotEqual(differ, [], "a changed condition value went unseen")

    def test_the_interpreter_reads_the_architecture(self):
        # libseccomp's program checks the architecture first and kills on
        # any other, so a run with the wrong one must not allow.
        name = sp.profile_names()[0]
        profile = sp.load_profile(name)
        theirs, _ = libseccomp_program(LIB, profile, "x86_64", self.tables["x86_64"], self.known)
        read = self.tables["x86_64"]["read"]
        self.assertEqual(run(theirs, read, "x86_64"), sp.RET_ALLOW)
        self.assertNotEqual(run(theirs, read, "aarch64"), sp.RET_ALLOW)


OTHER_ARCHES = {
    "x86_64": (0xC00000B7, 0x40000003, 0x40000028, 0),
    "aarch64": (0xC000003E, 0x40000003, 0x40000028, 0),
}
RET_ALLOW_INSN = struct.pack("<HBBI", sp.RET_K, 0, 0, sp.RET_ALLOW)
RET_DENY_INSN = struct.pack("<HBBI", sp.RET_K, 0, 0, sp.RET_DENY)
RET_SENTINEL = 0x00050000 | 1  # EPERM, distinct from RET_ALLOW and RET_DENY
RET_SENTINEL_INSN = struct.pack("<HBBI", sp.RET_K, 0, 0, RET_SENTINEL)
ALL_SYSCALL_NRS = list(range(513)) + [1000, 4095]


def _new_libseccomp_ctx(lib, default_act: int, arch: str):
    token = AUDIT_ARCH[arch]
    ctx = lib.seccomp_init(default_act)
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    try:
        if token != lib.seccomp_arch_native():
            if lib.seccomp_arch_add(ctx, token) or lib.seccomp_arch_remove(ctx, lib.seccomp_arch_native()):
                raise RuntimeError(f"libseccomp cannot build for {arch}")
    except Exception:
        lib.seccomp_release(ctx)
        raise
    return ctx


def _export_libseccomp_ctx(lib, ctx) -> bytes:
    with tempfile.TemporaryFile() as f:
        if lib.seccomp_export_bpf(ctx, f.fileno()):
            raise RuntimeError("seccomp_export_bpf failed")
        f.seek(0)
        return f.read()


def _resolve_native_and_arch(lib, call: str, arch: str) -> tuple[int, int]:
    native = lib.seccomp_syscall_resolve_name(call.encode())
    target = lib.seccomp_syscall_resolve_name_arch(AUDIT_ARCH[arch], call.encode())
    if native == NR_SCMP_ERROR or target == NR_SCMP_ERROR:
        raise RuntimeError(f"libseccomp could not resolve {call} on {arch} (native={native}, target={target})")
    return native, target


def own_filter_libseccomp(lib, arch: str) -> tuple[bytes, dict[int, list]]:
    """Builds libseccomp's reference BPF for `own_filter::program()` on `arch`."""
    ctx = _new_libseccomp_ctx(lib, sp.RET_DENY, arch)
    conds_by_nr: dict[int, list] = {}
    try:
        for call, conds in OWN_FILTER_COMMON + OWN_FILTER_ARCH_ONLY[arch]:
            native, target = _resolve_native_and_arch(lib, call, arch)
            if not conds:
                rc = lib.seccomp_rule_add_exact_array(ctx, SCMP_ACT_ALLOW, native, 0, None)
                if rc:
                    raise RuntimeError(f"own_filter {call}: seccomp_rule_add_exact_array returned {rc}")
            else:
                conds_by_nr[target] = [(arg, mask, set(vals)) for arg, mask, vals in conds]
                choices = [[(arg, mask, v) for v in vals] for arg, mask, vals in conds]
                for combo in itertools.product(*choices):
                    cmps = (ArgCmp * len(combo))(
                        *[ArgCmp(arg, SCMP_CMP_MASKED_EQ, mask, v) for arg, mask, v in combo]
                    )
                    rc = lib.seccomp_rule_add_exact_array(ctx, SCMP_ACT_ALLOW, native, len(combo), cmps)
                    if rc:
                        raise RuntimeError(f"own_filter {call}: seccomp_rule_add_exact_array returned {rc}")
        return _export_libseccomp_ctx(lib, ctx), conds_by_nr
    finally:
        lib.seccomp_release(ctx)


def launcher_calls_for(kind: str, arch: str) -> list[str]:
    if kind == "launcher":
        return list(LAUNCHER_START_CALLS)
    pool = POOL_CALLS_COMMON + POOL_CALLS_ARCH_ONLY[arch]
    if kind == "pool-launcher":
        return list(LAUNCHER_START_CALLS) + pool
    if kind == "slot-launcher":
        return list(LAUNCHER_START_CALLS) + pool + list(SLOT_EXTRA_CALLS)
    raise ValueError(f"unknown launcher prefix kind: {kind}")


def launcher_prefix_libseccomp(lib, kind: str, arch: str) -> tuple[bytes, int]:
    """Builds libseccomp's reference BPF for `sandbox::{launcher,pool_launcher,slot_launcher}_prefix()`
    when stacked over a default-DENY tail."""
    ctx = _new_libseccomp_ctx(lib, sp.RET_DENY, arch)
    try:
        for call in launcher_calls_for(kind, arch):
            native, _ = _resolve_native_and_arch(lib, call, arch)
            rc = lib.seccomp_rule_add_exact_array(ctx, SCMP_ACT_ALLOW, native, 0, None)
            if rc:
                raise RuntimeError(f"{kind} {call}: seccomp_rule_add_exact_array returned {rc}")
        native_prl, target_prl = _resolve_native_and_arch(lib, "prlimit64", arch)
        cmps = (ArgCmp * 1)(ArgCmp(0, SCMP_CMP_EQ, 0, 0))
        rc = lib.seccomp_rule_add_exact_array(ctx, SCMP_ACT_ALLOW, native_prl, 1, cmps)
        if rc:
            raise RuntimeError(f"{kind} prlimit64: seccomp_rule_add_exact_array returned {rc}")
        return _export_libseccomp_ctx(lib, ctx), target_prl
    finally:
        lib.seccomp_release(ctx)


def service_filter_libseccomp(lib, arch: str) -> tuple[bytes, bytes, dict[int, list], int, bool]:
    """Builds libseccomp's reference programs for `service_filter::prefix()` on `arch`:
    - `deny_bpf`: default ALLOW, denying the three quota-escape ioctls and (on native arch)
      `file_setattr` (469).
    - `only_bpf`: default DENY, allowing the seven `Rule::Only` calls only when their low-32
      arguments match.
    """
    deny_ctx = _new_libseccomp_ctx(lib, SCMP_ACT_ALLOW, arch)
    only_ctx = _new_libseccomp_ctx(lib, sp.RET_DENY, arch)
    only_conds_by_nr: dict[int, list] = {}
    has_file_setattr = False
    try:
        native_ioctl, target_ioctl = _resolve_native_and_arch(lib, "ioctl", arch)
        for cmd in SERVICE_FILTER_DENY_IOCTLS:
            cmps = (ArgCmp * 1)(ArgCmp(1, SCMP_CMP_MASKED_EQ, MASK_U32, cmd))
            rc = lib.seccomp_rule_add_exact_array(deny_ctx, sp.RET_DENY, native_ioctl, 1, cmps)
            if rc:
                raise RuntimeError(f"service_filter ioctl {cmd:#x}: rc={rc}")
        # `file_setattr` (469, Linux 6.17) is not yet in older libseccomp name tables;
        # on the native arch libseccomp accepts raw syscall number 469 directly.
        if AUDIT_ARCH[arch] == lib.seccomp_arch_native():
            rc = lib.seccomp_rule_add_exact_array(deny_ctx, sp.RET_DENY, SYS_FILE_SETATTR, 0, None)
            if rc == 0:
                has_file_setattr = True

        for call, pairs in SERVICE_FILTER_ONLY.items():
            native, target = _resolve_native_and_arch(lib, call, arch)
            only_conds_by_nr[target] = [(arg, MASK_U32, {val}) for arg, val in pairs]
            cmps = (ArgCmp * len(pairs))(
                *[ArgCmp(arg, SCMP_CMP_MASKED_EQ, MASK_U32, val) for arg, val in pairs]
            )
            rc = lib.seccomp_rule_add_exact_array(only_ctx, SCMP_ACT_ALLOW, native, len(pairs), cmps)
            if rc:
                raise RuntimeError(f"service_filter {call}: rc={rc}")

        return (
            _export_libseccomp_ctx(lib, deny_ctx),
            _export_libseccomp_ctx(lib, only_ctx),
            only_conds_by_nr,
            target_ioctl,
            has_file_setattr,
        )
    finally:
        lib.seccomp_release(deny_ctx)
        lib.seccomp_release(only_ctx)


def service_ref_verdict(deny_bpf: bytes, only_bpf: bytes, only_nrs: set[int],
                        has_file_setattr: bool, nr: int, arch: str, args: tuple[int, ...] = ()) -> int:
    if nr in only_nrs:
        return run(only_bpf, nr, arch, args)
    if not has_file_setattr and nr == SYS_FILE_SETATTR:
        return sp.RET_DENY
    return run(deny_bpf, nr, arch, args)


def compare_own_filter(lib, ours: bytes, arch: str) -> list[str]:
    theirs, conds_by_nr = own_filter_libseccomp(lib, arch)
    shared = overlay_vectors(list(conds_by_nr.values()))
    out = []
    for nr in ALL_SYSCALL_NRS:
        vectors = [()]
        if nr in conds_by_nr or nr == 512:
            vectors += shared
        for args in vectors:
            a, b = run(ours, nr, arch, args), run(theirs, nr, arch, args)
            if a != b:
                out.append(f"own.bpf nr {nr} args {[hex(v) for v in args]}: ours {a:#x}, libseccomp {b:#x}")
    # Wrong architectures must be denied outright.
    read_nr = lib.seccomp_syscall_resolve_name_arch(AUDIT_ARCH[arch], b"read")
    for other_arch in OTHER_ARCHES[arch]:
        got = run_raw_arch(ours, read_nr, other_arch)
        if got != sp.RET_DENY:
            out.append(f"own.bpf wrong arch {other_arch:#x}: got {got:#x}, want {sp.RET_DENY:#x}")
    # x32 syscall numbers on x86_64 must be denied.
    if arch == "x86_64":
        for nr in [read_nr, *sorted(conds_by_nr)[:3]]:
            got = run(ours, nr | X32_BIT, arch)
            if got != sp.RET_DENY:
                out.append(f"own.bpf x32 nr {nr | X32_BIT:#x}: got {got:#x}, want {sp.RET_DENY:#x}")
    return out


def compare_launcher_prefix(lib, ours_prefix: bytes, kind: str, arch: str) -> list[str]:
    theirs, prl_nr = launcher_prefix_libseccomp(lib, kind, arch)
    with_deny = ours_prefix + RET_DENY_INSN
    with_sentinel = ours_prefix + RET_SENTINEL_INSN
    with_allow = ours_prefix + RET_ALLOW_INSN
    prl_args = [
        (0,), (1,), (2,), (4242,), (MASK_U32,),
        (1 << 32,), ((1 << 32) | 1,), (0xDEAD << 32,), (2**64 - 1,),
    ]
    out = []
    for nr in ALL_SYSCALL_NRS:
        vectors = prl_args if nr in (prl_nr, 512) else [()]
        for args in vectors:
            a, b = run(with_deny, nr, arch, args), run(theirs, nr, arch, args)
            if a != b:
                out.append(f"{kind}.bpf nr {nr} args {[hex(v) for v in args]}: ours {a:#x}, libseccomp {b:#x}")
            # Verify fall-through: every non-prefix call reaches the stacked program unchanged.
            s = run(with_sentinel, nr, arch, args)
            want_s = sp.RET_ALLOW if b == sp.RET_ALLOW else RET_SENTINEL
            if s != want_s:
                out.append(f"{kind}.bpf fallthrough nr {nr} args {[hex(v) for v in args]}: got {s:#x}, want {want_s:#x}")
    # Wrong architectures must be denied by the prefix itself, even over RET_ALLOW.
    read_nr = lib.seccomp_syscall_resolve_name_arch(AUDIT_ARCH[arch], b"read")
    for other_arch in OTHER_ARCHES[arch]:
        got = run_raw_arch(with_allow, read_nr, other_arch)
        if got != sp.RET_DENY:
            out.append(f"{kind}.bpf wrong arch {other_arch:#x}: got {got:#x}, want {sp.RET_DENY:#x}")
    return out


def compare_service_prefix(lib, ours_prefix: bytes, arch: str) -> list[str]:
    deny_bpf, only_bpf, only_conds, ioctl_nr, has_fsa = service_filter_libseccomp(lib, arch)
    only_nrs = set(only_conds)
    ioctl_conds = [(1, MASK_U32, set(SERVICE_FILTER_DENY_IOCTLS))]
    shared = overlay_vectors([*only_conds.values(), ioctl_conds])
    with_allow = ours_prefix + RET_ALLOW_INSN
    with_sentinel = ours_prefix + RET_SENTINEL_INSN
    out = []
    interesting = only_nrs | {ioctl_nr, SYS_FILE_SETATTR, 512}
    for nr in ALL_SYSCALL_NRS:
        vectors = [()] + (shared if nr in interesting else [])
        for args in vectors:
            a = run(with_allow, nr, arch, args)
            b = service_ref_verdict(deny_bpf, only_bpf, only_nrs, has_fsa, nr, arch, args)
            if a != b:
                out.append(f"service.bpf nr {nr} args {[hex(v) for v in args]}: ours {a:#x}, libseccomp {b:#x}")
            # Prefix must never return RET_ALLOW on its own: either DENY or fall through to sentinel.
            s = run(with_sentinel, nr, arch, args)
            want_s = sp.RET_DENY if b == sp.RET_DENY else RET_SENTINEL
            if s != want_s:
                out.append(f"service.bpf fallthrough nr {nr} args {[hex(v) for v in args]}: got {s:#x}, want {want_s:#x}")
    # Wrong architectures must be denied outright even over RET_ALLOW.
    read_nr = lib.seccomp_syscall_resolve_name_arch(AUDIT_ARCH[arch], b"read")
    for other_arch in OTHER_ARCHES[arch]:
        got = run_raw_arch(with_allow, read_nr, other_arch)
        if got != sp.RET_DENY:
            out.append(f"service.bpf wrong arch {other_arch:#x}: got {got:#x}, want {sp.RET_DENY:#x}")
    # x32 syscall numbers must be denied outright even over RET_ALLOW.
    for nr in [read_nr, ioctl_nr, *sorted(only_nrs)[:2]]:
        got = run(with_allow, nr | X32_BIT, arch)
        if got != sp.RET_DENY:
            out.append(f"service.bpf x32 nr {nr | X32_BIT:#x}: got {got:#x}, want {sp.RET_DENY:#x}")
    return out


@unittest.skipIf(LIB is None and os.environ.get("NL_LIBSECCOMP") != "required", "libseccomp.so.2 not found")
class InitLibseccompReference(unittest.TestCase):
    """Checks that libseccomp resolves every call named by the three Rust
    assemblers and builds working reference programs on both architectures."""

    def setUp(self):
        self.assertIsNotNone(LIB, "NL_LIBSECCOMP=required, and libseccomp.so.2 does not load")

    def test_reference_programs_build_on_both_architectures(self):
        for arch in sp.ARCHES:
            with self.subTest(arch=arch):
                own_bpf, own_conds = own_filter_libseccomp(LIB, arch)
                self.assertTrue(own_bpf)
                self.assertEqual(len(own_conds), 8)
                for kind in ("launcher", "pool-launcher", "slot-launcher"):
                    lbpf, prl = launcher_prefix_libseccomp(LIB, kind, arch)
                    self.assertEqual(run(lbpf, prl, arch, (0,)), sp.RET_ALLOW)
                    self.assertEqual(run(lbpf, prl, arch, (1,)), sp.RET_DENY)
                    self.assertEqual(run(lbpf, prl, arch, (1 << 32,)), sp.RET_DENY)
                deny_bpf, only_bpf, only_conds, ioctl_nr, has_fsa = service_filter_libseccomp(LIB, arch)
                self.assertEqual(len(only_conds), 7)
                for cmd in SERVICE_FILTER_DENY_IOCTLS:
                    self.assertEqual(run(deny_bpf, ioctl_nr, arch, (3, cmd)), sp.RET_DENY)
                self.assertEqual(run(deny_bpf, ioctl_nr, arch, (3, 0x541B)), sp.RET_ALLOW)
                if AUDIT_ARCH[arch] == LIB.seccomp_arch_native():
                    self.assertTrue(has_fsa)
                    self.assertEqual(run(deny_bpf, SYS_FILE_SETATTR, arch), sp.RET_DENY)


@unittest.skipIf(LIB is None and os.environ.get("NL_LIBSECCOMP") != "required", "libseccomp.so.2 not found")
@unittest.skipIf(
    not os.environ.get("NL_INIT_FILTERS_DIR") and os.environ.get("NL_INIT_FILTERS_REQUIRED") != "1",
    "NL_INIT_FILTERS_DIR not set (run via `cargo test --test seccomp` in init/)",
)
class InitFiltersAgainstLibseccomp(unittest.TestCase):
    """Compares the five classic-BPF programs compiled by `init filters`
    (from `own_filter.rs`, `service_filter.rs`, and `sandbox.rs`) against
    libseccomp across every syscall number 0..=512+ and exhaustive argument
    vectors (#271)."""

    def setUp(self):
        self.assertIsNotNone(LIB, "NL_LIBSECCOMP=required, and libseccomp.so.2 does not load")
        self.filters_dir = pathlib.Path(os.environ["NL_INIT_FILTERS_DIR"])
        self.arch = os.environ.get("NL_INIT_FILTERS_ARCH") or (
            "aarch64" if LIB.seccomp_arch_native() == AUDIT_ARCH["aarch64"] else "x86_64"
        )
        self.tables = sp.load_tables()
        self.known = set().union(*self.tables.values())

    def _read(self, name: str) -> bytes:
        return (self.filters_dir / name).read_bytes()

    def test_own_filter_matches_libseccomp(self):
        ours = self._read("own.bpf")
        mismatches = compare_own_filter(LIB, ours, self.arch)
        self.assertEqual(mismatches[:10], [], f"own.bpf ({self.arch}): {len(mismatches)} verdicts differ")

    def test_service_prefix_matches_libseccomp(self):
        ours = self._read("service.bpf")
        mismatches = compare_service_prefix(LIB, ours, self.arch)
        self.assertEqual(mismatches[:10], [], f"service.bpf ({self.arch}): {len(mismatches)} verdicts differ")

    def test_launcher_pool_and_slot_prefixes_match_libseccomp(self):
        for kind in ("launcher", "pool-launcher", "slot-launcher"):
            with self.subTest(prefix=kind, arch=self.arch):
                ours = self._read(f"{kind}.bpf")
                mismatches = compare_launcher_prefix(LIB, ours, kind, self.arch)
                self.assertEqual(
                    mismatches[:10], [], f"{kind}.bpf ({self.arch}): {len(mismatches)} verdicts differ"
                )

    def test_service_prefix_stacked_with_profiles_matches_libseccomp(self):
        prefix = self._read("service.bpf")
        deny_bpf, only_bpf, only_conds, ioctl_nr, has_fsa = service_filter_libseccomp(LIB, self.arch)
        only_nrs = set(only_conds)
        table = self.tables[self.arch]
        for name in ("felixd", "join", "felix-broker"):
            with self.subTest(profile=name, arch=self.arch):
                profile = sp.load_profile(name)
                svc_prog = sp.compile_profile(name, self.arch, tables=self.tables)
                stacked = prefix + svc_prog
                prof_ref, differ = libseccomp_program(LIB, profile, self.arch, table, self.known)
                self.assertEqual(differ, [])
                mismatches = []
                for nr in ALL_SYSCALL_NRS:
                    vectors = [()]
                    if nr in only_nrs:
                        vectors += [(0, 0), (1, 0), (0, 1), (1, 1), (1 << 32, 0), ((1 << 32) | 1, 0)]
                    elif nr == ioctl_nr:
                        vectors += [(3, cmd) for cmd in SERVICE_FILTER_DENY_IOCTLS] + [(3, 0x541B)]
                    for args in vectors:
                        got = run(stacked, nr, self.arch, args)
                        pref_v = service_ref_verdict(deny_bpf, only_bpf, only_nrs, has_fsa, nr, self.arch, args)
                        want = sp.RET_DENY if pref_v == sp.RET_DENY else run(prof_ref, nr, self.arch, args)
                        if got != want:
                            mismatches.append(f"{name} nr {nr} args {args}: got {got:#x}, want {want:#x}")
                self.assertEqual(mismatches[:10], [], f"{name} stacked ({self.arch}): {len(mismatches)} differ")

    def test_wrong_jump_offsets_in_each_rust_assembler_are_caught(self):
        # Corrupt one conditional jump offset in each of the 3 assemblers'
        # outputs and verify our libseccomp comparison catches every one.
        for name, check_fn in (
            ("own.bpf", lambda b: compare_own_filter(LIB, b, self.arch)),
            ("service.bpf", lambda b: compare_service_prefix(LIB, b, self.arch)),
            ("launcher.bpf", lambda b: compare_launcher_prefix(LIB, b, "launcher", self.arch)),
        ):
            with self.subTest(program=name):
                data = bytearray(self._read(name))
                prog = sp.decode(bytes(data))
                # Pick the first syscall-number JEQ (after the arch check).
                at = next(i for i in range(3, len(prog)) if prog[i][0] == sp.JMP_JEQ_K)
                code, jt, jf, k = prog[at]
                # Flip jf (or jt if jf is 0 and jt > 0) by +1 within bounds.
                if jf + 1 < len(prog) - at:
                    struct.pack_into("<HBBI", data, 8 * at, code, jt, jf + 1, k)
                else:
                    struct.pack_into("<HBBI", data, 8 * at, code, jt + 1, jf, k)
                self.assertNotEqual(check_fn(bytes(data)), [], f"corrupted jump in {name} went unseen")


if __name__ == "__main__":
    unittest.main()
