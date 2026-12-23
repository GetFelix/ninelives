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
SCMP_CMP_MASKED_EQ = 7
NR_SCMP_ERROR = -1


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


def run(data: bytes, nr: int, arch: str, args: tuple[int, ...] = ()) -> int:
    """Classic BPF over a seccomp_data, as the kernel runs a seccomp filter:
    every opcode libseccomp or image_seccomp emits, and a step limit."""
    prog = [struct.unpack_from("<HBBI", data, i) for i in range(0, len(data), 8)]
    args = tuple(args) + (0,) * (6 - len(args))
    seccomp_data = struct.pack("<iIQ6Q", nr, AUDIT_ARCH[arch], 0, *args)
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


if __name__ == "__main__":
    unittest.main()
