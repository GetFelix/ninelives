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


def arg_vectors(conds: list) -> list[tuple[int, ...]]:
    """Arguments that each condition allows, and arguments that break one
    condition at a time: a value next to an allowed one, another high word,
    the bits outside the mask set, and zero."""
    base = [0] * 6
    for arg, _mask, values in conds:
        base[arg] = min(values)
    out = {tuple(base)}
    for i, (arg, mask, values) in enumerate(conds):
        tries = set(values) | {0, mask, 2**64 - 1}
        for v in values:
            tries |= {v ^ 1, (v + 1) % 2**64, (v - 1) % 2**64, v ^ (1 << 32), v ^ (1 << 63),
                      v | (~mask % 2**64)}
        for t in tries:
            vec = list(base)
            vec[arg] = t
            out.add(tuple(vec))
        # Every allowed value of this condition with the others at their first.
        for v in values:
            vec = list(base)
            vec[arg] = v
            out.add(tuple(vec))
    return sorted(out)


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
        rules = dict(sp.rules_for(profile, table, self.known, name))
        numbers = sorted(set(table.values()) | {max(table.values()) + n for n in (1, 2, 100)} | {1000, 4095})
        mismatches = []
        for nr in numbers:
            vectors = [()]
            for conds in rules.get(nr, []):
                vectors += arg_vectors(conds)
            for args in vectors:
                a, b = run(ours, nr, arch, args), run(theirs, nr, arch, args)
                if a != b:
                    mismatches.append(f"nr {nr} args {[hex(v) for v in args]}: ours {a:#x}, libseccomp's {b:#x}")
        self.assertEqual(mismatches[:10], [], f"{name} ({arch}): {len(mismatches)} verdicts differ")

    def test_every_profile_on_both_architectures(self):
        for name in sp.profile_names():
            for arch in sp.ARCHES:
                with self.subTest(profile=name, arch=arch):
                    self.compare(name, arch)

    def test_a_wrong_jump_is_caught(self):
        # The comparison is only worth having if a broken program fails it:
        # point the first allowed call's jump one instruction too far.
        name, arch = sp.profile_names()[0], "x86_64"
        ours = bytearray(sp.compile_profile(name, arch, tables=self.tables))
        code, jt, jf, k = struct.unpack_from("<HBBI", ours, 8)
        self.assertEqual(code, sp.JMP_JEQ_K)
        struct.pack_into("<HBBI", ours, 8, code, jt, jf + 1, k)
        nr = k
        profile = sp.load_profile(name)
        theirs, _ = libseccomp_program(LIB, profile, arch, self.tables[arch], self.known)
        table = self.tables[arch]
        differ = [n for n in sorted(set(table.values()))
                  if run(bytes(ours), n, arch) != run(theirs, n, arch)]
        self.assertNotEqual(differ, [], f"a broken jump at call {nr} went unseen")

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
