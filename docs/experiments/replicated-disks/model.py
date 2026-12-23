"""Every interleaving of the record protocol, up to small bounds: one volume, one block, two machines.
Writes are numbered, so "this copy has every answered write" is copy >= answered.
A VM that was replaced is never stopped here: its QEMU waits for its disk for as long as its machine is up.
  pypy3 model.py          the design, then each rule left out in turn (each must fail)
  pypy3 model.py wide N   the design alone, with the Nth of the wider bounds (0 to 2)
"""

import sys
import time
from collections import deque, namedtuple as T

S = T(
    "S",
    "epoch gen holder cur up copy gate h wire rq ans won opened nw cr to se "
    # the record's start and clean flag; the newest start and its machine; the starts whose QEMU is alive on
    # each machine; the highest start served so far and what the copy held then; service restarts so far
    "start clean new vms best bopen rs",
)
# h[m]: this machine's holder process, or None
H = T(
    "H", "epoch gen base mode may sess dirty op start"
)  # op: (kind, value, local done, remote: '' none, 's' sent, 'y' answered, 'n' failed, which start of the VM)
BOTH, HOLD, ONE, OPENING, ASKING, CLOSING = "both", "hold", "one", "opening", "asking", "closing"


def put(t, i, v):
    return t[:i] + (v,) + t[i + 1 :]


def first():
    return S(
        0,
        0,
        None,
        frozenset((0, 1)),
        (True, True),
        (0, 0),
        ((0, 0), (0, 0)),
        (None, None),
        frozenset(),
        frozenset(),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        True,
        (1, 0),
        (frozenset(), frozenset()),
        0,
        0,
        0,
    )


def check(
    writes=2, epochs=2, starts=2, crashes=1, timeouts=1, sessions=2, restarts=1, closes=False, broken=""
):
    bounds = (writes, epochs, starts, crashes, timeouts, sessions, restarts, closes)
    s0 = first()
    # Only hashes are kept, so a big run fits in memory; a failing one is
    # small enough to run again with its steps.
    for trace in (False, True):
        seen, came, q, hit = {hash(s0)}, {s0: None}, deque([s0]), None
        while q and not hit:
            s = q.popleft()
            for act, n, why in step(s, *bounds, broken):
                if why:
                    hit = (s, act + ": " + why)
                    break
                k = hash(n)
                if k not in seen:
                    seen.add(k)
                    q.append(n)
                    if trace:
                        came[n] = (s, act)
        if not hit:
            return len(seen), None
    s, path = hit[0], [hit[1]]
    while came[s]:
        s, a = came[s]
        path.append(a)
    return len(seen), path[::-1]


def tidy(s):
    """Forget messages nobody will act on or hear about, so equal futures are one state."""
    w = (
        frozenset(
            x
            for x in s.wire
            if s.gate[x[0]] == (x[1], x[2]) or (s.h[1 - x[0]] and s.h[1 - x[0]].sess == x[2])
        )
        if s.wire
        else s.wire
    )
    r = (
        frozenset(
            x
            for x in s.rq
            if x[0] == "open" or x[3] == s.gen and x[2] == s.epoch or (s.h[x[1]] and s.h[x[1]].epoch == x[2])
        )
        if s.rq
        else s.rq
    )
    return s if len(w) == len(s.wire) and len(r) == len(s.rq) else s._replace(wire=w, rq=r)


def serve(s, m, start, broken):
    """What changes when a disk is first offered to its VM, and what is wrong with that."""
    why = f"{'AB'[m]} serves a copy at {s.copy[m]} but {s.ans} was answered" if s.copy[m] < s.ans else None
    if start < s.best and not broken:  # left to the write check when a rule is out, to show the harm
        why = why or f"{'AB'[m]} serves start {start} after start {s.best} ran"
    k = dict(opened=s.copy[m], vms=put(s.vms, m, s.vms[m] | {start}))
    if start > s.best:
        k |= dict(best=start, bopen=s.copy[m])
    return why, k


def replay(acts, broken=""):
    """Follows one written-down order of events. Returns what is wrong at the end, or the event that cannot happen."""
    s = first()
    for act in acts:
        found = [
            (n, why)
            for a, n, why in step(s, 9, 9, 9, 9, 9, 9, 9, True, broken)
            if a.startswith(act) and "answer lost" not in a
        ]
        if not found:
            no = [
                a for a, n, w in step(s, 9, 9, 9, 9, 9, 9, 9, True, broken) if a.startswith("record refuses")
            ]
            return s, f'stops at "{act}": {no[0] if no else "cannot happen"}'
        s, why = found[0]
        if why:
            return s, why
    return s, "nothing wrong"


def step(s, W, E, ST, C, TO, SE, RS, CL, broken):
    out = []

    def go(act, why=None, **k):
        out.append((act, tidy(s._replace(**k)), why))

    for m in (0, 1):
        p, h, nm = 1 - m, s.h[m], "AB"[m]

        def seth(x, **k):
            return dict(h=put(s.h, m, x), **k)

        if s.new[0] < ST:  # someone decides the VM is to run here, rightly or not
            go(f"start {s.new[0] + 1} of the VM is placed on {nm}", new=(s.new[0] + 1, m))
        if s.up[m] and s.cr < C:
            go(
                f"{nm} dies",
                up=put(s.up, m, False),
                h=put(s.h, m, None),
                vms=put(s.vms, m, frozenset()),
                cr=s.cr + 1,
            )
        if not s.up[m]:
            go(f"{nm} returns", up=put(s.up, m, True))
            continue
        if h and h.mode != ASKING and s.rs < RS:
            go(f"{nm}'s service restarts, its QEMU waits", **seth(None), rs=s.rs + 1)
        # Open: ask the record, for a start placed here or for a QEMU that waits here.
        if h is None:
            for st in s.vms[m] | ({s.new[0]} if s.new[1] == m else set()):
                go(
                    f"{nm} asks to open for start {st}",
                    **seth(H(0, 0, 0, ASKING, False, 0, False, None, st)),
                    rq=s.rq | {("open", m, st, 0)},
                )
        if h is None:
            continue
        if h.mode == ASKING:
            if ("open", m, h.start, 0) not in s.rq:
                go(f"{nm} asks again to open for start {h.start}", rq=s.rq | {("open", m, h.start, 0)})
            continue
        if h.mode == CLOSING:
            r = ("close", m, h.epoch, h.gen)
            if r not in s.rq:
                go(f"{nm} asks to close, generation {h.gen}", rq=s.rq | {r})
            continue
        if h.mode == "fence":
            if h.epoch < s.gate[m][0]:
                go(f"{nm} refused at its own copy", **seth(None))
                continue
            if h.may:  # both copies count: not served until the peer or the record has confirmed this holder
                go(
                    f"{nm} fences its copy",
                    **seth(h._replace(mode=OPENING), gate=put(s.gate, m, (h.epoch, 0))),
                )
                continue
            why, k = serve(s, m, h.start, broken)
            go(
                f"{nm} fences its copy and serves start {h.start}",
                why,
                **seth(h._replace(mode=ONE), gate=put(s.gate, m, (h.epoch, 0)), won=h.epoch, **k),
            )
            continue
        # A session to the peer: the peer's gate moves in one step, or refuses.
        if h.mode in (ONE, OPENING) and not h.sess and s.up[p] and s.se < SE and h.epoch >= s.gate[p][0]:
            n = s.se + 1
            k = dict(se=n, gate=put(s.gate, p, (h.epoch, n)))
            if h.mode == OPENING:
                why, k2 = serve(s, m, h.start, broken)
                go(
                    f"{nm} connects, session {n}, and serves start {h.start}",
                    why,
                    **seth(h._replace(sess=n, mode=BOTH), **k, **k2),
                    won=max(s.won, h.epoch),
                )
            else:
                go(f"{nm} connects, session {n}", **seth(h._replace(sess=n), **k))
        # The guest writes the next number.
        if h.op is None and h.mode in (BOTH, ONE) and s.nw < W:
            n, send = s.nw + 1, h.sess and not h.dirty
            # One socket per start: only the QEMU this disk was opened for finds it.
            for st in s.vms[m] if broken == "socket" else (h.start,):
                go(
                    f"{nm} write {n} by start {st}",
                    nw=n,
                    **seth(
                        h._replace(op=("w", n, False, "s" if send else "", st), dirty=h.dirty or not send)
                    ),
                    wire=s.wire | {(p, h.epoch, h.sess, n)} if send else s.wire,
                )
        if h.op and h.op[0] == "w" and not h.op[2] and s.gate[m] != (h.epoch, 0) and broken != "own gate":
            go(f"{nm} is refused at its own copy", **seth(None))
        elif h.op and h.op[0] == "w" and not h.op[2]:
            go(
                f"{nm} write {h.op[1]} on its own copy",
                copy=put(s.copy, m, h.op[1]),
                **seth(h._replace(op=("w", h.op[1], True, *h.op[3:]))),
            )
        # Answer: own copy has it, the peer has it or no longer counts.
        if (
            h.op
            and h.op[0] == "w"
            and h.op[2]
            and (h.op[3] in ("y", "") or h.op[3] == "n")
            and h.mode in (BOTH, ONE)
        ):
            v = h.op[1]
            why = None
            if h.epoch < s.won and v > s.opened:
                why = f"{nm} answers {v} after epoch {s.won} opened without it"
            if h.op[4] < s.best and v > s.bopen:
                why = f"{nm} answers write {v} of start {h.op[4]}, which start {s.best} had replaced"
            go(f"{nm} answers {v}", why, ans=max(s.ans, v), **seth(h._replace(op=None)))
        # Catch up: copy the block, then writes wait for both, then ask to be counted.
        if h.op is None and h.mode == ONE and h.sess and h.dirty:
            go(
                f"{nm} copies {s.copy[m]} over",
                **seth(h._replace(op=("c", s.copy[m], True, "s", 0))),
                wire=s.wire | {(p, h.epoch, h.sess, s.copy[m])},
            )
        if h.op and h.op[0] == "c" and h.op[3] == "y":
            go(f"{nm} copy done", **seth(h._replace(op=None, dirty=False)))
        if h.op and h.op[0] == "c" and h.op[3] == "n":
            go(f"{nm} copy failed", **seth(h._replace(op=None, dirty=True)))
        if h.mode == ONE and h.sess and not h.dirty and h.op is None:
            go(f"{nm} caught up; writes wait for both", **seth(h._replace(mode=BOTH, may=True, base=h.gen)))
        if h.mode == BOTH and h.sess and h.base:
            g = h.gen if broken == "generation" else h.base
            go(
                f"{nm} asks to add, generation {g}",
                **seth(h._replace(base=0)),
                rq=s.rq | {("add", m, h.epoch, g)},
            )
        if broken == "generation" and h.base and not h.sess and h.mode == ONE:
            go(
                f"{nm} asks to add late, generation {h.gen}",
                **seth(h._replace(base=0)),
                rq=s.rq | {("add", m, h.epoch, h.gen)},
            )
        # Close: nothing is in flight and every copy that counts has flushed.
        if CL and h.op is None and not h.base and (h.mode == BOTH or h.mode == ONE and not h.sess):
            go(f"{nm} closes", **seth(h._replace(mode=CLOSING, sess=0)))
        # Losing the session: a timeout, or the peer is down.
        if h.sess and (s.to < TO or not s.up[p]):
            op = h.op and (h.op[:3] + ("n", h.op[4]) if h.op[3] == "s" else h.op)
            x = h._replace(
                sess=0,
                op=op,
                dirty=h.dirty or bool(op and op[3] == "n"),
                base=h.base if broken == "generation" else 0,
            )
            if h.may and broken != "hold":
                x = x._replace(mode=HOLD)
            elif h.may:
                x = x._replace(mode=ONE)
            go(f"{nm} loses the session", **seth(x), to=s.to + (1 if s.up[p] else 0))
        if h.may and not h.sess and (h.mode in (HOLD, OPENING) or broken == "hold"):
            r = ("drop", m, h.epoch, h.gen)
            if r not in s.rq:
                go(f"{nm} asks to drop, generation {h.gen}", rq=s.rq | {r})
    # The peer applies what arrives, if the session is still the one it knows.
    for w in s.wire:
        p, e, n, v = w
        m = 1 - p
        rest = s.wire - {w}
        h = s.h[m]
        if not s.up[p]:
            go("a message to a dead machine is lost", wire=rest)
            continue
        if s.gate[p] != (e, n) and broken != "fence":
            go(
                f"{'AB'[p]} refuses {v} from session {n}",
                wire=rest,
                h=s.h
                if not (h and h.sess == n)
                else put(
                    s.h,
                    m,
                    h._replace(
                        sess=0,
                        op=h.op and h.op[:3] + ("n", h.op[4]),
                        dirty=True,
                        mode=HOLD if h.may else h.mode,
                    ),
                ),
            )
            continue
        k = dict(wire=rest, copy=put(s.copy, p, v))
        if h and h.sess == n and h.op and h.op[1] == v and h.op[3] == "s":
            k["h"] = put(s.h, m, h._replace(op=h.op[:3] + ("y", h.op[4])))
        go(f"{'AB'[p]} applies {v} from session {n}", **k)
        if s.to < TO:
            go(
                f"{'AB'[p]} applies {v} from session {n}, answer lost",
                to=s.to + 1,
                wire=rest,
                copy=put(s.copy, p, v),
            )
    # The record decides requests in any order, however late; answers may be lost, and are read back.
    for r in s.rq:
        op, m, e, g = r
        h = s.h[m]
        rest = s.rq - {r}
        if op == "open":
            mine = h and h.mode == ASKING and h.start == e  # e is the start here
            ok = m in s.cur
            if broken != "start":
                ok = ok and s.new == (e, m) and (e != s.start or s.holder == m)
            if not ok:
                go(
                    f"record refuses {'AB'[m]}'s open for start {e}",
                    rq=rest,
                    h=put(s.h, m, None) if mine else s.h,
                )
            elif s.epoch < E:
                cur = s.cur if s.clean else frozenset((m,))
                n = s.epoch + 1
                k = dict(rq=rest, epoch=n, gen=s.gen + 1, holder=m, cur=cur, start=e)
                k["clean"] = broken == "clean" and s.clean
                what = f"record: epoch {n} for {'AB'[m]}, start {e}, current {sorted('AB'[c] for c in cur)}"
                if s.to < TO or not mine:
                    go(what + ", answer lost", **k, to=s.to + bool(mine))
                if mine:
                    both = 1 - m in cur
                    x = H(n, s.gen + 1, 0, "fence", both, 0, not both and broken != "compare", None, e)
                    go(what, **k, h=put(s.h, m, x))
            continue
        mine = h and h.epoch == e
        if s.holder != m or s.epoch != e:
            go(
                f"record refuses {op} from {'AB'[m]} at epoch {e}",
                rq=rest,
                h=put(s.h, m, None) if mine else s.h,
            )
            continue
        if s.gen != g:
            k = dict(rq=rest)
            if mine and op in ("drop", "close"):
                k["h"] = put(s.h, m, h._replace(gen=s.gen))
            go(f"record refuses {op} at generation {g}, now {s.gen}", **k)
            continue
        cur = {"drop": s.cur - {1 - m}, "add": s.cur | {1 - m}, "close": s.cur}[op]
        k = dict(rq=rest, gen=g + 1, cur=cur, clean=op == "close")
        if s.to < TO or not mine:
            go(
                f"record: {op} from {'AB'[m]}, current {sorted('AB'[c] for c in cur)}, answer lost",
                **dict(k, to=s.to + bool(mine)),
            )
        if mine:
            x = h._replace(gen=g + 1)
            why = None
            if op == "drop":
                if h.mode == OPENING:
                    why, k2 = serve(s, m, h.start, broken)
                    k |= dict(k2, won=max(s.won, e))
                x = x._replace(may=False, mode=ONE)
            if op == "close":
                x = None
            go(
                f"record: {op} from {'AB'[m]}, current {sorted('AB'[c] for c in cur)}",
                why,
                **dict(k, h=put(s.h, m, x)),
            )
    # In step, with nothing in flight, the two copies are the same.
    for m in (0, 1):
        x, p = s.h[m], 1 - m
        if x and x.mode == BOTH and x.sess and x.op is None and s.copy[m] != s.copy[p]:
            if s.gate[m] == (x.epoch, 0) and s.gate[p] == (x.epoch, x.sess):
                out.append((f"{'AB'[m]} is in step", s, f"but the copies are at {s.copy[0]} and {s.copy[1]}"))
    # What the record calls current must have every answered write.
    for c in s.cur:
        if (
            s.copy[c] < s.ans
            and not any(x and x.mode in ("fence", OPENING) for x in s.h)
            and s.won == s.epoch
        ):
            out.append(
                (f"record calls {'AB'[c]} current", s, f"it is at {s.copy[c]} and {s.ans} was answered")
            )
            break
    return out


RULES = dict(writes=2, epochs=2, starts=2, crashes=1, timeouts=1, sessions=2, restarts=0)
STARTS = dict(writes=2, epochs=3, starts=3, crashes=0, timeouts=0, sessions=2, restarts=1)
CLOSE = dict(writes=2, epochs=3, starts=3, crashes=1, timeouts=0, sessions=2, restarts=0, closes=True)
WITHOUT = dict.fromkeys(["hold", "fence", "own gate", "generation", "compare"], RULES)
WITHOUT |= {"start": STARTS, "socket": STARTS, "clean": CLOSE}
WIDE = [
    dict(writes=2, epochs=3, starts=3, crashes=1, timeouts=1, sessions=2, restarts=1),
    dict(writes=2, epochs=3, starts=2, crashes=0, timeouts=0, sessions=3, restarts=1, closes=True),
    dict(writes=2, epochs=4, starts=2, crashes=0, timeouts=1, sessions=3, restarts=2),
]
# A VM is replaced, its machine's copy catches up and counts again, and then that machine's service restarts
# while the replaced VM's QEMU still waits for its disk.
REPLACED = """A asks to open for start 1
record: epoch 1 for A
A fences its copy
A connects, session 1
A write 1 by start 1
A write 1 on its own copy
B applies 1 from session 1
A answers 1
start 2 of the VM is placed on B
B asks to open for start 2
record: epoch 2 for B
B fences its copy and serves start 2
B write 2 by start 2
B write 2 on its own copy
B answers 2
B connects, session 2
B copies 2 over
A applies 2 from session 2
B copy done
B caught up
B asks to add
record: add from B, current ['A', 'B']
A's service restarts, its QEMU waits
A asks to open for start 1
record: epoch 3 for A, start 1
A fences its copy and serves start 1
A write 3 by start 1
A write 3 on its own copy
A answers 3""".splitlines()


def show(name, bounds, broken=""):
    t = time.time()
    n, path = check(broken=broken, **bounds)
    given = ", ".join(f"{k} {int(v)}" for k, v in bounds.items())
    print(
        f"{name} ({given}): {n} states, {time.time() - t:.0f} s, {'FAILS after:' if path else 'no violation'}"
    )
    if path:
        print("\n".join("    " + x for x in path))
    sys.stdout.flush()


if __name__ == "__main__":
    if sys.argv[1:2] == ["wide"]:  # the design only, one of the wider bounds
        show("the design", WIDE[int(sys.argv[2])])
        sys.exit()
    print("a replaced VM asks for its disk again, as designed:", replay(REPLACED)[1])
    print("the same without starts:", replay(REPLACED, "start")[1])
    for b in (RULES, STARTS, CLOSE):
        show("the design", b)
    for rule, b in WITHOUT.items():
        show("without " + rule, b, rule)
