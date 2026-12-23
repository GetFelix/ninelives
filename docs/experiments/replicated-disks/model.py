"""Every interleaving of the record protocol, up to small bounds: one volume, one block, two machines.
Writes are numbered, so "this copy has every answered write" is copy >= answered.
  pypy3 model.py       the design, then each rule left out in turn (each must fail)
  pypy3 model.py big   the design alone, with wider bounds
"""

import sys
import time
from collections import deque, namedtuple as T

S = T("S", "epoch gen holder cur up copy gate h wire rq ans won opened nw cr to se")
# h[m]: this machine's holder process, or None
H = T(
    "H", "epoch gen base mode may sess dirty op"
)  # op: (kind, value, local done, remote: '' none, 's' sent, 'y' answered, 'n' failed)
BOTH, HOLD, ONE, OPENING = "both", "hold", "one", "opening"


def put(t, i, v):
    return t[:i] + (v,) + t[i + 1 :]


def check(writes=2, epochs=2, crashes=2, timeouts=3, sessions=4, broken=""):
    s0 = S(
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
    )
    # Only hashes are kept, so a big run fits in memory; a failing one is
    # small enough to run again with its steps.
    for trace in (False, True):
        seen, came, q, hit = {hash(s0)}, {s0: None}, deque([s0]), None
        while q and not hit:
            s = q.popleft()
            for act, n, why in step(s, writes, epochs, crashes, timeouts, sessions, broken):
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
            x for x in s.rq if x[3] == s.gen and x[2] == s.epoch or (s.h[x[1]] and s.h[x[1]].epoch == x[2])
        )
        if s.rq
        else s.rq
    )
    return s if len(w) == len(s.wire) and len(r) == len(s.rq) else s._replace(wire=w, rq=r)


def serve(s, m):
    return f"{'AB'[m]} serves a copy at {s.copy[m]} but {s.ans} was answered" if s.copy[m] < s.ans else None


def step(s, W, E, C, TO, SE, broken):
    out = []

    def go(act, why=None, **k):
        out.append((act, tidy(s._replace(**k)), why))

    for m in (0, 1):
        p, h, nm = 1 - m, s.h[m], "AB"[m]

        def seth(x, **k):
            return dict(h=put(s.h, m, x), **k)

        if s.up[m] and s.cr < C:
            go(f"{nm} dies", up=put(s.up, m, False), h=put(s.h, m, None), cr=s.cr + 1)
        if not s.up[m]:
            go(f"{nm} returns", up=put(s.up, m, True))
        if not s.up[m]:
            continue
        # Open: the record decides, then the fence on this machine's own copy, then serving.
        if h is None and m in s.cur and s.epoch < E:
            clean = s.epoch == 0
            cur = s.cur if clean else frozenset((m,))
            e = s.epoch + 1
            go(
                f"{nm} opens at epoch {e}",
                **seth(
                    H(e, s.gen + 1, 0, "fence", p in cur, 0, not clean and broken != "compare", None),
                    epoch=e,
                    gen=s.gen + 1,
                    holder=m,
                    cur=cur,
                ),
            )
        if h is None:
            continue
        if h.mode == "fence":
            if h.epoch < s.gate[m][0]:
                go(f"{nm} refused at its own copy", **seth(h._replace(mode="over")))
                continue
            if h.may:  # both copies count: not served until the peer or the record has confirmed this holder
                go(
                    f"{nm} fences its copy",
                    **seth(h._replace(mode=OPENING), gate=put(s.gate, m, (h.epoch, 0))),
                )
                continue
            go(
                f"{nm} fences its copy and serves",
                serve(s, m),
                **seth(
                    h._replace(mode=ONE), gate=put(s.gate, m, (h.epoch, 0)), won=h.epoch, opened=s.copy[m]
                ),
            )
            continue
        # A session to the peer: the peer's gate moves in one step, or refuses.
        if h.mode in (ONE, OPENING) and not h.sess and s.up[p] and s.se < SE and h.epoch >= s.gate[p][0]:
            n = s.se + 1
            k = dict(se=n, gate=put(s.gate, p, (h.epoch, n)))
            if h.mode == OPENING:
                go(
                    f"{nm} connects, session {n}, and serves",
                    serve(s, m),
                    **seth(h._replace(sess=n, mode=BOTH), **k),
                    won=max(s.won, h.epoch),
                    opened=s.copy[m],
                )
            else:
                go(f"{nm} connects, session {n}", **seth(h._replace(sess=n), **k))
        # The guest writes the next number.
        if h.op is None and h.mode in (BOTH, ONE) and s.nw < W:
            n, send = s.nw + 1, h.sess and not h.dirty
            go(
                f"{nm} write {n}",
                nw=n,
                **seth(h._replace(op=("w", n, False, "s" if send else ""), dirty=h.dirty or not send)),
                wire=s.wire | {(p, h.epoch, h.sess, n)} if send else s.wire,
            )
        if h.op and h.op[0] == "w" and not h.op[2] and s.gate[m] != (h.epoch, 0) and broken != "own gate":
            go(f"{nm} is refused at its own copy", **seth(h._replace(mode="over", sess=0, op=None)))
        elif h.op and h.op[0] == "w" and not h.op[2]:
            go(
                f"{nm} write {h.op[1]} on its own copy",
                copy=put(s.copy, m, h.op[1]),
                **seth(h._replace(op=("w", h.op[1], True, h.op[3]))),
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
            go(f"{nm} answers {v}", why, ans=max(s.ans, v), **seth(h._replace(op=None)))
        # Catch up: copy the block, then writes wait for both, then ask to be counted.
        if h.op is None and h.mode == ONE and h.sess and h.dirty:
            go(
                f"{nm} copies {s.copy[m]} over",
                **seth(h._replace(op=("c", s.copy[m], True, "s"))),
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
        # Losing the session: a timeout, or the peer is down.
        if h.sess and (s.to < TO or not s.up[p]):
            op = h.op and (h.op[:3] + ("n",) if h.op[3] == "s" else h.op)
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
                        sess=0, op=h.op and h.op[:3] + ("n",), dirty=True, mode=HOLD if h.may else h.mode
                    ),
                ),
            )
            continue
        k = dict(wire=rest, copy=put(s.copy, p, v))
        if h and h.sess == n and h.op and h.op[1] == v and h.op[3] == "s":
            k["h"] = put(s.h, m, h._replace(op=h.op[:3] + ("y",)))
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
        mine = h and h.epoch == e
        rest = s.rq - {r}
        if s.holder != m or s.epoch != e:
            go(
                f"record refuses {op} from {'AB'[m]} at epoch {e}",
                rq=rest,
                h=put(s.h, m, h._replace(mode="over", sess=0, op=None)) if mine else s.h,
            )
            continue
        if s.gen != g:
            k = dict(rq=rest)
            if mine and op == "drop":
                k["h"] = put(s.h, m, h._replace(gen=s.gen))
            go(f"record refuses {op} at generation {g}, now {s.gen}", **k)
            continue
        cur = s.cur - {1 - m} if op == "drop" else s.cur | {1 - m}
        k = dict(rq=rest, gen=g + 1, cur=cur)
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
                    why = serve(s, m)
                    k |= dict(won=max(s.won, e), opened=s.copy[m])
                x = x._replace(may=False, mode=ONE)
            go(
                f"record: {op} from {'AB'[m]}, current {sorted('AB'[c] for c in cur)}",
                why,
                **dict(k, h=put(s.h, m, x)),
            )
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


if __name__ == "__main__":
    b = dict(writes=2, epochs=2, crashes=1, timeouts=1, sessions=2)
    if sys.argv[1:] == ["big"]:  # the design only, wider: a few minutes under pypy3
        for wide in (
            dict(writes=2, epochs=3, crashes=1, timeouts=1, sessions=3),
            dict(writes=2, epochs=2, crashes=1, timeouts=2, sessions=3),
        ):
            print(wide, check(**wide))
        sys.exit()
    for br in ["", "hold", "fence", "own gate", "generation", "compare"]:
        t = time.time()
        n, path = check(broken=br, **b)
        print(
            f"{'the design' if not br else 'without ' + br}: {n} states, {time.time() - t:.0f} s, "
            + ("no violation" if not path else "FAILS after:")
        )
        if path:
            print("\n".join("    " + x for x in path))
