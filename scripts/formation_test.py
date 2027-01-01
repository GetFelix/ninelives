#!/usr/bin/env python3
"""Machines form a NineLives cluster and join it by themselves (#6;
formation.md, slice 5; join.md, "Test plan").

  formation_test.py run --image PRODUCTION.raw --issuer-image ISSUER.raw
                        --ceremony-bin nl-test-ceremony --fx-bin fx
                        --felixd felixd --admission admission.wasm --out DIR
                        [--felixctl IMAGE@sha256:...] [--work DIR]
                        [--founders 1|3|5] [--storage N]
  formation_test.py vms --work DIR --out DIR --qemu Q --ovmf-code F --ovmf-vars F
                                                  (inside the pinned container; run starts it)

`run`, as root on a Linux host with docker and KVM, boots the issuer image
and the production image on one bridge, nlbr0 10.77.0.1/24, as an operator
would bring up a cluster, with nothing planted on any disk but what the
operator's tools write there:

  1. nl-test-ceremony makes throwaway roots and the two provisioning
     requests, the issuer's onto the issuer disk's config partition and
     nl-people's onto its ninelives-people partition (issuer.md,
     "Provisioning an issuer" and "`nl-people` beside the issuer"). The
     issuer boots, both make their keys and show their blocks on the
     console; the ceremony reads each block from the console's records and
     signs its answer.
  2. The issuer is powered off, each answer goes onto its partition, and it
     boots again: provisioning takes the answers, and the issuer serves on
     10.77.0.2:7443 and nl-people on 10.77.0.2:7444.
  3. As the ceremony's operator, over the issuer's port: a core token with
     its fixed address for each founding core machine, then Form with the
     founders in member order (formation.md, "The founding set").
  4. Each token's join config goes onto its machine's config partition
     (join.md, "Who writes it"), and the founders boot. Each core join is
     held for approval: its console shows the fingerprint, and the operator
     approves the token with it (join.md, "Core joins wait for an
     operator").
  5. The machines do the rest by themselves: the control planes form their
     Raft group, `form` makes the cluster tenant, the renewal helpers
     exchange assertions for Felix tokens, and the brokers register at the
     addresses their tokens gave them.
  6. The operator gets a People certificate from nl-people (Certify, as
     `fx` does: sign-in.md, "Operators' certificates") and, from the host,
     offers it in a TLS handshake to each listener on TCP (sign-in.md, I7).
  7. With fx, as an operator does (formation.md, "Operators' Felix
     access"): `fx cluster token` gets the operator's People certificate and
     Felix token; `fx issuer make-token storage` writes each storage
     machine's node grant at the control plane and makes its token, and the
     storage machines boot and join, after formation (formation.md, "A
     storage machine joined after formation"); once each storage broker is
     registered, `fx cluster init` runs `felixd init` with felixd's release
     and an admission module built from its source.
  8. As that operator, with felixctl's pinned image: the first storage
     machine's felixd is in felixd's nodes cache, and a record published to
     a new stream through the storage brokers is read back.

Each machine's NIC is a tap on the bridge with a MAC whose last byte is its
address's: the issuer is 10.77.0.2, core machine N 10.77.0.(10+N) and
storage machine N 10.77.0.(20+N), each leased its address by the DHCP
server on the bridge (scripts/dhcp_server.py) and applied by the image's
network service (network.md). The addresses in the tokens are the same, so
a machine's fixed address is the one its lease gives it.

qemu runs in the pinned container (`vms`, through boot-run.sh formation)
with the host's network, and boots, powers off or stops each machine when
the host leaves a file asking for it in the shared directory's ctl/.

It passes when, from each console's init records and from what the
machines wrote on their data partitions:

  - every join exited 0 (after any number of 75s, never 78), and every
    config partition reads all zeros afterwards;
  - every core join waited for approval with a fingerprint on its console,
    and the operator's Approve with it was done;
  - every core machine's `form` exited 0 and wrote form/formed: one
    founder made the cluster tenant (Felix's 200) and every other found it
    made already (409, already_initialized), so the founders share one Raft
    store and its leader took the bootstrap;
  - the cluster's choice for the bootstrap listener after formation
    (--bootstrap-listener; formation.md, "The bootstrap listener after
    formation") reached every machine's join/env, from the request with
    `off` and from the join's own default with `on`, and with `off` every
    core machine's `form` wrote form/bootstrap-off, which the init reads at
    the control plane's next boot; with `on` none did;
  - each machine's join/env gives its broker the address its token named,
    and each founder's broker logged that it registered with the control
    plane at that address;
  - every broker's renewal helper exchanged an assertion for Felix tokens,
    and so did felixd's on each storage machine; a founder's felixd got at
    least as far as Felix's "no permissions": its role had none until
    `felixd init`;
  - the People certificate completes a handshake at each founder's
    control-plane API, which reads trust/client-ca.pem (the cluster root
    and the People root the join wrote: join.md, J5), and is refused for
    its CA at the issuer's port (Renew and every other command), at
    nl-people's and at each founder's Raft port (I7). The brokers' client
    and internal listeners are QUIC, which this host has no client for;
    the init's config check holds trust/client-ca.pem to their client CA
    settings and the API's (init/src/config/felix.rs);
  - fx's make-token wrote each storage machine's grant, `node.manage` over
    its node for its own role and that role's grouping, and nothing else;
    each storage broker registered (the control plane answers for its node,
    and its own output says so at its address); `fx cluster init` exited 0;
    the first storage machine's felixd took its tokens and wrote itself to
    felixd's nodes cache; and the record came back;
  - a machine cannot grant: the first storage machine is powered off once
    all the rest is checked, and its broker's own control-plane token and
    client certificate, from its data partition, are refused (403) when
    they try to write a rule or a grouping at a founder's control plane
    (formation.md, "A storage machine joined after formation": only the
    operator role holds those rights);
  - S20's refused joins, each on a fresh machine of its own whose address
    the issuer's output names (join.md, "Test plan"): the first storage
    machine's config again after it joined, a token made with a one-minute
    lifetime and used after it, that config with a token id the issuer
    never made, and that config pinning the cluster root for the issuer.
    The first three fail for good with the issuer's one refusal for that
    machine (Reused, Expired, UnknownToken), and a second boot stops at
    once and asks the issuer nothing; the fourth only retries (75), and the
    issuer hears no Join from it, since the token goes only to an issuer
    under the root the config pins;
  - a clean shutdown keeps what Felix acknowledged (#48): the first storage
    machine takes records on a stream of its own one by one, and
    after five are acknowledged its power button is pressed while more are
    sent. Its next boot calls that shutdown `clean` (every service exited on
    its own before its deadline, then the sync), and every acknowledged
    record is read back.

With --leaf-lifetime-s N, the renewal run (#63; renew.md, slice 5): the
issuer is a development one (core joins need no approval) that signs leaves
of N seconds, the refused joins and the clean shutdown are left out, and
after the operator's steps every machine stays up until three quarters of
N plus a margin past the last join. Then every renewal helper the
production image runs on a machine's role (renew-* in its init config) must
have said `renewed`, and none that its certificate ran out.

Not waited for, and listed as `waiting` in the result: the founders'
felixd. Their renewal helpers were refused before `felixd init` and wait up
to an hour between tries (formation.md, "how soon felixd starts after
`felixd init`"), so the run checks felixd on the storage machine, which
joined just before it.

Once the machines are down, each one's service output, which the init keeps
on its data partition, is copied to DIR/<machine>/, and the bootstrap token
is taken out of the copy of join/env. The result is one `formation-result:`
line, and the exit status is 0 only if every check held.

Every key here is made for this run and is worth nothing outside it.
"""

import argparse
import base64
import contextlib
import dataclasses
import hashlib
import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import boot_image as bi  # noqa: E402
import check_image as ci  # noqa: E402
import dhcp_server  # noqa: E402
import join_test as jt  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
NETWORK = "10.77.0"
BRIDGE = "nlbr0"
PREFIX = 24
HOST = f"{NETWORK}.1"
ISSUER = "issuer"
ISSUER_BYTE = 2
ISSUER_NAME = "issuer.formation-test.example"
ISSUER_PORT = 7443
# The cluster's name: its Raft group (FELIX_RAFT_CLUSTER_ID) and its tenant
# (FELIX_AUTH_TENANT).
CLUSTER = "formation-test"
# The production image's ports (images/production/init.toml): the storage
# broker's client port (FELIX_QUIC_BIND), every broker's internal port
# (FELIX_INTERNAL_BIND), and the control plane's API.
CLIENT_PORT, INTERNAL_PORT, API_PORT, RAFT_PORT = 5000, 5001, 8443, 9444
FOUNDERS = (1, 3, 5)
# The init's services (images/production/init.toml, images/issuer/init.toml).
JOIN, FORM, PROVISION, SERVE = "join", "form", "nl-issuer", "nl-issuer-serve"
# nl-people beside the issuer: its services, its provisioning partition, its
# block's first line and its port (images/issuer/init.toml; issuer.md).
PEOPLE, PEOPLE_SERVE, PEOPLE_PARTITION, PEOPLE_PORT = "nl-people", "nl-people-serve", "ninelives-people", 7444
ISSUER_HEADER, PEOPLE_HEADER = "nl-issuer provisioning block", "nl-people provisioning block"
# What a listener that refuses a certificate for its CA answers in TLS
# (rustls: an issuer it does not trust, or a chain it does not take), as
# Python's ssl names the alert.
CERT_ALERTS = ("UNKNOWN_CA", "BAD_CERTIFICATE", "CERTIFICATE_UNKNOWN", "ACCESS_DENIED")
# How long a probe waits for a listener's answer.
PROBE_TIMEOUT = 10
BROKER = {"core": "broker", "storage": "broker-storage"}
# The renewal helpers that exchange an assertion for Felix tokens, by role
# (felix-tokens.md), and the line nl-renew says when one does (join/src/renewd.rs).
EXCHANGERS = {"core": ("renew-broker", "renew-felixd"), "storage": ("renew-broker", "renew-felixd")}
EXCHANGED = "exchanged an assertion for new Felix tokens"
# Felix refuses an exchange that would give a token with no permissions
# (felix-controlplane-service, auth/exchange.rs, mint_for_assertion), and
# felixd's node role has none until `felixd init` (formation.md, "The
# seed"). Felix says so only after it took the assertion, the issuer's keys
# and the client certificate, so it shows the rest of the exchange works.
NO_FELIXD_GRANTS = re.compile(r"the control plane answered 403: .*no permissions")
# What nl-form writes to form/formed (join/src/formation.rs): Felix's 200,
# and its 409 already_initialized.
MADE, EXISTS = "made the cluster tenant", "the cluster tenant exists already"
# What the broker logs once the control plane takes its registration
# (felix-broker-service, cluster/membership.rs, Felix 0.8.1).
REGISTERED = "registered with the control plane"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# nl-test-ceremony make-token's line (issuer/src/bin/nl-test-ceremony.rs).
MADE_TOKEN = re.compile(r"^made (core|storage|worker) token ([0-9a-f]{32}) for node (\S+);")
WAITING = [
    "the founders' felixd takes its tokens and registers: their renewal helpers were refused before `felixd init` "
    "and back off up to an hour (formation.md, open point on how soon felixd starts), so only the storage "
    "machine's felixd is checked",
]
# What fx's make-token prints for a storage machine's grant
# (tools/fx/src/controlplane.rs, grant_text).
FX_GRANTED = "granted node.manage over node:{n} to role:node-{n}, and role:node-{n} to group:{iss}#node-{n} at the control plane"
# The provisioning answer's layout and its cluster root's tag
# (issuer/src/provision.rs, frame and answer_tag), for fx's --ca-file.
ANSWER_MAGIC, ANSWER_CLUSTER_ROOT = b"NLISSA01", 5
# felixd's namespace and the cache its nodes write themselves to
# (felixd's crates/core/src/names.rs), and the stream the client check
# makes, in a namespace of its own.
FELIXD_NAMESPACE, NODES_CACHE = "default", "nodes"
CHECK_NAMESPACE, CHECK_STREAM = "formation-check", "probe"
# How long a storage machine has to join and register after it boots, and
# its felixd to write its node after `felixd init`: its renewal helper was
# refused before init and tries again after 60, 120, then 240 s
# (join/src/felixtoken.rs, backoff).
STORAGE_TIMEOUT, FELIXD_TIMEOUT, FELIXCTL_TIMEOUT = 600, 900, 120
# Felix's refusal of a registration without node.manage over the node
# (felix-controlplane-service, api/nodes.rs, require_node_manage).
NO_NODE_GRANT = "missing node.manage"
# A machine's own control-plane credential: its broker's refresh token and
# the client certificate it is bound to (images/production/init.toml, the
# broker's FELIX_NODE_REFRESH_TOKEN_FILE and FELIX_CONTROLPLANE_CLIENT_*), and
# the cluster root its control plane's certificate chains to. The token beside
# it, node.jwt, is the exchange's: it ends with its assertion, a minute after
# it was made, and the broker keeps the ones after it in memory.
MACHINE_REFRESH, MACHINE_CERT, MACHINE_KEY, CLUSTER_CA = (
    "credentials/broker/node-refresh.jwt", "credentials/broker/cp-client.pem",
    "credentials/broker/cp-client.key", "trust/cluster.pem")
# Memory: a core machine runs a control plane and a broker, the issuer one program.
MEMORY_MIB = {"issuer": 1024, "core": 2048, "storage": 2048, "refused": 1024}
# The container's setup, a boot to the block or to serving, all joins, the
# founders' bootstrap, then the settle: a renewal helper checks its tokens
# each minute while the cluster has not formed, and an exchange refused
# after that waits 60 s, then 120 s (join/src/felixtoken.rs, backoff), so
# the brokers have their tokens and register within it.
PREPARE_TIMEOUT, ISSUER_TIMEOUT, JOIN_TIMEOUT, FORM_TIMEOUT, SETTLE = 900, 600, 900, 900, 180
STOP_WAIT = 150
# How long a machine has to power off after its power button before it is killed.
POWER_OFF_WAIT = 120
ADMIN_TRIES, ADMIN_EVERY = 12, 5
# Joins that must be refused (join.md, "Test plan"; S20): each case boots a
# fresh copy of the image with its own address, so the issuer's output says
# which machine each attempt came from. `reused` is the first storage
# machine's config again, after it joined; `expired` a token made with a
# lifetime of one minute and booted after it; `unknown` that config with a
# token id the issuer never made; `wrong-ca` that config pinning another
# root for the issuer, so the join never sends the token. vm_cluster_test's
# workers are 31 and 32 on the same bridge.
REFUSALS = (("reused", 41), ("expired", 42), ("unknown", 43), ("wrong-ca", 44))
# What the issuer's output says of each refused attempt ("<peer>: <Done:?>").
REFUSED_AS = {"reused": "Join(Refused(Reused))", "expired": "Join(Refused(Expired))",
              "unknown": "Join(Refused(UnknownToken))"}
# How long past its expiry the expired token is used, and how long a join
# that may only retry is watched.
EXPIRED_AFTER, RETRYING_FOR = 75, 150
# Config tags (join/src/config.rs): the token's id, the issuer's root and
# the cluster's root, which is another CA.
CONFIG_TOKEN_ID, CONFIG_ISSUER_ROOT, CONFIG_CLUSTER_ROOT = 1, 5, 6
# A clean shutdown keeps every acknowledged record (#48; init.md, "Clean
# shutdown"): records published one by one to a stream of its own while the
# storage machine's power button is pressed, after this many are
# acknowledged, and read back after its next boot.
SHUTDOWN_STREAM, ACKED_BEFORE_PRESS = "shutdown", 5
# The renewal run (#63; renew.md, slice 5): with --leaf-lifetime-s, the
# issuer is a development one that signs leaves of that many seconds, and
# the run waits until every helper is due (half the lifetime, plus a jitter
# of at most a quarter: renewal.rs's `due`) and this long after, then needs
# each helper to have said RENEWED and none NO_LONGER.
RENEWAL_MARGIN, RENEWED, NO_LONGER = 150, "renewed", "the certificate it connects with has expired"


@dataclasses.dataclass(frozen=True)
class Machine:
    name: str
    role: str
    byte: int

    @property
    def address(self) -> str:
        return addr(self.byte)

    @property
    def tap(self) -> str:
        return f"nltap{self.byte}"

    @property
    def mac(self) -> str:
        return f"{bi.NIC_MAC_PREFIX}{self.byte:02x}"

    @property
    def disk(self) -> str:
        return f"disk-{self.name}.raw"


def addr(byte: int) -> str:
    return f"{NETWORK}.{byte}"


def machines(founders: int, storage: int) -> list[Machine]:
    """The founding core machines in member order, then the storage
    machines. Formation needs 1, 3 or 5 founders; a cluster that serves
    clients needs a storage machine (join.md, "Core machines are
    internal-only")."""
    if founders not in FOUNDERS:
        raise ValueError(f"{founders} founders: Form takes 1, 3 or 5")
    if not 1 <= storage <= 9:
        raise ValueError(f"{storage} storage machines: 1 to 9")
    return ([Machine(f"core-{n}", "core", 10 + n) for n in range(1, founders + 1)]
            + [Machine(f"storage-{n}", "storage", 20 + n) for n in range(1, storage + 1)])


def issuer_machine() -> Machine:
    return Machine(ISSUER, "issuer", ISSUER_BYTE)


def refusers() -> list[Machine]:
    """One fresh machine per refused join, with a storage machine's memory."""
    return [Machine(f"refused-{case}", "refused", byte) for case, byte in REFUSALS]


def shutdown_errors(acked: list[str], after: list[dict], read: str, said: str | None) -> list[str]:
    """Why a clean shutdown while records were published doesn't show
    nothing lost: the boot after it must call the shutdown clean (every
    service exited on its own, then the sync), and every acknowledged record
    must be read back. `said` is what went wrong while it ran."""
    if said is not None:
        return [f"clean shutdown: {said}"]
    errors = []
    if len(acked) < ACKED_BEFORE_PRESS:
        errors.append(f"clean shutdown: only {len(acked)} records acknowledged before the power button")
    found = [r for r in after if r.get("step") == "previous shutdown"]
    if [r.get("result") for r in found] != ["clean"]:
        errors.append(f"clean shutdown: the next boot's previous shutdown records are {found}, not one 'clean'")
    # Whole nonces only: run-1 is not found in run-10.
    lost = [n for n in acked if not re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", read)]
    if lost:
        errors.append(f"clean shutdown: {len(lost)} of {len(acked)} acknowledged records are gone: {lost[:3]}")
    return errors


def renewers(init: dict) -> dict[str, list[str]]:
    """The helpers that renew a certificate (services named renew-*), by role,
    from the production image's init config."""
    out: dict[str, list[str]] = {}
    for svc in init.get("service", []):
        if svc["name"].startswith("renew-"):
            for role in svc.get("roles", []):
                out.setdefault(role, []).append(svc["name"])
    return out


def renewal_errors(ms: list[Machine], data: dict[str, dict], helpers: dict[str, list[str]]) -> list[str]:
    """Why the helpers' output doesn't show every certificate renewed before
    it ran out (#63, renew.md slice 5)."""
    errors = []
    for m in ms:
        outputs = data.get(m.name, {}).get("outputs", {})
        for helper in helpers.get(m.role, []):
            said = outputs.get(helper, "")
            if NO_LONGER in said:
                errors.append(f"{m.name}: {helper} let its certificate expire")
            if not re.search(rf"(?m)\b{RENEWED}$", said):
                last = (said.splitlines() or ["nothing"])[-1]
                errors.append(f"{m.name}: {helper} never renewed; it last said: {scrubbed(last)}")
    return errors


def config_records(config: bytes) -> list[tuple[int, bytes]]:
    """A join config's records, in order (join/src/config.rs's layout)."""
    if config[:8] != jt.MAGIC:
        raise ValueError("not a join config")
    n = int.from_bytes(config[12:16], "big")
    body, at, out = config[16:16 + n], 0, []
    while at < len(body):
        tag, length = int.from_bytes(body[at:at + 2], "big"), int.from_bytes(body[at + 2:at + 4], "big")
        out.append((tag, body[at + 4:at + 4 + length]))
        at += 4 + length
    if at != len(body):
        raise ValueError("a record runs past the body")
    return out


def retagged(config: bytes, tag: int, value: bytes) -> bytes:
    """`config` with the record `tag` holding `value`, its digest made again
    and padded to the partition: what an operator who changed one field would
    write."""
    recs = config_records(config)
    if not any(t == tag for t, _ in recs):
        raise ValueError(f"no record {tag}")
    body = b"".join(t.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v
                    for t, v in ((t, value if t == tag else v) for t, v in recs))
    head = config[:12] + len(body).to_bytes(4, "big") + body
    out = head + hashlib.sha256(head).digest()
    return out + bytes(jt.PARTITION - len(out))


def peer_lines(log: str, address: str) -> list[str]:
    """The issuer's output lines about connections from `address`, which it
    writes as a mapped address: it listens on `[::]`."""
    said = f"nl-issuer: ::ffff:{address}: "
    return [line.removeprefix(said) for line in log.splitlines() if line.startswith(said)]


def refusal_join_errors(case: str, address: str, runs: list[list[dict]], issuer_log: str) -> list[str]:
    """Why a case's joins, one console per boot, and the issuer's output don't
    show the refusal S20 asks for: a refused token fails for good on its
    first boot, with one refusal in the issuer's output, and a second boot
    stops at once and asks nothing; under another root the join only
    retries, and the issuer hears no Join from it."""
    seen = peer_lines(issuer_log, address)
    joins = [line for line in seen if line.startswith("Join(")]
    first = runs[0] if runs else []
    if not first:
        return [f"{case}: its machine left no console"]
    errors = []
    if exited_zero(first, JOIN):
        return [f"{case}: the join exited 0"]
    if case in REFUSED_AS:
        if not failed(first, JOIN):
            errors.append(f"{case}: the join did not fail for good")
        want = REFUSED_AS[case]
        if joins != [want]:
            errors.append(f"{case}: the issuer's output from {address} is {joins}, not [{want!r}]")
        if len(runs) < 2:
            errors.append(f"{case}: no second boot")
        elif not failed(runs[1], JOIN) or exited_zero(runs[1], JOIN):
            errors.append(f"{case}: on its second boot the join did not stop for good")
    else:
        if failed(first, JOIN):
            errors.append(f"{case}: the join failed for good, where it can only retry")
        if not any(r["state"] == "exited" and r.get("code") == jt.TEMPORARY for r in states(first, JOIN)):
            errors.append(f"{case}: the join never exited {jt.TEMPORARY}")
        if joins:
            errors.append(f"{case}: the issuer heard {joins} from {address}")
    return errors


def leases(ms: list[Machine]) -> dict[bytes, str]:
    """What the bridge's DHCP server leases: each machine's MAC its address."""
    return {dhcp_server.mac_bytes(m.mac): m.address for m in [issuer_machine(), *ms]}


def cluster_env(ms: list[Machine]) -> dict[str, str]:
    """The env every machine gets from the issuer's config (formation.md,
    "What a core machine is given"): the cluster's Raft group and tenant,
    the first founder's control plane, whose API certificate names its
    address, and the brokers' name, which felixd checks."""
    first = next(m for m in ms if m.role == "core")
    return {
        "FELIX_AUTH_TENANT": CLUSTER,
        "FELIX_CONTROLPLANE_URL": f"https://{first.address}:{API_PORT}",
        "FELIX_RAFT_CLUSTER_ID": CLUSTER,
        "FELIX_SERVER_NAME": f"broker.{ISSUER_NAME}",
    }


# The env name for the cluster's choice of bootstrap listener after
# formation (join/src/answer.rs), the record nl-form writes for `off`
# (join/src/formation.rs, BOOTSTRAP_OFF), and the choices.
BOOTSTRAP_LISTENER = "NINELIVES_BOOTSTRAP_LISTENER"
BOOTSTRAP_OFF = "form/bootstrap-off"
LISTENER_CHOICES = ("on", "off")
# The env name for core machines' felixd claims mode (0018, #72; join/src/answer.rs).
FELIXD_CLAIMS = "FELIXD_CLAIMS"
CORE_WORKLOADS_CHOICES = ("deny", "allow")
FELIXD_CLAIMS_FOR = {"deny": "system", "allow": "all"}


def request_args(ms: list[Machine], listener: str = "on", core_workloads: str = "deny") -> list[str]:
    """nl-test-ceremony request's arguments, after --state. With the
    bootstrap listener `on`, the default, the request carries no choice, so
    each join writes its own default; with `off` it carries that. With
    core_workloads `deny`, the default, the request omits the flag; with
    `allow` it asks for `--core-workloads allow`."""
    if listener not in LISTENER_CHOICES:
        raise ValueError(f"the bootstrap listener is on or off, not {listener!r}")
    if core_workloads not in CORE_WORKLOADS_CHOICES:
        raise ValueError(f"core_workloads is deny or allow, not {core_workloads!r}")
    out = ["--issuer-name", ISSUER_NAME, "--address", f"{addr(ISSUER_BYTE)}:{ISSUER_PORT}",
           "--broker-port", str(CLIENT_PORT)]
    if core_workloads == "allow":
        out += ["--core-workloads", "allow"]
    env = cluster_env(ms)
    if listener == "off":
        env[BOOTSTRAP_LISTENER] = "off"
    for name, value in sorted(env.items()):
        out += ["--env", f"{name}={value}"]
    return out


def token_line(said: str) -> tuple[str, str, str]:
    """(role, token id in hex, node) from make-token's output."""
    for line in said.splitlines():
        if m := MADE_TOKEN.match(line.strip()):
            return m.group(1), m.group(2), m.group(3)
    raise ValueError(f"no token in make-token's output: {said!r}")


# --- what the consoles show ---------------------------------------------------

def records(log: str) -> list[dict]:
    return bi.init_records(log)


def states(recs: list[dict], service: str) -> list[dict]:
    return bi.service_records(recs, service)


def block_text(recs: list[dict], service: str = PROVISION, header: str = ISSUER_HEADER) -> str | None:
    """The newest whole provisioning block `service` showed on the issuer's
    console, as the ceremony reads it: its lines in order, each ending in a
    newline. The init shows it after each exit 75 of provisioning, one
    record a line, from line 1 (init/src/provisioning.rs)."""
    lines = [(r["line"], r["block"]) for r in recs
             if r.get("service") == service and r.get("step") == "provisioning"
             and isinstance(r.get("line"), int) and isinstance(r.get("block"), str)]
    blocks, current = [], []
    for number, text in lines:
        if number == 1:
            current = []
        if number != len(current) + 1:
            current = []
            continue
        current.append(text)
        if text.startswith("fingerprint "):
            blocks.append(current)
            current = []
    if not blocks or not blocks[-1][0].startswith(header):
        return None
    return "".join(f"{line}\n" for line in blocks[-1])


def fingerprint(recs: list[dict], service: str = JOIN) -> str | None:
    """The newest fingerprint a held core join put on the console, as the
    32 hex digits Approve takes (init/src/approval.rs: eight groups of four,
    one space apart)."""
    shown = [r["fingerprint"] for r in recs if r.get("service") == service and r.get("step") == "approval"
             and isinstance(r.get("fingerprint"), str)]
    if not shown:
        return None
    digits = shown[-1].replace(" ", "")
    return digits if re.fullmatch(r"[0-9a-f]{32}", digits) else None


def provisioned(recs: list[dict], service: str = PROVISION, serve: str = SERVE) -> bool:
    """Provisioning exited 0 and serving is running."""
    prov = [r for r in states(recs, service) if r["state"] == "exited"]
    return bool(prov) and prov[-1].get("code") == 0 and any(r["state"] == "running" for r in states(recs, serve))


def write_partition(disk: pathlib.Path, name: str, data: bytes) -> None:
    """Writes `data`, zero-padded to 1 MiB, onto the disk image's one
    1 MiB partition called `name`, as the ceremony does before a boot."""
    if len(data) > jt.PARTITION:
        raise ValueError(f"{len(data)} bytes do not fit a partition")
    parts = [p for p in ci.read_gpt(disk) if p["name"] == name]
    if len(parts) != 1 or parts[0]["size"] != jt.PARTITION:
        raise ValueError(f"{disk.name}: not one 1 MiB {name} partition")
    with disk.open("r+b") as f:
        f.seek(parts[0]["offset"])
        f.write(data + bytes(jt.PARTITION - len(data)))
        f.flush()
        os.fsync(f.fileno())


# --- I7: where a People certificate completes a handshake -------------------

def people_listeners(ms: list[Machine]) -> list[tuple[str, str, int, bool, list[str]]]:
    """Each TCP listener a People certificate is offered to: its name, its
    address and port, whether it must take the certificate (sign-in.md, I7:
    brokers' client listeners and the control-plane API only), and the ALPN
    it is offered with."""
    iss = issuer_machine().address
    out = [("issuer (Renew)", iss, ISSUER_PORT, False, []), ("nl-people", iss, PEOPLE_PORT, False, [])]
    for m in ms:
        if m.role == "core":
            out.append((f"{m.name} control-plane API", m.address, API_PORT, True, ["http/1.1"]))
            out.append((f"{m.name} control-plane Raft", m.address, RAFT_PORT, False, ["http/1.1"]))
    return out


def outcome(error: BaseException | None, answered: bool) -> str:
    """What a handshake with a client certificate came to: `accepted` when
    the listener answered over it, `refused` when it sent an alert for the
    certificate, else `other: ...`. In TLS 1.3 a server checks the client's
    certificate after the client's side of the handshake is done, so its
    alert comes on the first read."""
    if error is None:
        return "accepted" if answered else "other: no answer and no alert"
    reason = getattr(error, "reason", None) or ""
    if isinstance(error, ssl.SSLError) and any(a in reason for a in CERT_ALERTS):
        return "refused"
    return f"other: {type(error).__name__}: {reason or error}"


def handshake(address: str, port: int, cert: pathlib.Path, key: pathlib.Path, alpn: list[str]) -> str:
    """Offers the certificate in `cert` (the leaf, then its intermediate)
    to address:port over TLS 1.3 and says what came of it. The server is not
    checked: what is tested is what it does with the client's chain."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(key))
    if alpn:
        ctx.set_alpn_protocols(alpn)
    try:
        with socket.create_connection((address, port), timeout=PROBE_TIMEOUT) as raw:
            with ctx.wrap_socket(raw) as tls:
                # Both control-plane listeners are HTTP/1.1 (axum); the
                # issuer and nl-people speak their own frames.
                if alpn:
                    tls.sendall(f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode())
                return outcome(None, bool(tls.recv(64)))
    except (OSError, ssl.SSLError) as e:
        return outcome(e, False)


def people_errors(results: dict[str, tuple[bool, str]]) -> list[str]:
    """Why the handshakes do not show I7: each listener's name, whether it
    must take the People certificate, and what came of offering it."""
    errors = []
    for name, (takes, got) in results.items():
        if takes and got != "accepted":
            errors.append(f"{name} did not take the People certificate ({got}): trust/client-ca.pem lacks the People root")
        if not takes and got != "refused":
            errors.append(f"{name} did not refuse the People certificate for its CA ({got}): I7")
    return errors


def exited_zero(recs: list[dict], service: str) -> bool:
    exits = [r for r in states(recs, service) if r["state"] == "exited"]
    return bool(exits) and exits[-1].get("code") == 0


def failed(recs: list[dict], service: str) -> bool:
    """A `once` service that will not be started again: marked failed, or
    its last exit 78 (permanent)."""
    st = states(recs, service)
    exits = [r for r in st if r["state"] == "exited"]
    return any(r["state"] == "failed" for r in st) or (bool(exits) and exits[-1].get("code") == jt.PERMANENT)


# --- the checks -------------------------------------------------------------------

def form_errors(formed: dict[str, str | None]) -> list[str]:
    """form/formed on each founder: exactly one made the tenant, every other
    found it made (formation.md, "The cluster tenant")."""
    errors, made = [], []
    for node, text in sorted(formed.items()):
        said = (text or "").strip()
        if text is None:
            errors.append(f"{node}: no form/formed")
        elif said == MADE:
            made.append(node)
        elif said != EXISTS:
            errors.append(f"{node}: form/formed says {said!r}")
    if len(made) != 1 and not errors:
        errors.append(f"{len(made)} founders made the cluster tenant ({', '.join(made) or 'none'}), not one")
    return errors


def env_values(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            out[name] = value
    return out


def env_errors(m: Machine, ms: list[Machine], text: str | None, listener: str = "on",
               core_workloads: str = "deny") -> list[str]:
    """What the machine's join/env must say for formation (formation.md,
    "What a core machine is given" and "A broker's own address"), with the
    cluster's bootstrap listener choice and core_workloads policy (0018, #72)."""
    if text is None:
        return [f"{m.name}: no join/env"]
    env = env_values(text)
    want = {
        "FELIXD_NODE_ID": m.name,
        "FELIX_NODE_ID": m.name,
        "FELIX_NODE_ADVERTISE_ADDR": f"{m.address}:{INTERNAL_PORT}",
        BOOTSTRAP_LISTENER: listener,
        **cluster_env(ms),
    }
    founders = [c for c in ms if c.role == "core"]
    if m.role == "core":
        want.update({
            FELIXD_CLAIMS: FELIXD_CLAIMS_FOR[core_workloads],
            "FELIX_RAFT_NODE_ID": str(founders.index(m) + 1),
            "FELIX_RAFT_PEERS": ",".join(f"{n}={c.address}:{RAFT_PORT}" for n, c in enumerate(founders, 1)),
            "FELIX_RAFT_INITIAL_CLUSTER_STATE": "new",
        })
    else:
        want["FELIX_CLIENT_ADVERTISE_ADDR"] = f"{m.address}:{CLIENT_PORT}"
    errors = [f"{m.name}: join/env has {name}={env.get(name)!r}, not {value!r}"
              for name, value in want.items() if env.get(name) != value]
    # FELIX_BROKERS lists the storage brokers active when the machine was
    # issued, and only those (join.md, J17): a core machine issued before any
    # storage machine joined has none, and a storage machine has itself. The
    # issuer lists each at the fixed address its token gave it
    # (issuer/src/join.rs, env, #580): nothing resolves a node id before
    # Felix runs, so one listed by node id is an error.
    def named(s: Machine) -> set[str]:
        return {f"{s.address}:{CLIENT_PORT}"}

    storage = set().union(*(named(s) for s in ms if s.role == "storage"))
    brokers = [b for b in env.get("FELIX_BROKERS", "").split(",") if b]
    if "FELIX_BROKERS" not in env or not set(brokers) <= storage:
        errors.append(f"{m.name}: join/env's FELIX_BROKERS={env.get('FELIX_BROKERS')!r} is not storage brokers only")
    elif m.role == "storage" and not named(m) & set(brokers):
        errors.append(f"{m.name}: join/env's FELIX_BROKERS does not list its own broker")
    if m.role == "core" and not re.fullmatch(r"[0-9a-f]{64}", env.get("FELIX_BOOTSTRAP_TOKEN", "")):
        errors.append(f"{m.name}: join/env has no bootstrap token")
    if m.role != "core" and "FELIX_BOOTSTRAP_TOKEN" in env:
        errors.append(f"{m.name}: a {m.role} machine has a bootstrap token")
    if m.role != "core" and FELIXD_CLAIMS in env:
        errors.append(f"{m.name}: a {m.role} machine has {FELIXD_CLAIMS}")
    if m.role != "storage" and "FELIX_CLIENT_ADVERTISE_ADDR" in env:
        errors.append(f"{m.name}: a {m.role} machine's broker advertises a client address")
    return errors


def registered_errors(m: Machine, output: str) -> list[str]:
    """The broker's own line that the control plane took its registration,
    at the address its token named."""
    advertised = f"{m.address}:{INTERNAL_PORT}"
    for line in ANSI.sub("", output).splitlines():
        if REGISTERED in line and advertised in line:
            return []
    if REGISTERED in output:
        return [f"{m.name}: {BROKER[m.role]} registered, but not at {advertised}"]
    if NO_NODE_GRANT in output:
        return [f"{m.name}: {BROKER[m.role]} was refused for want of node.manage over its node"]
    return [f"{m.name}: {BROKER[m.role]} never registered with the control plane"]


def exchange_errors(m: Machine, outputs: dict[str, str]) -> list[str]:
    """The helpers that got no tokens, each with the last thing it said.
    felixd's may also have been refused for want of a grant, which it has
    only after `felixd init`."""
    errors = []
    for helper in EXCHANGERS[m.role]:
        output = outputs.get(helper, "")
        # A storage machine joins after formation, and its felixd is checked
        # once `felixd init` gave felixd's role its grants.
        waits = helper == "renew-felixd" and m.role == "core"
        if EXCHANGED in output or waits and NO_FELIXD_GRANTS.search(output):
            continue
        last = (output.splitlines() or ["nothing"])[-1]
        errors.append(f"{m.name}: {helper} never exchanged an assertion for Felix tokens; it last said: {last}")
    return errors


# What the log never shows of a service's output, though every key here is
# the run's own and the job's log is public: a JWT, or 64 hex digits (the
# bootstrap token's form).
SECRETS = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*|\b[0-9a-f]{64}\b")


def scrubbed(text: str) -> str:
    return SECRETS.sub("(redacted)", ANSI.sub("", text))


def bootstrap_errors(off: dict[str, str | None], listener: str) -> list[str]:
    """form/bootstrap-off on each core machine (formation.md, "The bootstrap
    listener after formation"): with `off`, each one's form wrote it once
    the tenant existed; with `on`, none did."""
    errors = []
    for node, text in sorted(off.items()):
        if listener == "off" and text is None:
            errors.append(f"{node}: no {BOOTSTRAP_OFF}, though the cluster chose {BOOTSTRAP_LISTENER}=off")
        elif listener == "off" and text.strip() != f"{BOOTSTRAP_LISTENER}=off":
            errors.append(f"{node}: {BOOTSTRAP_OFF} says {text.strip()!r}")
        elif listener == "on" and text is not None:
            errors.append(f"{node}: {BOOTSTRAP_OFF} is there, though the cluster kept the listener on")
    return errors


def redacted_env(text: str) -> str:
    """join/env for the logs: the bootstrap token never leaves the machine
    (formation.md, threat model)."""
    return "".join(f"{line.partition('=')[0]}=(redacted)\n" if line.startswith("FELIX_BOOTSTRAP_TOKEN=") else f"{line}\n"
                   for line in text.splitlines())


def verdict(ms: list[Machine], consoles: dict[str, list[dict]], approvals: dict[str, str],
            data: dict[str, dict], zeroed: dict[str, bool], approved: bool = True,
            listener: str = "on", core_workloads: str = "deny") -> list[str]:
    """Every check, on what the run gathered: each machine's console
    records, the Approve each core join got (`done` or why not), and from
    its data partition `env` (join/env), `formed` (form/formed),
    `bootstrap_off` (form/bootstrap-off) and `outputs` (its services'
    output, by service). A development issuer's core joins need no approval
    (`approved` False); `listener` is the run's bootstrap listener choice and
    `core_workloads` its core workloads policy."""
    errors = []
    for m in ms:
        recs = consoles.get(m.name, [])
        errors += [f"{m.name}: {e}" for e in jt.join_errors(recs)]
        if not zeroed.get(m.name, False):
            errors.append(f"{m.name}: the config partition is not zeroed after the join")
        if m.role == "core":
            if approved and approvals.get(m.name) != "done":
                errors.append(f"{m.name}: its join was not approved ({approvals.get(m.name, 'no fingerprint shown')})")
            errors += [f"{m.name}: {e}" for e in jt.join_errors(recs, FORM)]
        d = data.get(m.name, {})
        errors += env_errors(m, ms, d.get("env"), listener, core_workloads)
        outputs = d.get("outputs", {})
        errors += registered_errors(m, outputs.get(BROKER[m.role], ""))
        errors += exchange_errors(m, outputs)
    errors += form_errors({m.name: data.get(m.name, {}).get("formed") for m in ms if m.role == "core"})
    errors += bootstrap_errors({m.name: data.get(m.name, {}).get("bootstrap_off") for m in ms if m.role == "core"},
                               listener)
    return errors


# --- the operator's steps, with fx and felixctl ------------------------------------

def framed_records(data: bytes, magic: bytes) -> dict[int, list[bytes]]:
    """The records of a partition in the issuer's and the join's layout
    (magic, version 1, no flags, the body's length, the body, its SHA-256),
    by tag; ValueError if the layout is broken."""
    if data[:8] != magic:
        raise ValueError("not this partition's magic")
    version, flags = int.from_bytes(data[8:10], "big"), int.from_bytes(data[10:12], "big")
    n = int.from_bytes(data[12:16], "big")
    if version != 1 or flags != 0 or not 0 < n <= len(data) - 48:
        raise ValueError("version, flags or body length")
    if hashlib.sha256(data[:16 + n]).digest() != data[16 + n:48 + n]:
        raise ValueError("digest")
    body, out = data[16:16 + n], {}
    while body:
        if len(body) < 4:
            raise ValueError("a record runs past the body")
        tag, length = int.from_bytes(body[:2], "big"), int.from_bytes(body[2:4], "big")
        if len(body) < 4 + length:
            raise ValueError("a record runs past the body")
        out.setdefault(tag, []).append(body[4:4 + length])
        body = body[4 + length:]
    return out


def pem(der: bytes, label: str) -> str:
    text = base64.b64encode(der).decode()
    return (f"-----BEGIN {label}-----\n" + "".join(text[i:i + 64] + "\n" for i in range(0, len(text), 64))
            + f"-----END {label}-----\n")


def write_private(path: pathlib.Path, text: str) -> None:
    """A new file only its owner reads, as fx wants its keys."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def grant_errors(m: Machine, said: str) -> list[str]:
    """fx's make-token output must name exactly the node's grant: its rule
    and its grouping, as the seed writes a founder's."""
    want = FX_GRANTED.format(n=m.name, iss=ISSUER_NAME)
    lines = [line.strip() for line in said.splitlines() if line.startswith("granted ")]
    if lines != [want]:
        return [f"{m.name}: fx make-token did not write exactly its node's grant: {lines or 'no grant line'}"]
    return []


def felixctl_env(ms: list[Machine], files: str, namespace: str) -> dict[str, str]:
    """felixctl's settings as the operator, with the files under `files`
    (its token directory as the container sees it): the storage brokers and
    the first founder's control plane, the operator's People certificate on
    both, the cluster root for both servers."""
    env = cluster_env(ms)
    return {
        "HOME": "/tmp", "NO_COLOR": "1",
        "FELIX_BROKERS": ",".join(f"{m.address}:{CLIENT_PORT}" for m in ms if m.role == "storage"),
        "FELIX_SERVER_NAME": env["FELIX_SERVER_NAME"], "FELIX_AUTH_TENANT": env["FELIX_AUTH_TENANT"],
        "FELIX_NAMESPACE": namespace,
        "FELIX_AUTH_TOKEN_FILE": f"{files}/broker.jwt", "FELIX_CA_FILE": f"{files}/cluster.pem",
        "FELIX_CLIENT_CERT_FILE": f"{files}/operator.pem", "FELIX_CLIENT_KEY_FILE": f"{files}/operator-key.pem",
        "FELIX_CONTROLPLANE_URL": env["FELIX_CONTROLPLANE_URL"],
        "FELIX_CONTROLPLANE_TOKEN_FILE": f"{files}/controlplane.jwt",
        "FELIX_CONTROLPLANE_CA": f"{files}/cluster.pem",
        "FELIX_CONTROLPLANE_CLIENT_CERT": f"{files}/operator.pem",
        "FELIX_CONTROLPLANE_CLIENT_KEY": f"{files}/operator-key.pem",
    }


def operator_errors(ms: list[Machine], got: dict) -> list[str]:
    """Why the operator's steps do not show a storage machine admitted after
    formation, felixd running on it and a record through its broker: `got`
    is what each step came to (Run.operator_steps)."""
    errors = []
    if "stopped" in got:
        errors.append(f"the operator's steps stopped: {got['stopped']}")
    for m in ms:
        if m.role != "storage":
            continue
        errors += got.get("grants", {}).get(m.name, [f"{m.name}: fx make-token was not run"])
        if got.get("registered", {}).get(m.name) != 200:
            errors.append(f"{m.name}: the control plane does not answer for its node "
                          f"({got.get('registered', {}).get(m.name, 'not asked')})")
    if got.get("init") != 0:
        errors.append(f"fx cluster init did not exit 0 ({got.get('init', 'not run')})")
    first = next(m for m in ms if m.role == "storage")
    if got.get("felixd") != "written":
        errors.append(f"{first.name}: felixd is not in felixd's nodes cache ({got.get('felixd', 'not asked')})")
    if got.get("record") != "read back":
        errors.append(f"a record through the storage brokers: {got.get('record', 'not tried')}")
    if "system_rbac" in got:
        errors += got["system_rbac"]
    return errors


# --- system namespace isolation (#273, 0019) and a machine cannot grant -----------

SYSTEM_NODE_ROLE = "role:felixd.system.node"
SYSTEM_ADMISSION_ROLE = "role:felixd.system.admission"
NON_CORE_GROUPS = (
    "felixd", "broker", "figures", "tunnel", "vm-qemu", "storage-local",
    "storage-replicated", "storage-box", "guest-dhcp", "vm-console", "links",
)


def _broker_matches(pattern: str, value: str) -> bool:
    """Felix's wildcard_match: `*` matches any sequence of characters."""
    if "*" not in pattern:
        return pattern == value
    regex = "^" + ".*".join(re.escape(part) for part in pattern.split("*")) + "$"
    return re.match(regex, value) is not None


def system_rbac_errors(policies: list[dict], groupings: list[dict],
                       tenant: str = CLUSTER, issuer: str = ISSUER_NAME,
                       *, require_system_roles: bool = False) -> list[str]:
    """0019 (#273): only core machines' `felixd-system` principal joins
    `system` as a node (`role:felixd.system.node`) or admission
    (`role:felixd.system.admission`), and no worker/storage principal holds
    writes on `leases`, `epochs`, `nodes` or `wl.*.out` in `system`.

    Felix's `GET /rbac/groupings` only returns assignments for roles that
    currently have at least one visible policy rule (`visible_roles`).
    Before `felixd init --namespace system` writes policies for
    `role:felixd.system.*`, Felix omits those groupings even though the
    bootstrap seed installed them. When `require_system_roles` is False,
    an empty holder list is allowed only if the role has no policies yet
    (unexpected holders are always rejected, and once a role appears in
    `policies` its exact core holder is required). After `fx cluster init
    --namespace system`, pass `require_system_roles=True`."""
    errors = []
    policy_subjects = {rule.get("subject") for rule in policies}
    core_node = f"group:{issuer}#felixd-core"
    core_admission = f"group:{issuer}#felixd-system"
    for role, expected in ((SYSTEM_NODE_ROLE, core_node), (SYSTEM_ADMISSION_ROLE, core_admission)):
        holders = [g.get("user") for g in groupings if g.get("role") == role]
        if require_system_roles or role in policy_subjects:
            if holders != [expected]:
                errors.append(f"{role} holders are {holders!r}, not {[expected]!r}")
        else:
            unexpected = [u for u in holders if u != expected]
            if unexpected:
                errors.append(f"{role} has unexpected holders {unexpected!r}")

    protected = [
        ("cache.write", f"cache:{tenant}/system/leases"),
        ("cache.write", f"cache:{tenant}/system/epochs"),
        ("cache.write", f"cache:{tenant}/system/nodes"),
        ("cache.write", f"cache:{tenant}/system.sys/leases"),
        ("cache.write", f"cache:{tenant}/system.sys/epochs"),
        ("cache.write", f"cache:{tenant}/system.sys/nodes"),
        ("stream.publish", f"stream:{tenant}/system/wl.admission.out"),
        ("stream.publish", f"stream:{tenant}/system/wl.vm-placement.out"),
        ("stream.publish", f"stream:{tenant}/system/wl.ipam.out"),
        ("stream.publish", f"stream:{tenant}/system/wl.tunnel.out"),
    ]
    non_core_principals = {f"group:{issuer}#{name}" for name in NON_CORE_GROUPS}
    for g in groupings:
        user = g.get("user", "")
        prefix = f"group:{issuer}#"
        if user.startswith(prefix):
            suffix = user[len(prefix):]
            if suffix.startswith("node-") or "-node-" in suffix:
                non_core_principals.add(user)

    for principal in sorted(non_core_principals):
        roles = {g.get("role") for g in groupings if g.get("user") == principal} | {principal}
        for action, obj in protected:
            for rule in policies:
                if rule.get("subject") in roles and rule.get("action") in (action, "*") \
                        and _broker_matches(rule.get("object", ""), obj):
                    errors.append(f"{principal} has {rule.get('action')} on {obj} via {rule.get('subject')}")
    return errors


def grant_attempts(node: str) -> list[tuple[str, str, dict]]:
    """What a machine tries to write, each with the right Felix wants for
    it: its own role over the whole cluster, the operators' role for its own
    group, and `role:felixd.system.node` for the tenant felixd group
    (formation.md, "A storage machine joined after formation"; 0019, #273)."""
    return [
        ("a rule", "rbac/policies",
         {"subject": f"role:node-{node}", "object": "cluster:*", "action": "rbac.policy.manage"}),
        ("a grouping", "rbac/groupings",
         {"user": f"group:{ISSUER_NAME}#node-{node}", "role": "role:ninelives.operator"}),
        ("a system node grouping", "rbac/groupings",
         {"user": f"group:{ISSUER_NAME}#felixd", "role": SYSTEM_NODE_ROLE}),
    ]


def refusal_errors(m: Machine, got: dict[str, str]) -> list[str]:
    """Why the machine's attempts do not show it cannot grant: each must
    have been answered 403. A 401 means the token or certificate was not
    taken, which shows nothing about the role."""
    if "read" in got:
        return [f"{m.name}: its own token was not tried: {got['read']}"]
    errors = []
    for what, _, _ in grant_attempts(m.name):
        answer = got.get(what, "not tried")
        if answer != "403":
            errors.append(f"{m.name}: its own token writing {what} at the control plane got {answer}, not 403")
    return errors


def ask(url: str, path: str, body: dict, headers: dict, ctx: ssl.SSLContext) -> tuple[int, bytes]:
    """One JSON POST to the control plane at `url`: its status and body."""
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=ctx, timeout=30)
    try:
        conn.request("POST", path, body=json.dumps(body), headers={"Content-Type": "application/json", **headers})
        answer = conn.getresponse()
        return answer.status, answer.read()
    finally:
        conn.close()


def try_grants(m: Machine, tenant: str, url: str, refresh: str, cert: pathlib.Path, key: pathlib.Path,
               ca: pathlib.Path) -> dict[str, str]:
    """A token for the machine from its broker's refresh token, as the broker
    gets one, then each of `grant_attempts` with it at the control plane at
    `url`, over TLS with the machine's client certificate, the server checked
    against the cluster root: what each was answered, by status."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(key))
    try:
        status, answer = ask(url, f"/v1/tenants/{tenant}/token/refresh",
                             {"refresh_token": refresh.strip(), "audience": "felix-controlplane"}, {}, ctx)
        if status != 200:
            return {"read": f"its refresh token was answered {status}"}
        token = json.loads(answer)["felix_token"]
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
        return {"read": f"its refresh token got no token ({type(e).__name__})"}
    got = {}
    for what, path, body in grant_attempts(m.name):
        try:
            status, _ = ask(url, f"/v1/tenants/{tenant}/{path}", body, {"Authorization": f"Bearer {token}"}, ctx)
            got[what] = str(status)
        except (OSError, http.client.HTTPException) as e:
            got[what] = f"no answer ({type(e).__name__}: {e})"
    return got


# --- #268 attested join & #63 S19 (unique credentials, stolen token, 3-machine revocation) ---

REFUSED_OUTCOMES = ("tls-refused", "401", "403")
CERT_PRINCIPAL_RE = re.compile(rb"felix:principal:([0-9a-f]{64})")
WRONG_TPM_BYTE = 45
# Client credentials checked for per-machine uniqueness (S19 #63).
UNIQUE_CRED_FILES = (MACHINE_CERT, "credentials/felixd/client.pem")
# Stream used after revoking 1 of 3 machines to prove the surviving 2 still work.
SURVIVOR_STREAM = "revocation-survivor"


def cert_serial(der: bytes) -> bytes:
    """A certificate's serialNumber content bytes (X.509 TBSCertificate)."""
    _, start, _ = jt.der_item(der)        # Certificate
    _, at, _ = jt.der_item(der, start)    # TBSCertificate
    tag, _, end = jt.der_item(der, at)
    if tag == 0xA0:                       # [0] version
        at = end
    tag, content_start, content_end = jt.der_item(der, at)
    if tag != 0x02:
        raise ValueError("no serialNumber INTEGER")
    return der[content_start:content_end]


def cert_principal(der: bytes) -> str | None:
    """The 64-hex Felix principal id from a leaf certificate's URI SAN, if present."""
    m = CERT_PRINCIPAL_RE.search(der)
    return m.group(1).decode("ascii") if m else None


def unique_credentials_errors(machine_certs: dict[str, dict[str, bytes]]) -> list[str]:
    """S19 (#63): every machine holds its own leaf certificates, keys, serials
    and Felix principals — none shared with any other machine."""
    errors = []
    seen_der: dict[bytes, tuple[str, str]] = {}
    seen_spki: dict[bytes, tuple[str, str]] = {}
    seen_serial: dict[bytes, tuple[str, str]] = {}
    seen_principal: dict[str, tuple[str, str]] = {}
    for machine, creds in sorted(machine_certs.items()):
        if not creds:
            errors.append(f"{machine}: no client certificates gathered for uniqueness check")
            continue
        for rel, der in sorted(creds.items()):
            if not der:
                errors.append(f"{machine}: empty certificate at {rel}")
                continue
            if der in seen_der and seen_der[der][0] != machine:
                other_m, other_rel = seen_der[der]
                errors.append(f"{machine} ({rel}) shares a leaf certificate with {other_m} ({other_rel})")
            else:
                seen_der[der] = (machine, rel)
            try:
                spki = jt.spki(der)
                serial = cert_serial(der)
            except (ValueError, IndexError) as e:
                errors.append(f"{machine} ({rel}): malformed certificate ({e})")
                continue
            if spki in seen_spki and seen_spki[spki][0] != machine:
                other_m, other_rel = seen_spki[spki]
                errors.append(f"{machine} ({rel}) shares a public key with {other_m} ({other_rel})")
            else:
                seen_spki[spki] = (machine, rel)
            if serial in seen_serial and seen_serial[serial][0] != machine:
                other_m, other_rel = seen_serial[serial]
                errors.append(f"{machine} ({rel}) shares a certificate serial with {other_m} ({other_rel})")
            else:
                seen_serial[serial] = (machine, rel)
            principal = cert_principal(der)
            if principal is not None:
                if principal in seen_principal and seen_principal[principal][0] != machine:
                    other_m, other_rel = seen_principal[principal]
                    errors.append(f"{machine} ({rel}) shares Felix principal {principal[:12]}… with {other_m} ({other_rel})")
                else:
                    seen_principal[principal] = (machine, rel)
    return errors


def attested_errors(ms: list[Machine], data: dict[str, dict], *,
                    renewed: bool = False,
                    wrong_tpm_log: str | None = None,
                    wrong_tpm_address: str | None = None) -> list[str]:
    """#268: core machines in an attested run set NINELIVES_ATTESTED=1,
    persist `tpm/cluster-key` for `nl-tpm`, keep `nl-tpm` free of errors
    (including during renewal when `renewed` is True), and a machine whose
    vTPM EK does not match its token is refused with `Join(Refused(EkMismatch))`."""
    errors = []
    for m in ms:
        if m.role != "core":
            continue
        d = data.get(m.name, {})
        env = env_values(d.get("env") or "")
        if env.get("NINELIVES_ATTESTED") != "1":
            errors.append(f"{m.name}: join/env has NINELIVES_ATTESTED={env.get('NINELIVES_ATTESTED')!r}, not '1'")
        if not d.get("cluster_key"):
            errors.append(f"{m.name}: no {jt.TPM_CLUSTER_KEY} on data partition")
        tpm_log = d.get("outputs", {}).get("nl-tpm", "")
        for bad in ("no tpm", "refused", "failed"):
            if bad in tpm_log.lower():
                errors.append(f"{m.name}: nl-tpm logged {bad!r}")
                break
        if renewed:
            renew_logs = [v for k, v in d.get("outputs", {}).items() if k.startswith("renew-")]
            if not any(re.search(rf"(?m)\b{RENEWED}$", text) for text in renew_logs):
                errors.append(f"{m.name}: no renewal helper renewed under TPM attestation")
    if wrong_tpm_address is not None:
        seen = peer_lines(wrong_tpm_log or "", wrong_tpm_address)
        joins = [line for line in seen if line.startswith("Join(")]
        if "Join(Refused(EkMismatch))" not in joins:
            errors.append(f"wrong-tpm: issuer log from {wrong_tpm_address} is {joins!r}, expected Join(Refused(EkMismatch))")
    return errors


def _probe_http(url: str, method: str, path: str, body: dict | None,
                headers: dict[str, str], ctx: ssl.SSLContext) -> str:
    """One HTTPS request for stolen-token / revocation probes: returns the HTTP
    status as a string, 'tls-refused' when the TLS handshake is rejected, or
    'error: ...' on unexpected transport failures."""
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=ctx, timeout=30)
    try:
        payload = json.dumps(body) if body is not None else None
        req_headers = dict(headers)
        if payload is not None:
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        resp.read()
        return str(resp.status)
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, http.client.RemoteDisconnected):
        return "tls-refused"
    except (OSError, http.client.HTTPException) as e:
        return f"error: {type(e).__name__}: {e}"
    finally:
        conn.close()


def try_stolen_token(victim: Machine, tenant: str, url: str, refresh: str, ca: pathlib.Path, *,
                     access_token: str | None = None,
                     other_cert: pathlib.Path | None = None,
                     other_key: pathlib.Path | None = None) -> dict[str, str]:
    """S19 (#63): try a machine's refresh token (and optionally access token)
    with NO client certificate, and with ANOTHER machine's client certificate.
    None of these may succeed: tokens are bound to their machine's client cert."""
    no_cert_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    no_cert_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    refresh_path = f"/v1/tenants/{tenant}/token/refresh"
    refresh_body = {"refresh_token": refresh.strip(), "audience": "felix-controlplane"}
    got = {
        "no_cert_refresh": _probe_http(url, "POST", refresh_path, refresh_body, {}, no_cert_ctx),
    }
    if access_token is not None:
        got["no_cert_access"] = _probe_http(
            url, "GET", f"/v1/nodes/{victim.name}", None,
            {"Authorization": f"Bearer {access_token}"}, no_cert_ctx,
        )
    if other_cert is not None and other_key is not None:
        other_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
        other_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        other_ctx.load_cert_chain(str(other_cert), str(other_key))
        got["other_cert_refresh"] = _probe_http(url, "POST", refresh_path, refresh_body, {}, other_ctx)
        if access_token is not None:
            got["other_cert_access"] = _probe_http(
                url, "GET", f"/v1/nodes/{victim.name}", None,
                {"Authorization": f"Bearer {access_token}"}, other_ctx,
            )
    return got


def stolen_token_errors(victim: Machine, got: dict[str, str], *,
                        checked_other: bool = False,
                        checked_access: bool = False) -> list[str]:
    """Why the stolen-token probes did not prove tokens are useless without
    their machine's own client certificate (S19 #63)."""
    if "read" in got:
        return [f"{victim.name}: stolen-token check did not run: {got['read']}"]
    required = ["no_cert_refresh"]
    if checked_access:
        required.append("no_cert_access")
    if checked_other:
        required.append("other_cert_refresh")
        if checked_access:
            required.append("other_cert_access")
    errors = []
    for key in required:
        ans = got.get(key, "not tried")
        if ans not in REFUSED_OUTCOMES:
            errors.append(
                f"{victim.name}: stolen-token probe {key} got {ans!r}, expected refusal ({'/'.join(REFUSED_OUTCOMES)})"
            )
    return errors


def revocation_target(ms: list[Machine]) -> Machine:
    """Pick 1 machine to revoke out of a 3+ machine cluster while keeping
    quorum and at least 1 storage broker alive (#63 S19)."""
    if len(ms) < 3:
        raise ValueError(f"3-machine revocation needs at least 3 machines, got {len(ms)}")
    storage = [m for m in ms if m.role == "storage"]
    if len(storage) >= 2:
        return storage[-1]
    cores = [m for m in ms if m.role == "core"]
    if len(cores) >= 3:
        return cores[-1]
    raise ValueError(f"cannot revoke 1 of {len(ms)} machines while keeping quorum and a storage broker")


def surviving_machines(ms: list[Machine], target: Machine) -> list[Machine]:
    """The machines that must keep working after `target` is revoked."""
    return [m for m in ms if m != target]


def try_revoked_access(target: Machine, tenant: str, url: str, refresh: str,
                       cert: pathlib.Path, key: pathlib.Path, ca: pathlib.Path) -> dict[str, str]:
    """After `target` is revoked at the control plane, verify its refresh token
    and client-cert-only control-plane requests are refused."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(key))
    refresh_path = f"/v1/tenants/{tenant}/token/refresh"
    refresh_body = {"refresh_token": refresh.strip(), "audience": "felix-controlplane"}
    return {
        "revoked_refresh": _probe_http(url, "POST", refresh_path, refresh_body, {}, ctx),
        "revoked_cp_read": _probe_http(url, "GET", f"/v1/nodes/{target.name}", None, {}, ctx),
    }


def revocation_errors(target: Machine, survivors: list[Machine], got: dict) -> list[str]:
    """Why a 3-machine revocation scenario did not satisfy S19 (#63):
    revoking 1 of 3 machines cuts it off at both issuer and control plane
    while the surviving 2+ machines keep working."""
    if not got:
        return [f"revocation ({target.name}): revocation check did not run"]
    if "stopped" in got:
        return [f"revocation ({target.name}): {got['stopped']}"]
    errors = []
    if got.get("issuer_revoke") != "done":
        errors.append(f"revocation ({target.name}): issuer revoke-node did not succeed ({got.get('issuer_revoke')!r})")
    if got.get("cp_revoke") not in (200, 204):
        errors.append(f"revocation ({target.name}): control-plane revoke got {got.get('cp_revoke')!r}, not 200/204")
    if got.get("revoked_refresh") not in REFUSED_OUTCOMES:
        errors.append(
            f"revocation ({target.name}): revoked machine refresh got {got.get('revoked_refresh')!r}, expected refusal"
        )
    if got.get("revoked_renew") != "refused":
        errors.append(
            f"revocation ({target.name}): issuer renewal for revoked machine was {got.get('revoked_renew')!r}, not 'refused'"
        )
    survivor_nodes = got.get("survivor_nodes", {})
    for s in survivors:
        if s.role == "storage" and survivor_nodes.get(s.name) != 200:
            errors.append(
                f"revocation ({target.name}): surviving storage {s.name} answered {survivor_nodes.get(s.name)!r}, not 200"
            )
    if got.get("survivor_record") != "read back":
        errors.append(
            f"revocation ({target.name}): surviving machines record round-trip was {got.get('survivor_record')!r}, not 'read back'"
        )
    return errors


# --- vms: the machines, inside the pinned container ------------------------------

def _stop_vtpm(proc: subprocess.Popen | None, sock: pathlib.Path | None) -> None:
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(5)
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if sock is not None:
        sock.unlink(missing_ok=True)


def vms(args: argparse.Namespace) -> int:
    """Boot, power off and stop machines as the host asks in ctl/: a file
    boot-<name>-<run> (JSON: disk, tap, byte, memory[, vtpm, ek_ca_conf]) boots
    that disk (starting swtpm beside qemu when `vtpm` is true, #268);
    stop-<name>-<run> presses its power button, and kills it
    POWER_OFF_WAIT later;
    quit presses every power button and ends once all are off. When a
    machine's qemu exits, exited-<name>-<run> holds its status."""
    out, ctl = args.out, args.work / "ctl"
    out.mkdir(parents=True, exist_ok=True)
    ctl.mkdir(parents=True, exist_ok=True)
    accel = bi.pick_accel("auto", os.access("/dev/kvm", os.R_OK | os.W_OK))
    swtpm_bin = getattr(args, "swtpm", "swtpm")
    swtpm_setup_bin = getattr(args, "swtpm_setup", "swtpm_setup")
    running: dict[str, tuple[str, subprocess.Popen, float | None, subprocess.Popen | None, pathlib.Path | None]] = {}
    seen: set[str] = set()
    (ctl / "ready").write_text(accel + "\n")
    quitting = None
    while True:
        for f in sorted(ctl.glob("boot-*")) if quitting is None else []:
            key = f.name[len("boot-"):]
            if key in seen:
                continue
            req = json.loads(f.read_text())
            if req["name"] in running:
                continue  # its last run is still going: wait for it to exit
            seen.add(key)
            vars_ = args.work / f"vars-{req['name']}.fd"
            if not vars_.exists():
                shutil.copyfile(args.ovmf_vars, vars_)
            (args.work / f"qmp-{req['name']}.sock").unlink(missing_ok=True)
            cmd = bi.qemu_command(args.qemu, accel, args.work / req["disk"], args.ovmf_code, vars_,
                                  out / f"serial-{key}.log", snapshot=False, arch=args.arch,
                                  qmp=args.work / f"qmp-{req['name']}.sock", nic=(req["tap"], req["byte"]),
                                  memory_mib=req["memory"])
            tpm_proc: subprocess.Popen | None = None
            tpm_sock: pathlib.Path | None = None
            if req.get("vtpm"):
                tpm_state = args.work / f"tpm-{req['name']}"
                tpm_state.mkdir(mode=0o700, exist_ok=True)
                ek_ca_conf = pathlib.Path(req["ek_ca_conf"]) if req.get("ek_ca_conf") else None
                if not (tpm_state / "tpm2-00.permall").exists() and shutil.which(swtpm_setup_bin):
                    subprocess.run(
                        jt.swtpm_setup_command(tpm_state, ek_ca_conf, swtpm_setup=swtpm_setup_bin),
                        check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                tpm_sock = args.work / f"tpm-{req['name']}.sock"
                tpm_sock.unlink(missing_ok=True)
                tpm_cmd = jt.swtpm_command(tpm_state, tpm_sock, swtpm=swtpm_bin, log_file=out / f"swtpm-{key}.log")
                tpm_proc = subprocess.Popen(tpm_cmd, stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                deadline = time.monotonic() + 5.0
                while not tpm_sock.exists() and tpm_proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                cmd += jt.qemu_vtpm_args(tpm_sock, args.arch)
            print(f"+ {key}:", " ".join(cmd), flush=True)
            with (out / f"qemu-{key}.stderr").open("wb") as err:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
            running[req["name"]] = (key, proc, None, tpm_proc, tpm_sock)
            (ctl / f"started-{key}").write_text(accel + "\n")
        for name, (key, p, stopping, tpm_proc, tpm_sock) in list(running.items()):
            if p.poll() is not None:
                print(f"{key} exited {p.returncode}", flush=True)
                _stop_vtpm(tpm_proc, tpm_sock)
                (ctl / f"exited-{key}").write_text(f"{p.returncode}\n")
                del running[name]
            elif stopping is None and ((ctl / f"stop-{key}").exists() or quitting is not None):
                why = bi.qmp_powerdown(args.work / f"qmp-{name}.sock")
                print(f"{key}: power button {'pressed' if why is None else why}", flush=True)
                running[name] = (key, p, time.monotonic(), tpm_proc, tpm_sock)
            elif stopping is not None and time.monotonic() - stopping > POWER_OFF_WAIT:
                print(f"{key}: no power off in {POWER_OFF_WAIT} s, killed", flush=True)
                p.kill()
                p.wait()
        if quitting is None and (ctl / "quit").exists():
            quitting = time.monotonic()
        if quitting is not None and not running:
            break
        time.sleep(0.2)
    os.system(f"chmod -R a+rX {out} {ctl}")
    return 0


# --- run: the host's part -----------------------------------------------------------

def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sh(*cmd: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, **kw)


def within(seconds: float, what, every: float = 2.0):
    deadline = time.monotonic() + seconds
    while True:
        got = what()
        if got or time.monotonic() >= deadline:
            return got
        time.sleep(every)


def partition(disk: pathlib.Path, name: str) -> dict:
    parts = [p for p in ci.read_gpt(disk) if p["name"] == name]
    if len(parts) != 1:
        raise ValueError(f"{disk.name}: not one {name} partition")
    return parts[0]


def zeroed(disk: pathlib.Path) -> bool:
    part = partition(disk, "ninelives-config")
    with disk.open("rb") as f:
        f.seek(part["offset"])
        return not any(f.read(part["size"]))


class Run:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.work, self.out = args.work, args.out
        self.shared = self.work / "shared"
        self.ctl = self.shared / "ctl"
        self.vms_out = self.shared / "vms"
        self.state = self.work / "ceremony"
        self.configs = self.work / "configs"
        self.ms = machines(args.founders, args.storage)
        self.refusers = refusers()
        # What went wrong while a refusal case ran, by case.
        self.refusals: dict[str, str] = {}
        # When the last machine joined, which the renewal run waits from.
        self.last_join: float | None = None
        # The clean shutdown's records: acknowledged, read back, and what
        # went wrong while it ran.
        self.shutdown: dict = {"acked": [], "read": "", "said": None}
        self.runs: dict[str, int] = {}
        self.tokens: dict[str, str] = {}
        self.approvals: dict[str, str] = {}
        self.container = f"ninelives-formation-{os.getpid()}"
        self.dhcp: dhcp_server.Server | None = None
        self.refused: dict[str, dict[str, str]] = {}
        self.people: dict[str, tuple[bool, str]] = {}
        self.operator: dict = {}
        self.fx_dir = self.work / "fx"
        self.ek_ca_dir = self.shared / "ek-ca"
        self.ek_ca_conf: str | None = None
        self.stolen: dict[str, dict[str, str]] = {}
        self.revocation: dict = {}
        self.rev_target: Machine | None = (
            revocation_target(self.ms) if getattr(args, "test_revocation", False) else None
        )

    # the ceremony

    def ceremony(self, *argv: str) -> str:
        p = subprocess.run([str(self.args.ceremony_bin), *argv, "--state", str(self.state)],
                           capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(f"nl-test-ceremony {argv[0]}: {p.stderr.strip()}")
        return p.stdout.strip()

    def admin(self, *argv: str) -> str:
        """An Admin command, tried again while the issuer cannot be reached:
        serving starts a moment after its record."""
        last = None
        for _ in range(ADMIN_TRIES):
            try:
                return self.ceremony(*argv)
            except RuntimeError as e:
                last = e
                if "could not reach the issuer" not in str(e):
                    raise
                time.sleep(ADMIN_EVERY)
        raise RuntimeError(f"{last}, {ADMIN_TRIES} times")

    # disks and machines

    def disk(self, m: Machine) -> pathlib.Path:
        return self.shared / m.disk

    def serial(self, m: Machine) -> pathlib.Path:
        return self.vms_out / f"serial-{m.name}-{self.runs.get(m.name, 0)}.log"

    def console(self, m: Machine) -> list[dict]:
        f = self.serial(m)
        return records(bi.read_log(f)) if f.is_file() else []

    def boot(self, m: Machine, *, vtpm: bool | None = None) -> None:
        run = self.runs.get(m.name, 0) + 1
        self.runs[m.name] = run
        key = f"{m.name}-{run}"
        use_vtpm = bool(getattr(self.args, "attested", False) and m.role in ("core", "issuer")) if vtpm is None else vtpm
        req: dict = {"name": m.name, "disk": m.disk, "tap": m.tap, "byte": m.byte, "memory": MEMORY_MIB[m.role]}
        if use_vtpm:
            req["vtpm"] = True
            if self.ek_ca_conf is not None:
                req["ek_ca_conf"] = self.ek_ca_conf
        tmp = self.ctl / f".boot-{key}"
        tmp.write_text(json.dumps(req))
        tmp.rename(self.ctl / f"boot-{key}")
        if not within(60, lambda: (self.ctl / f"started-{key}").exists(), every=0.5):
            raise RuntimeError(f"{key} did not start; see vms.log")
        log(f"{key} booting")

    def exited(self, m: Machine) -> bool:
        return (self.ctl / f"exited-{m.name}-{self.runs.get(m.name, 0)}").exists()

    def power_off(self, m: Machine) -> None:
        key = f"{m.name}-{self.runs[m.name]}"
        (self.ctl / f"stop-{key}").write_text("")
        if not within(STOP_WAIT, lambda: self.exited(m), every=1):
            raise RuntimeError(f"{key} did not power off")
        log(f"{key} powered off")

    # network

    def net_up(self) -> None:
        sh("ip", "link", "add", BRIDGE, "type", "bridge")
        sh("ip", "addr", "add", f"{HOST}/{PREFIX}", "dev", BRIDGE)
        sh("ip", "link", "set", BRIDGE, "up")
        for m in [issuer_machine(), *self.ms, *self.refusers]:
            sh("ip", "tuntap", "add", "dev", m.tap, "mode", "tap")
            sh("ip", "link", "set", m.tap, "master", BRIDGE)
            sh("ip", "link", "set", m.tap, "up")
        # Docker's FORWARD policy is DROP, and with br_netfilter loaded
        # bridged frames pass through it: let the machines reach one another.
        sh("iptables", "-I", "FORWARD", "-i", BRIDGE, "-o", BRIDGE, "-j", "ACCEPT", check=False)
        dhcp_log = self.out / "dhcp.log"

        def note(line: str) -> None:
            with dhcp_log.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

        self.dhcp = dhcp_server.Server(BRIDGE, HOST, PREFIX, leases([*self.ms, *self.refusers]), log=note).start()

    def net_down(self) -> None:
        if self.dhcp is not None:
            self.dhcp.stop()
            self.dhcp = None
        sh("iptables", "-D", "FORWARD", "-i", BRIDGE, "-o", BRIDGE, "-j", "ACCEPT", check=False, capture_output=True)
        for m in [issuer_machine(), *self.ms, *self.refusers]:
            sh("ip", "link", "del", m.tap, check=False, capture_output=True)
        sh("ip", "link", "del", BRIDGE, check=False, capture_output=True)

    def supervisor(self) -> subprocess.Popen:
        container = sh("sed", "-n", 's/^image = "\\(.*\\)"/\\1/p', str(REPO / "images" / "tools.toml"),
                       capture_output=True, text=True).stdout.strip()
        cmd = ["docker", "run", "--rm", "--name", self.container, "--network", "host",
               "--device", "/dev/kvm", "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN",
               "-e", "NL_ARCH=x86_64", "-v", f"{REPO}:/src:ro", "-v", f"{self.shared}:/shared",
               container, "/src/scripts/boot-run.sh", "formation", "--work", "/tmp/work", "--disks", "/shared",
               "--out", "/shared/vms"]
        if not os.path.exists("/dev/kvm"):
            cmd.remove("--device")
            cmd.remove("/dev/kvm")
        log("starting the machines' container: " + " ".join(cmd))
        with (self.out / "vms.log").open("wb") as out:
            return subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)

    # the steps

    def issuer_provisioned(self) -> None:
        iss = issuer_machine()
        if getattr(self.args, "attested", False):
            cert, key = jt.generate_ci_ek_ca(self.ek_ca_dir, self.args.ceremony_bin)
            jt.write_ci_ek_ca_config(self.ek_ca_dir, cert, key)
            # Container sees self.shared mounted at /shared.
            self.ek_ca_conf = "/shared/ek-ca/swtpm_setup.conf"
            log(f"CI/test-only EK CA ready in {self.ek_ca_dir}")
        short = self.args.leaf_lifetime_s
        log(self.ceremony("request", *request_args(self.ms, self.args.bootstrap_listener, self.args.core_workloads),
                          *(["--development", "--leaf-lifetime-s", str(short)] if short else [])))
        jt.write_config(self.disk(iss), (self.state / "request").read_bytes())
        write_partition(self.disk(iss), PEOPLE_PARTITION, (self.state / "people-request").read_bytes())
        self.boot(iss)
        for service, header, answer, name in ((PROVISION, ISSUER_HEADER, "answer", "block"),
                                              (PEOPLE, PEOPLE_HEADER, "people-answer", "people-block")):
            block = within(ISSUER_TIMEOUT,
                           lambda: block_text(self.console(iss), service, header) or self.exited(iss) and "exited")
            if not block or block == "exited":
                raise RuntimeError(f"{service} showed no provisioning block within {ISSUER_TIMEOUT} s")
            (self.work / name).write_text(block)
            log(self.ceremony(answer, "--block", str(self.work / name)))
        self.power_off(iss)
        jt.write_config(self.disk(iss), (self.state / "answer").read_bytes())
        write_partition(self.disk(iss), PEOPLE_PARTITION, (self.state / "people-answer").read_bytes())
        self.boot(iss)

        def serving():
            recs = self.console(iss)
            if failed(recs, PROVISION) or failed(recs, PEOPLE):
                return "failed"
            return provisioned(recs) and provisioned(recs, PEOPLE, PEOPLE_SERVE) or self.exited(iss) and "exited"

        got = within(ISSUER_TIMEOUT, serving)
        if got is not True:
            raise RuntimeError(f"the issuer is not serving ({got or 'timed out'})")
        uki_hash = getattr(self.args, "uki_hash", None)
        pcr11 = getattr(self.args, "pcr11", None)
        if getattr(self.args, "attested", False) and uki_hash and pcr11:
            allow_args = [
                "allow-image", "--uki", uki_hash, "--pcr11", pcr11,
                "--name", getattr(self.args, "image_name", "ci-production"),
            ]
            kernel_hash = getattr(self.args, "kernel_hash", None)
            if kernel_hash:
                allow_args += ["--kernel", kernel_hash]
            log(self.admin(*allow_args))
        log("issuer and nl-people provisioned and serving")

    def tokens_made(self) -> None:
        """The founders' tokens and Form, as the ceremony's operator. The
        storage machines' tokens come later, from fx (operator_steps)."""
        self.configs.mkdir(mode=0o700)
        for m in [m for m in self.ms if m.role == "core"]:
            said = self.admin("make-token", "--role", m.role, "--node", m.name, "--address", m.address,
                              "--out", str(self.configs / m.name))
            role, token, node = token_line(said)
            if (role, node) != (m.role, m.name):
                raise RuntimeError(f"make-token for {m.name} said {said!r}")
            self.tokens[m.name] = token
            log(f"{m.role} token for {m.name} at {m.address}")
        founders = [m.name for m in self.ms if m.role == "core"]
        log(self.admin("form", *[x for n in founders for x in ("--node", n)]))

    def joined(self) -> str | None:
        """Boot the founders with their configs, approve each core join from
        its console, and wait for every join and form to finish."""
        founders = [m for m in self.ms if m.role == "core"]
        for m in founders:
            jt.write_config(self.disk(m), (self.configs / m.name).read_bytes())
        for m in founders:
            self.boot(m)

        def done():
            for m in founders:
                recs = self.console(m)
                if m.role == "core" and m.name not in self.approvals and (fp := fingerprint(recs)):
                    try:
                        log(self.admin("approve", "--token", self.tokens[m.name], "--fingerprint", fp))
                        self.approvals[m.name] = "done"
                    except RuntimeError as e:
                        self.approvals[m.name] = str(e)
                        return f"approving {m.name}: {e}"
                if failed(recs, JOIN):
                    return f"{m.name}'s join failed"
                if self.exited(m):
                    return f"{m.name} powered off"
            return all(exited_zero(self.console(m), JOIN) for m in founders)

        got = within(JOIN_TIMEOUT, done, every=3)
        if got is not True:
            return f"the joins did not all finish ({got or f'{JOIN_TIMEOUT} s'})"
        log("every founder joined")
        cores = [m for m in self.ms if m.role == "core"]

        def formed():
            for m in cores:
                if failed(self.console(m), FORM):
                    return f"{m.name}'s form failed"
            return all(exited_zero(self.console(m), FORM) for m in cores)

        got = within(FORM_TIMEOUT, formed, every=3)
        if got is not True:
            return f"the founders did not all form ({got or f'{FORM_TIMEOUT} s'})"
        log(f"every founder's form exited 0; {SETTLE} s for the brokers and the renewal helpers")
        time.sleep(SETTLE)
        return None

    def people_handshakes(self) -> None:
        """The operator's Certify at nl-people, then the People certificate
        offered to each listener (sign-in.md, I7)."""
        iss = issuer_machine()
        cert = self.work / "operator-people.pem"
        log(self.admin("certify", "--address", f"{iss.address}:{PEOPLE_PORT}", "--out", str(cert)))
        key = self.work / "operator-key.pem"
        der = (self.state / "operator.key").read_bytes()
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            text = base64.b64encode(der).decode()
            f.write("-----BEGIN PRIVATE KEY-----\n"
                    + "".join(text[i:i + 64] + "\n" for i in range(0, len(text), 64))
                    + "-----END PRIVATE KEY-----\n")
        for name, address, port, takes, alpn in people_listeners(self.ms):
            got = handshake(address, port, cert, key, alpn)
            self.people[name] = (takes, got)
            log(f"People certificate at {name} ({address}:{port}): {got}")

    # the operator, with fx and felixctl

    def fx(self, *argv: str, timeout: float = 300) -> str:
        """fx as the operator; its output, or RuntimeError with what it said."""
        p = subprocess.run([str(self.args.fx_bin), *argv], capture_output=True, text=True, timeout=timeout,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(self.fx_dir)})
        if p.returncode != 0:
            raise RuntimeError(f"fx {' '.join(argv[:2])}: exit {p.returncode}: {scrubbed(p.stderr.strip())[-600:]}")
        return p.stdout

    def fx_settings(self) -> None:
        """The operator's files for fx: their certificate and key as PEM,
        the issuer root's pin from a founder's join config, and the cluster
        root, the control plane's CA, from the provisioning answer."""
        self.fx_dir.mkdir(mode=0o700)
        (self.fx_dir / "tokens").mkdir(mode=0o700)
        write_private(self.fx_dir / "operator-cert.pem", pem((self.state / "operator.der").read_bytes(), "CERTIFICATE"))
        shutil.copyfile(self.work / "operator-key.pem", self.fx_dir / "operator-key.pem")
        os.chmod(self.fx_dir / "operator-key.pem", 0o600)
        answer = framed_records((self.state / "answer").read_bytes(), ANSWER_MAGIC)
        (self.fx_dir / "cluster.pem").write_text(pem(answer[ANSWER_CLUSTER_ROOT][0], "CERTIFICATE"))
        first = next(m for m in self.ms if m.role == "core")
        root = jt.pins((self.configs / first.name).read_bytes())["issuer"].hex()
        env = cluster_env(self.ms)
        self.issuer_settings = ["--issuer", f"{issuer_machine().address}:{ISSUER_PORT}", "--issuer-name", ISSUER_NAME,
                                "--issuer-root", root, "--operator-cert", str(self.fx_dir / "operator-cert.pem"),
                                "--operator-key", str(self.fx_dir / "operator-key.pem")]
        self.cp_settings = ["--control-plane", urllib.parse.urlsplit(env["FELIX_CONTROLPLANE_URL"]).netloc,
                            "--tenant", env["FELIX_AUTH_TENANT"], "--ca-file", str(self.fx_dir / "cluster.pem")]

    def operator_token(self, audience: str) -> pathlib.Path:
        """The operator's Felix token for `audience`, kept good by fx; its
        People certificate is beside it."""
        self.fx("cluster", "token", "--audience", audience, "--token-dir", str(self.fx_dir / "tokens"),
                *self.issuer_settings, *self.cp_settings)
        return self.fx_dir / "tokens" / CLUSTER / f"{audience}.jwt"

    def cp_get(self, path: str) -> int | str:
        """A GET at the first founder's control plane as the operator: its
        status, or why there was none."""
        status, _ = self.cp_get_body(path)
        return status

    def cp_get_body(self, path: str) -> tuple[int | str, bytes]:
        """A GET at the first founder's control plane as the operator: its
        status (or error string) and response body."""
        token = self.operator_token("controlplane").read_text().strip()
        url = urllib.parse.urlsplit(cluster_env(self.ms)["FELIX_CONTROLPLANE_URL"])
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.fx_dir / "cluster.pem"))
        ctx.load_cert_chain(str(self.fx_dir / "tokens" / CLUSTER / "operator.pem"), str(self.fx_dir / "operator-key.pem"))
        conn = http.client.HTTPSConnection(url.hostname, url.port, context=ctx, timeout=30)
        try:
            conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
            resp = conn.getresponse()
            return resp.status, resp.read()
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            return f"{type(e).__name__}: {e}", b""
        finally:
            conn.close()

    def felixctl(self, *argv: str, namespace: str = FELIXD_NAMESPACE, stdin: str | None = None) -> tuple[int, str]:
        """felixctl from its pinned image as the operator, on the host's
        network, with fresh copies of the operator's tokens."""
        cp, broker = self.operator_token("controlplane"), self.operator_token("broker")
        files = pathlib.Path(tempfile.mkdtemp(prefix="formation-felixctl-"))
        try:
            for src, name in ((cp, "controlplane.jwt"), (broker, "broker.jwt"),
                              (self.fx_dir / "cluster.pem", "cluster.pem"),
                              (self.fx_dir / "tokens" / CLUSTER / "operator.pem", "operator.pem"),
                              (self.fx_dir / "operator-key.pem", "operator-key.pem")):
                shutil.copyfile(src, files / name)
            env = felixctl_env(self.ms, "/operator", namespace)
            cmd = ["docker", "run", "--rm", "-i", "--network", "host", "--user", "0:0",
                   "-v", f"{files}:/operator:ro", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")],
                   self.args.felixctl, *argv]
            try:
                p = subprocess.run(cmd, input=stdin or "", capture_output=True, text=True, timeout=FELIXCTL_TIMEOUT)
                return p.returncode, scrubbed(p.stdout + p.stderr)
            except subprocess.TimeoutExpired:
                return 124, f"felixctl {' '.join(argv)}: timed out"
        finally:
            shutil.rmtree(files, ignore_errors=True)

    def operator_steps(self) -> None:
        """Steps 7 and 8: the storage machines admitted after formation with
        fx, `felixd init`, felixd on a storage machine, and a record through
        the storage brokers. What each came to goes in self.operator."""
        got = self.operator
        got["grants"], got["registered"] = {}, {}
        try:
            self.fx_settings()
            storage = [m for m in self.ms if m.role == "storage"]
            for m in storage:
                cp = self.operator_token("controlplane")
                said = self.fx("issuer", "make-token", "storage", m.name, "--address", m.address,
                               "--out", str(self.configs / m.name), "--yes", *self.issuer_settings, *self.cp_settings,
                               "--token-file", str(cp),
                               "--cert-file", str(self.fx_dir / "tokens" / CLUSTER / "operator.pem"),
                               "--key-file", str(self.fx_dir / "operator-key.pem"))
                log(scrubbed(said.strip()))
                role, token, node = token_line(said)
                if (role, node) != ("storage", m.name):
                    raise RuntimeError(f"fx make-token for {m.name} said {said!r}")
                self.tokens[m.name] = token
                got["grants"][m.name] = grant_errors(m, said)
                jt.write_config(self.disk(m), (self.configs / m.name).read_bytes())
                self.boot(m)

            def joined():
                for m in storage:
                    if failed(self.console(m), JOIN):
                        return f"{m.name}'s join failed"
                return all(exited_zero(self.console(m), JOIN) for m in storage)

            if within(STORAGE_TIMEOUT, joined, every=3) is not True:
                raise RuntimeError("the storage machines did not all join")
            log("every storage machine joined, after formation")
            self.last_join = time.monotonic()
            for m in storage:
                within(STORAGE_TIMEOUT, lambda m=m: self.cp_get(f"/v1/nodes/{m.name}") == 200, every=10)
                got["registered"][m.name] = self.cp_get(f"/v1/nodes/{m.name}")
                log(f"{m.name}'s broker at the control plane: {got['registered'][m.name]}")
            env = cluster_env(self.ms)
            try:
                said = self.fx("cluster", "init", "--felixd", str(self.args.felixd),
                               "--admission", str(self.args.admission),
                               "--brokers", ",".join(f"{m.address}:{CLIENT_PORT}" for m in storage),
                               "--server-name", env["FELIX_SERVER_NAME"],
                               "--replication-factor", "1", "--yes", "--token-dir", str(self.fx_dir / "tokens"),
                               *self.issuer_settings, *self.cp_settings, timeout=600)
                log(scrubbed(said.strip())[-2000:])
                got["init"] = 0
            except RuntimeError as e:
                got["init"] = str(e)
                return
            first = storage[0]
            last = [0, ""]

            def written():
                last[:] = self.felixctl("cache", "get", NODES_CACHE, first.name)
                return last[0] == 0 and bool(last[1].strip())

            got["felixd"] = "written" if within(FELIXD_TIMEOUT, written, every=15) else \
                f"exit {last[0]}: {last[1].strip()[-300:]}"
            log(f"{first.name}'s felixd in {NODES_CACHE}: {got['felixd']}")
            nonce = f"formation-{os.getpid()}-{time.time_ns()}"
            for argv in (("namespace", "create", CHECK_NAMESPACE),
                         ("stream", "create", CHECK_STREAM, "--replication", "1")):
                code, out = self.felixctl(*argv, namespace=CHECK_NAMESPACE)
                if code != 0:
                    got["record"] = f"felixctl {' '.join(argv)}: exit {code}: {out.strip()[-300:]}"
                    return
            # A stream made a moment ago has no broker yet.
            for _ in range(12):
                code, out = self.felixctl("pub", CHECK_STREAM, nonce, namespace=CHECK_NAMESPACE)
                if code == 0:
                    break
                time.sleep(5)
            if code != 0:
                got["record"] = f"felixctl pub: exit {code}: {out.strip()[-300:]}"
                return
            code, out = self.felixctl("sub", CHECK_STREAM, "--from", "earliest", "--count", "1",
                                      namespace=CHECK_NAMESPACE)
            got["record"] = "read back" if code == 0 and nonce in out else \
                f"felixctl sub: exit {code}: {out.strip()[-300:]}"
            log(f"a record through the storage brokers: {got['record']}")
            ps, pbody = self.cp_get_body(f"/v1/tenants/{CLUSTER}/rbac/policies")
            gs, gbody = self.cp_get_body(f"/v1/tenants/{CLUSTER}/rbac/groupings")
            if ps == 200 and gs == 200:
                got["system_rbac"] = system_rbac_errors(json.loads(pbody), json.loads(gbody))
            else:
                got["system_rbac"] = [f"system RBAC check could not read control plane (policies={ps}, groupings={gs})"]
            log(f"system namespace RBAC isolation: {'ok' if not got['system_rbac'] else got['system_rbac']}")
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
            got["stopped"] = f"{type(e).__name__}: {e}"

    def cp_post(self, path: str, body: dict) -> tuple[int | str, bytes]:
        """A JSON POST to the first founder's control plane as the operator."""
        token = self.operator_token("controlplane").read_text().strip()
        url = cluster_env(self.ms)["FELIX_CONTROLPLANE_URL"]
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.fx_dir / "cluster.pem"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(self.fx_dir / "tokens" / CLUSTER / "operator.pem"), str(self.fx_dir / "operator-key.pem"))
        try:
            return ask(url, path, body, {"Authorization": f"Bearer {token}"}, ctx)
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            return f"{type(e).__name__}: {e}", b""

    def machine_cannot_grant(self) -> None:
        """The first storage machine powered off, its broker's own refresh
        token and client certificate read from its data partition: first
        verify S19 stolen-token-without-cert refusal (without consuming the
        one-shot refresh token), then verify the machine's own token and cert
        are refused (403) on grant attempts at the control plane."""
        m = next(x for x in self.ms if x.role == "storage")
        if m.name not in self.runs:
            self.refused[m.name] = {"read": "it never booted"}
            self.stolen[m.name] = {"read": "it never booted"}
            return
        self.power_off(m)
        creds = pathlib.Path(tempfile.mkdtemp(prefix="formation-creds-"))
        try:
            with self.mounted(m) as data:
                for rel in (MACHINE_REFRESH, MACHINE_CERT, MACHINE_KEY, CLUSTER_CA):
                    src = data / rel
                    if not src.is_file():
                        self.refused[m.name] = {"read": f"{rel} is missing"}
                        self.stolen[m.name] = {"read": f"{rel} is missing"}
                        return
                    shutil.copyfile(src, creds / pathlib.Path(rel).name)
                    os.chmod(creds / pathlib.Path(rel).name, 0o600)
            refresh = (creds / pathlib.Path(MACHINE_REFRESH).name).read_text()
            env = cluster_env(self.ms)
            op_cert = self.fx_dir / "tokens" / CLUSTER / "operator.pem"
            op_key = self.fx_dir / "operator-key.pem"
            self.stolen[m.name] = try_stolen_token(
                m, env["FELIX_AUTH_TENANT"], env["FELIX_CONTROLPLANE_URL"], refresh,
                creds / pathlib.Path(CLUSTER_CA).name,
                other_cert=op_cert if op_cert.is_file() else None,
                other_key=op_key if op_key.is_file() else None,
            )
            log(f"{m.name}'s stolen refresh token without its client cert: {self.stolen[m.name]}")
            self.refused[m.name] = try_grants(
                m, env["FELIX_AUTH_TENANT"], env["FELIX_CONTROLPLANE_URL"], refresh,
                creds / pathlib.Path(MACHINE_CERT).name, creds / pathlib.Path(MACHINE_KEY).name,
                creds / pathlib.Path(CLUSTER_CA).name)
            log(f"{m.name}'s own token writing a rule and a grouping: {self.refused[m.name]}")
        finally:
            shutil.rmtree(creds, ignore_errors=True)

    def revoke_one_of_three(self) -> None:
        """S19 (#63): revoke 1 of 3+ machines at both the issuer and the
        control plane, verify its refresh token and renewal are refused, and
        verify the surviving machines keep serving reads and writes."""
        target = self.rev_target
        if target is None:
            return
        survivors = surviving_machines(self.ms, target)
        got = self.revocation
        got["target"] = target.name
        got["survivor_nodes"] = {}
        creds = pathlib.Path(tempfile.mkdtemp(prefix="formation-revoke-"))
        try:
            if target.name not in self.runs:
                got["stopped"] = f"{target.name} never booted"
                return
            self.power_off(target)
            with self.mounted(target) as data:
                for rel in (MACHINE_REFRESH, MACHINE_CERT, MACHINE_KEY, CLUSTER_CA):
                    src = data / rel
                    if not src.is_file():
                        got["stopped"] = f"{target.name}: {rel} is missing"
                        return
                    shutil.copyfile(src, creds / pathlib.Path(rel).name)
                    os.chmod(creds / pathlib.Path(rel).name, 0o600)
            refresh = (creds / pathlib.Path(MACHINE_REFRESH).name).read_text()
            cert_path = creds / pathlib.Path(MACHINE_CERT).name
            key_path = creds / pathlib.Path(MACHINE_KEY).name
            ca_path = creds / pathlib.Path(CLUSTER_CA).name
            certs = jt.pem_certificates(cert_path.read_text())
            principal = cert_principal(certs[0]) if certs else None
            if principal is None:
                got["stopped"] = f"{target.name}: no felix:principal SAN in {MACHINE_CERT}"
                return
            log(self.admin("revoke-node", "--node", target.name))
            got["issuer_revoke"] = "done"
            cp_status, _ = self.cp_post(
                f"/v1/tenants/{CLUSTER}/refresh-tokens/revoke",
                {"principal_id": principal},
            )
            got["cp_revoke"] = cp_status
            log(f"revoked {target.name} (principal {principal[:12]}…) at control plane: {cp_status}")
            env = cluster_env(self.ms)
            probe = try_revoked_access(
                target, env["FELIX_AUTH_TENANT"], env["FELIX_CONTROLPLANE_URL"],
                refresh, cert_path, key_path, ca_path,
            )
            got.update(probe)
            # Issuer refuses renewal from the revoked node's certificate.
            got["revoked_renew"] = handshake(issuer_machine().address, ISSUER_PORT, cert_path, key_path, [])
            log(f"revoked {target.name} probes: {probe}, issuer renew: {got['revoked_renew']}")
            # Surviving machines keep working: control plane answers for surviving
            # storage nodes and a fresh record round-trips through surviving brokers.
            for s in survivors:
                if s.role == "storage":
                    got["survivor_nodes"][s.name] = self.cp_get(f"/v1/nodes/{s.name}")
            nonce = f"survivor-{os.getpid()}-{time.time_ns()}"
            surviving_storage = [s for s in survivors if s.role == "storage"]
            orig_ms = self.ms
            try:
                self.ms = [m for m in orig_ms if m.role == "core" and m in survivors] + surviving_storage
                for argv in (("namespace", "create", CHECK_NAMESPACE),
                             ("stream", "create", SURVIVOR_STREAM, "--replication", "1")):
                    code, out = self.felixctl(*argv, namespace=CHECK_NAMESPACE)
                    if code != 0 and "exist" not in out:
                        got["survivor_record"] = f"felixctl {' '.join(argv)}: exit {code}: {out.strip()[-300:]}"
                        return
                code, out = 1, ""
                for _ in range(12):
                    code, out = self.felixctl("pub", SURVIVOR_STREAM, nonce, namespace=CHECK_NAMESPACE)
                    if code == 0:
                        break
                    time.sleep(5)
                if code != 0:
                    got["survivor_record"] = f"felixctl pub: exit {code}: {out.strip()[-300:]}"
                    return
                code, out = self.felixctl("sub", SURVIVOR_STREAM, "--from", "earliest", "--count", "1",
                                          namespace=CHECK_NAMESPACE)
                got["survivor_record"] = "read back" if code == 0 and nonce in out else \
                    f"felixctl sub: exit {code}: {out.strip()[-300:]}"
            finally:
                self.ms = orig_ms
            log(f"surviving machines after revoking {target.name}: {got['survivor_record']}")
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
            got["stopped"] = f"{type(e).__name__}: {e}"
        finally:
            shutil.rmtree(creds, ignore_errors=True)

    # after the run

    def joins_refused(self) -> None:
        """S20's refused joins (join.md, "Test plan"), one fresh
        machine at a time: a used, an expired and an unknown token, then a
        config that pins another root for the issuer. What went wrong while
        they ran goes in self.refusals; the verdict reads the consoles and the
        issuer's output once every machine is off."""
        by_case = dict(zip((case for case, _ in REFUSALS), self.refusers))
        storage = next(m for m in self.ms if m.role == "storage")
        used = (self.configs / storage.name).read_bytes()
        cluster_root = dict(config_records(used))[CONFIG_CLUSTER_ROOT]
        configs = {
            "reused": used,
            "unknown": retagged(used, CONFIG_TOKEN_ID, os.urandom(16)),
            "wrong-ca": retagged(used, CONFIG_ISSUER_ROOT, cluster_root),
        }
        late = by_case["expired"]
        try:
            cp = self.operator_token("controlplane")
            said = self.fx("issuer", "make-token", "storage", late.name, "--address", late.address,
                           "--lifetime-mins", "1", "--out", str(self.configs / late.name), "--yes",
                           *self.issuer_settings, *self.cp_settings, "--token-file", str(cp),
                           "--cert-file", str(self.fx_dir / "tokens" / CLUSTER / "operator.pem"),
                           "--key-file", str(self.fx_dir / "operator-key.pem"))
            made = time.monotonic()
            configs["expired"] = (self.configs / late.name).read_bytes()
            log(f"a one-minute token for {late.name}: {scrubbed(said.strip())[-200:]}")
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            self.refusals["expired"] = f"no one-minute token: {e}"
            made = None
        for case, m in by_case.items():
            if case not in configs:
                continue
            if case == "expired" and made is not None:
                time.sleep(max(0.0, made + EXPIRED_AFTER - time.monotonic()))
            try:
                sh("cp", "--sparse=always", str(self.args.image), str(self.disk(m)))
                jt.write_config(self.disk(m), configs[case])
                self.boot(m)
                if case in REFUSED_AS:
                    # Refused for good, then a second boot that stops at once.
                    for boot in (1, 2):
                        if not within(STORAGE_TIMEOUT, lambda m=m: failed(self.console(m), JOIN)
                                      or exited_zero(self.console(m), JOIN) or self.exited(m), every=3):
                            self.refusals.setdefault(case, f"boot {boot}: the join neither failed nor exited 0")
                        self.power_off(m)
                        if boot == 1:
                            self.boot(m)
                else:
                    time.sleep(RETRYING_FOR)
                    self.power_off(m)
                log(f"{m.name}: done")
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
                self.refusals[case] = f"{type(e).__name__}: {e}"

    def renewals_waited(self) -> None:
        """The renewal run: every machine up until each helper's renewal is
        due, at three quarters of a leaf's life at the latest, and a margin."""
        since = self.last_join if self.last_join is not None else time.monotonic()
        until = since + self.args.leaf_lifetime_s * 3 / 4 + RENEWAL_MARGIN
        log(f"waiting {round(until - time.monotonic())} s for the renewals")
        time.sleep(max(0.0, until - time.monotonic()))

    def shutdown_kept_records(self) -> None:
        """#48: records go to a stream of its own on the first storage
        machine one by one, and once some are acknowledged its power button is
        pressed while more are sent. After the next boot, which has its broker
        sign in again with the token on its disk, every acknowledged one is
        read back."""
        got = self.shutdown
        m = next(x for x in self.ms if x.role == "storage")
        try:
            for argv in (("namespace", "create", CHECK_NAMESPACE),
                         ("stream", "create", SHUTDOWN_STREAM, "--replication", "1")):
                code, out = self.felixctl(*argv, namespace=CHECK_NAMESPACE)
                if code != 0 and "exist" not in out:
                    got["said"] = f"felixctl {' '.join(argv)}: exit {code}: {out.strip()[-300:]}"
                    return
            run = f"shutdown-{os.getpid()}-{time.time_ns()}"
            n, pressed, stopping = 0, False, None
            deadline = time.monotonic() + STORAGE_TIMEOUT
            while time.monotonic() < deadline:
                nonce = f"{run}-{n}"
                n += 1
                code, _ = self.felixctl("pub", SHUTDOWN_STREAM, nonce, namespace=CHECK_NAMESPACE)
                if code == 0:
                    got["acked"].append(nonce)
                if not pressed and len(got["acked"]) >= ACKED_BEFORE_PRESS:
                    key = f"{m.name}-{self.runs[m.name]}"
                    (self.ctl / f"stop-{key}").write_text("")
                    pressed, stopping = True, time.monotonic()
                    log(f"{m.name}: power button pressed after {len(got['acked'])} acknowledged records")
                if pressed and self.exited(m):
                    break
                if not pressed and not got["acked"]:
                    time.sleep(5)  # its broker is still starting
            else:
                got["said"] = "no records acknowledged" if not pressed else f"{m.name} did not power off"
                return
            log(f"{m.name} off {round(time.monotonic() - stopping)} s after the press; "
                f"{len(got['acked'])} of {n} records acknowledged")
            self.boot(m)
            count = str(len(got["acked"]))
            last = (1, "")
            for _ in range(24):
                last = self.felixctl("sub", SHUTDOWN_STREAM, "--from", "earliest", "--count", count,
                                     namespace=CHECK_NAMESPACE)
                if last[0] == 0:
                    break
                time.sleep(10)
            got["read"] = last[1] if last[0] == 0 else ""
            if last[0] != 0:
                got["said"] = f"felixctl sub after the next boot: exit {last[0]}: {last[1].strip()[-300:]}"
            self.power_off(m)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            got["said"] = f"{type(e).__name__}: {e}"

    def mounted(self, m: Machine):
        run = self

        class Mount:
            def __enter__(self):
                part = partition(run.disk(m), "ninelives-data")
                self.loop = sh("losetup", "--find", "--show", "--read-only", "--offset", str(part["offset"]),
                               "--sizelimit", str(part["size"]), str(run.disk(m)),
                               capture_output=True, text=True).stdout.strip()
                self.dir = pathlib.Path(tempfile.mkdtemp(prefix=f"formation-{m.name}-"))
                sh("mount", "-t", "ext4", "-o", "ro,noload", self.loop, str(self.dir))
                return self.dir

            def __exit__(self, *exc):
                sh("umount", str(self.dir), check=False)
                sh("losetup", "-d", self.loop, check=False)
                self.dir.rmdir()

        return Mount()

    def gathered(self, m: Machine) -> dict:
        """What the machine wrote: join/env, form/formed, form/bootstrap-off,
        its services' output, TPM cluster key presence, and client leaf
        certificates for per-machine uniqueness checks."""
        dest = self.out / m.name
        dest.mkdir(parents=True, exist_ok=True)
        got: dict = {"outputs": {}, "certs": {}, "cluster_key": False}
        with self.mounted(m) as data:
            out = data / "init" / "output"
            for f in sorted(out.iterdir()) if out.is_dir() else []:
                if f.is_file() and not f.name.endswith(".1"):
                    text = f.read_text(errors="replace")
                    older = out / f"{f.name}.1"
                    if older.is_file():
                        text = older.read_text(errors="replace") + text
                    got["outputs"][f.name] = text
                    (dest / f.name).write_text(text)
            for key, rel in (("env", "join/env"), ("formed", "form/formed"), ("bootstrap_off", BOOTSTRAP_OFF),
                             ("role", "join/role")):
                f = data / rel
                got[key] = f.read_text(errors="replace") if f.is_file() else None
            ck = data / jt.TPM_CLUSTER_KEY
            got["cluster_key"] = ck.is_file() and ck.stat().st_size > 0
            for rel in UNIQUE_CRED_FILES:
                cf = data / rel
                if cf.is_file():
                    certs = jt.pem_certificates(cf.read_text(errors="replace"))
                    if certs:
                        got["certs"][rel] = certs[0]
            if got["env"] is not None:
                (dest / "join-env").write_text(redacted_env(got["env"]))
            if got["formed"] is not None:
                (dest / "form-formed").write_text(got["formed"])
            if got["bootstrap_off"] is not None:
                (dest / "form-bootstrap-off").write_text(got["bootstrap_off"])
        return got

    def report(self, bad: bool) -> None:
        def tail(path: pathlib.Path, keep: int) -> None:
            text = scrubbed(path.read_text(errors="replace")).splitlines() if path.is_file() else ["(missing)"]
            print(f"--- {path.name}, last {keep} lines", flush=True)
            print("\n".join(text[-keep:]), flush=True)

        tail(self.out / "vms.log", 30)
        tail(self.out / "dhcp.log", 10)
        for f in sorted(self.out.glob("serial-*.log")):
            tail(f, 40 if bad else 10)
        if bad:
            # What each service said, which the console doesn't have: only
            # these say why a check failed.
            for m in [issuer_machine(), *self.ms]:
                for f in sorted((self.out / m.name).glob("*")):
                    if f.name != "join-env":
                        print(f"{m.name}, ", end="")
                        tail(f, 15)

    def main(self) -> int:
        start = time.monotonic()
        self.out.mkdir(parents=True, exist_ok=True)
        self.ctl.mkdir(parents=True, exist_ok=True)
        self.vms_out.mkdir(parents=True, exist_ok=True)
        sh("cp", "--sparse=always", str(self.args.issuer_image), str(self.disk(issuer_machine())))
        for m in self.ms:
            sh("cp", "--sparse=always", str(self.args.image), str(self.disk(m)))
        log(f"{len(self.ms) + 1} disks: the issuer, {', '.join(m.name for m in self.ms)}")
        self.net_up()
        vms, why = None, None
        try:
            vms = self.supervisor()
            within(PREPARE_TIMEOUT, lambda: (self.ctl / "ready").exists() or vms.poll() is not None)
            if not (self.ctl / "ready").exists():
                raise RuntimeError("the machines' container did not start; see vms.log")
            log(f"machines' container ready: {(self.ctl / 'ready').read_text().strip()}")
            self.issuer_provisioned()
            self.tokens_made()
            why = self.joined()
            if why is None:
                self.people_handshakes()
                self.operator_steps()
                if self.args.leaf_lifetime_s:
                    self.renewals_waited()
                elif "stopped" not in self.operator:
                    self.shutdown_kept_records()
                    self.joins_refused()
                if getattr(self.args, "test_revocation", False) and "stopped" not in self.operator:
                    self.revoke_one_of_three()
                # Last of the storage machine: it takes its broker's refresh
                # token, which is good for one use, so the machine can't sign in again.
                self.machine_cannot_grant()
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
            why = f"{type(e).__name__}: {e}"
        finally:
            (self.ctl / "quit").write_text("")
            if vms is not None:
                try:
                    vms.wait(STOP_WAIT + 60)
                except subprocess.TimeoutExpired:
                    sh("docker", "kill", self.container, check=False, capture_output=True)
                    vms.wait()
            self.net_down()
        for f in self.vms_out.glob("*"):
            if f.is_file():
                shutil.copyfile(f, self.out / f.name)
        consoles, data, zeros = {}, {}, {}
        for m in self.ms:
            logs = [self.vms_out / f"serial-{m.name}-{n}.log" for n in range(1, self.runs.get(m.name, 0) + 1)]
            consoles[m.name] = [r for f in logs if f.is_file() for r in records(bi.read_log(f))]
            try:
                zeros[m.name] = zeroed(self.disk(m))
                data[m.name] = self.gathered(m)
            except (subprocess.CalledProcessError, OSError, ValueError) as e:
                print(f"{m.name}: could not read its data partition: {e}", flush=True)
        issuer_log, issuer_said = "", None
        try:
            outputs = self.gathered(issuer_machine())["outputs"]
            issuer_log = outputs.get(SERVE, "")
            if "serving on " not in issuer_log:
                issuer_said = (f"the issuer's {SERVE} output has no `serving on` line; "
                               f"its output files: {', '.join(sorted(outputs)) or 'none'}")
        except (subprocess.CalledProcessError, OSError, ValueError) as e:
            issuer_said = f"the issuer: could not read its data partition: {e}"
            print(issuer_said, flush=True)
        refused_runs = {}
        for m in self.refusers:
            logs = [self.vms_out / f"serial-{m.name}-{n}.log" for n in range(1, self.runs.get(m.name, 0) + 1)]
            refused_runs[m.name] = [records(bi.read_log(f)) for f in logs if f.is_file()]
        if why is not None:
            errors = [why]
        else:
            errors = verdict(self.ms, consoles, self.approvals, data, zeros,
                             approved=not self.args.leaf_lifetime_s, listener=self.args.bootstrap_listener,
                             core_workloads=self.args.core_workloads)
            if self.args.leaf_lifetime_s:
                with open(REPO / "images" / "production" / "init.toml", "rb") as f:
                    errors += renewal_errors(self.ms, data, renewers(tomllib.load(f)))
            if getattr(self.args, "attested", False):
                errors += attested_errors(self.ms, data, renewed=bool(self.args.leaf_lifetime_s))
            errors += unique_credentials_errors({m.name: data[m.name].get("certs", {}) for m in self.ms if m.name in data})
            storage = next(x for x in self.ms if x.role == "storage")
            errors += refusal_errors(storage, self.refused.get(storage.name, {}))
            if storage.name in self.stolen:
                errors += stolen_token_errors(
                    storage, self.stolen[storage.name],
                    checked_other="other_cert_refresh" in self.stolen[storage.name],
                )
            if self.rev_target is not None:
                errors += revocation_errors(
                    self.rev_target, surviving_machines(self.ms, self.rev_target), self.revocation
                )
            errors += people_errors(self.people)
            errors += operator_errors(self.ms, self.operator)
            if "stopped" not in self.operator and not self.args.leaf_lifetime_s:
                if issuer_said is not None:
                    errors.append(issuer_said)
                for (case, _), m in zip(REFUSALS, self.refusers):
                    if case in self.refusals:
                        errors.append(f"{case}: {self.refusals[case]}")
                    errors += refusal_join_errors(case, m.address, refused_runs[m.name], issuer_log)
                first = next(x for x in self.ms if x.role == "storage")
                runs = self.runs.get(first.name, 0)
                after = self.vms_out / f"serial-{first.name}-{runs}.log"
                errors += shutdown_errors(self.shutdown["acked"],
                                          records(bi.read_log(after)) if after.is_file() else [],
                                          self.shutdown["read"], self.shutdown["said"])
            if not zeroed(self.disk(issuer_machine())):
                errors.append("the issuer's config partition is not zeroed after provisioning")
        os.system(f"chmod -R a+rX {self.out}")
        self.report(bool(errors))
        result = {"ok": not errors, "seconds": round(time.monotonic() - start),
                  "founders": self.args.founders, "storage": self.args.storage,
                  "bootstrap_listener": self.args.bootstrap_listener,
                  "core_workloads": self.args.core_workloads,
                  "attested": bool(getattr(self.args, "attested", False)),
                  "test_revocation": bool(getattr(self.args, "test_revocation", False)),
                  **({"errors": errors} if errors else {}),
                  "people": {name: got for name, (_, got) in self.people.items()},
                  "operator": self.operator, "machine_grants": self.refused,
                  "stolen_token": self.stolen,
                  **({"revocation": self.revocation} if self.rev_target is not None else {}),
                  "waiting": WAITING}
        print("formation-result: " + json.dumps(result), flush=True)
        return 0 if not errors else 1


def felixctl_pin() -> str:
    """felixctl's image, as images/tools.toml pins it for the smoke test."""
    with (REPO / "images" / "tools.toml").open("rb") as f:
        return tomllib.load(f)["smoke"]["felixctl"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    for flag in ("--image", "--issuer-image", "--ceremony-bin", "--fx-bin", "--felixd", "--admission", "--out"):
        r.add_argument(flag, type=pathlib.Path, required=True)
    r.add_argument("--felixctl", default=felixctl_pin(), help="default: images/tools.toml's [smoke] felixctl")
    r.add_argument("--work", type=pathlib.Path)
    r.add_argument("--founders", type=int, default=1, choices=FOUNDERS)
    r.add_argument("--storage", type=int, default=1)
    r.add_argument("--leaf-lifetime-s", type=int, default=0,
                   help="a development issuer signing leaves this short, and the renewal run (#63)")
    r.add_argument("--bootstrap-listener", default="on", choices=LISTENER_CHOICES,
                   help="the cluster's choice for the bootstrap listener after formation: on, the default, "
                        "leaves it out of the request; off asks for it (#64)")
    r.add_argument("--core-workloads", default="deny", choices=CORE_WORKLOADS_CHOICES,
                   help="the cluster's core_workloads policy (0018, #72): deny, the default, sends "
                        "FELIXD_CLAIMS=system to core machines; allow sends all")
    r.add_argument("--attested", action="store_true",
                   help="boot core/issuer machines with swtpm vTPM + CI EK CA and verify attested join (#268)")
    r.add_argument("--uki-hash", help="64-hex SHA-256 of the UKI to register via allow-image (#268)")
    r.add_argument("--pcr11", help="64-hex expected PCR 11 digest for allow-image (#268)")
    r.add_argument("--kernel-hash", help="optional 64-hex kernel digest for allow-image (#268)")
    r.add_argument("--image-name", default="ci-production", help="image name for allow-image (#268)")
    r.add_argument("--test-revocation", action="store_true",
                   help="revoke 1 of 3+ machines and verify cutoff + surviving machines keep working (#63 S19)")
    v = sub.add_parser("vms")
    for flag in ("--work", "--out", "--ovmf-code", "--ovmf-vars"):
        v.add_argument(flag, type=pathlib.Path, required=True)
    v.add_argument("--qemu", required=True)
    v.add_argument("--arch", default="x86_64", choices=sorted(bi.MACHINES))
    v.add_argument("--swtpm", default="swtpm", help="swtpm binary for vTPM machines (#268)")
    v.add_argument("--swtpm-setup", default="swtpm_setup", help="swtpm_setup binary for vTPM init (#268)")
    args = parser.parse_args()
    if args.cmd == "vms":
        return vms(args)
    if os.geteuid() != 0:
        raise SystemExit("run needs root: the bridge, the taps, the DHCP server and the data partitions' mounts")
    for flag in ("image", "issuer_image", "ceremony_bin", "fx_bin", "felixd", "admission", "out"):
        setattr(args, flag, getattr(args, flag).resolve())
    if not args.felixctl.partition("@sha256:")[2]:
        raise SystemExit("--felixctl must be pinned by digest")
    ms = machines(args.founders, args.storage)
    if args.test_revocation:
        revocation_target(ms)
    if args.work is None:
        args.work = pathlib.Path(tempfile.mkdtemp(prefix="ninelives-formation-"))
    args.work.mkdir(parents=True, exist_ok=True)
    args.work = args.work.resolve()
    with contextlib.suppress(FileExistsError):
        args.out.mkdir(parents=True)
    return Run(args).main()


if __name__ == "__main__":
    sys.exit(main())
