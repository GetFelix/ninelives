//! Who fx talks to and as whom: flags, or the environment beside them.
//!
//! No setting has a default that reaches a network. A CA file, a server name
//! and a token file are required, and the token and key files must be the
//! user's own and private (I7).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use felixd_core::guest_settings::{self, GuestSettings};
use ninelives_reader::conn::{Conn, broker};
use ninelives_reader::settings::{self, Fault, Setting};

/// What `fx` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Help,
    Version,
    Why {
        record: String,
        json: bool,
        conn: Box<Conn>,
    },
    At {
        /// The offset or RFC 3339 time, as given.
        position: String,
        /// The workload's path, `/proc/<id>`.
        path: String,
        from_start: bool,
        max_inputs: u64,
        json: bool,
        conn: Box<Conn>,
    },
    WhatIf {
        /// A component file's path or a module's sha256, as given. The
        /// workload's own when left out.
        module: Option<String>,
        /// The settings that change, the others as the workload has them.
        set: GuestSettings,
        /// Tell only of the output of this name.
        output: Option<String>,
        /// The workload's path, `/proc/<id>`.
        path: String,
        /// The first input compared, an offset or RFC 3339 time, as given.
        from: Option<String>,
        /// Where comparing stops, as given.
        to: Option<String>,
        /// Tell it call by call.
        calls: bool,
        max_inputs: u64,
        json: bool,
        conn: Box<Conn>,
    },
    /// `fx issuer ...`: an Admin command at the issuer.
    Issuer {
        ask: crate::issuer::Ask,
        json: bool,
        /// Send a command that changes the registry, not just preview it.
        yes: bool,
        conn: Box<crate::issuer::IssuerConn>,
        /// The control plane, for the node grant a storage or core token
        /// needs.
        control_plane: Option<Box<crate::controlplane::CpConn>>,
    },
    /// `fx vm import`: inspect or import a Proxmox backup or ESXi/OVF export.
    Import(Box<crate::import::Ask>),
    /// `fx cluster token|init`: an operator's Felix tokens, and `felixd init`.
    Cluster(Box<crate::cluster::Cluster>),
    /// `fx grant`, `fx grant list` or `fx revoke`: who may ask admission
    /// for what, as Felix rules at the control plane.
    Grant(Box<crate::grants::Grants>),
    /// `fx stream ls|mount|unmount`: list streams and manage native MQTT topic
    /// prefix mounts at the Felix control plane.
    Stream(Box<crate::stream::Given>),
    /// `fx node replace`: a preview with no settings, or with `--yes` a run
    /// of the issuer's steps.
    Replace(Box<crate::replace::Ask>),
    NodeDrain(Box<crate::drain::Drain>),
    /// `fx ls <path>`: a directory of the name service's tree, or what a
    /// path names.
    Ls {
        /// The path, as given.
        path: String,
        json: bool,
        conn: Box<Conn>,
    },
    /// `fx bind <path> <target>`, or with no target `fx unbind <path>`: a
    /// request to the name service.
    Bind {
        /// The name's path, as given.
        path: String,
        /// The target, as given (`stream:<name>`, `workload:<id>` or
        /// `cache:<cache>/<key>`); `None` for an unbind.
        target: Option<String>,
        /// In the root view rather than the requester's own.
        root: bool,
        /// How long to wait for the decision.
        wait: Duration,
        json: bool,
        conn: Box<Conn>,
    },
    /// `fx cat <path>`: what a path names, shown.
    Cat {
        /// The path, as given.
        path: String,
        /// Records of a stream shown, the latest.
        last: u64,
        json: bool,
        conn: Box<Conn>,
    },
    /// `fx library ...`: the entries of the workload library, and starting one.
    Library(crate::library::Ask),
    /// `fx volume ...` and `fx network ...`: one typed request about a
    /// volume, a network or the VM one is given to.
    Typed(Box<crate::typed::Given>),
    /// `fx image upload|list|delete`.
    Image(Box<crate::image::Given>),
    /// `fx vm describe <name>`: a VM's description, read.
    VmDescribe(Box<crate::vm::Describe>),
    /// `fx vm firewall list <name>`: per-NIC firewall rules & security groups, read.
    VmFirewallList(Box<crate::vm::FirewallList>),
    /// `fx vm ha`: deterministic N+1 failover readiness simulator.
    VmHa(Box<crate::ha::Ask>),
    /// `fx credential ...`: a stored password or key set, made, ended,
    /// deleted or listed.
    Credential(Box<crate::credential::Given>),
    /// `fx credential recovery-key`.
    RecoveryKey(Box<crate::credential::RecoveryKey>),
    /// `fx quota ls`: what each person has and may have. It reads only.
    QuotaList(Box<crate::quota::List>),
    /// `fx alert rules|targets`: alert rules and notification targets (#339). Reads only.
    AlertList(Box<crate::alert::List>),
    /// `fx expect`: how often data should reach a workload's inputs.
    Expect(Box<crate::expect::Given>),
    /// `fx volume snapshots <volume>`: a volume's snapshots, read.
    VolumeSnapshots(Box<crate::typed::Snapshots>),
    /// `fx backup list [<vm>]`: the backup controller's records, read.
    BackupList(Box<crate::backup::List>),
    /// `fx backup restore <vm> <backup-id>`: restore a backup point with preview.
    BackupRestore(Box<crate::backup::Restore>),
    /// `fx storage list`: the storage boxes on record. It reads only.
    StorageList(Box<crate::storage::List>),
    /// `fx machine labels <name>`: a machine's labels, read.
    MachineLabels(Box<crate::machine::Show>),
    /// `fx undo --dry-run`: what putting a VM, a network or a volume back
    /// would do. It reads only.
    Undo(Box<crate::undo::Given>),
    /// `fx app ...`: an app started, updated, stopped or described.
    App(Box<crate::app::Given>),
    /// `fx waiting`: list pending approval questions waiting for a person (#552).
    Waiting(Box<crate::approvals::Waiting>),
    /// `fx say <target> <choice>`: answer a pending approval question (#552).
    Say(Box<crate::approvals::Say>),
    /// `fx try <app>@<version>`: compare an update over past calls (#553).
    Try(Box<crate::try_update::Ask>),
    /// `fx web ls`: list open `/web/<host>` bindings (writes go through `Command::Typed`).
    Web(Box<crate::web::List>),
    Run {
        /// The component file's path, as given.
        module: String,
        /// The workload to run it as, `/proc/<id>`.
        path: String,
        /// The paths of the streams it reads, in the order given.
        inputs: Vec<String>,
        /// The module's settings, by name.
        settings: GuestSettings,
        /// How many machines keep each of its streams, if given.
        copies: Option<u32>,
        /// How long to wait for admission's decision and its spec record.
        wait: Duration,
        json: bool,
        conn: Box<Conn>,
    },
    Stop {
        /// The workload to stop, `/proc/<id>`.
        path: String,
        /// How long to wait for admission's decision and its spec record.
        wait: Duration,
        json: bool,
        conn: Box<Conn>,
    },
    Start {
        /// The stopped workload to start again, `/proc/<id>`.
        path: String,
        /// How long to wait for admission's decision and its spec record.
        wait: Duration,
        json: bool,
        conn: Box<Conn>,
    },
    Rm {
        /// The stopped workload to remove, `/proc/<id>`.
        path: String,
        /// How long to wait for admission's decision and its spec record.
        wait: Duration,
        json: bool,
        conn: Box<Conn>,
    },
}

/// How long `fx run`, `fx stop`, `fx start`, `fx rm` and `fx library start` wait for admission, and `fx bind` and `fx unbind` for
/// the name service, unless `--wait-secs` says otherwise.
pub(crate) const WAIT_SECS: u64 = 60;

/// Inputs `fx at` and `fx what-if` run at most unless `--max-inputs` says otherwise (I11).
pub(crate) const MAX_INPUTS: u64 = 1_000_000;

pub(crate) const USAGE: &str = "\
usage: fx why <path>@<offset> [--json] [settings]
       fx why /vm/<name>[/spec]|/vol/<name>[/spec]|/net/<name> [--json] [settings]
       fx ls <path> [--json] [settings]
       fx cat <path> [--last <n>] [--json] [settings]
       fx bind <path> <target> [--root] [--wait-secs <n>] [--json] [settings]
       fx unbind <path> [--root] [--wait-secs <n>] [--json] [settings]
       fx at <offset|time> /proc/<id> inspect [--from-start]
             [--max-inputs <n>] [--json] [settings]
       fx at <offset|time> /vm/<name>[/spec]|/vol/<name>[/spec]|/node/<id>[/log]
             [--json] [settings]
       fx what-if [<module>] /proc/<id> [--set <name>=<value>]...
             [--from <offset|time>] [--to <offset|time>] [--output <name>]
             [--calls] [--max-inputs <n>] [--json] [settings]
       fx run <module> --in <path>... --as /proc/<id> [--set <name>=<value>]...
             [--copies <n>] [--wait-secs <n>] [--json] [settings]
       fx stop /proc/<id> [--wait-secs <n>] [--json] [settings]
       fx start /proc/<id> [--wait-secs <n>] [--json] [settings]
       fx rm /proc/<id> [--wait-secs <n>] [--json] [settings]
       fx expect /proc/<id> [<time>|nothing] [--input <n>] [--wait-secs <n>]
             [--json] [settings]
       fx library list [--built-in] [--json] [settings]
       fx library show <publisher>/<name> [--built-in] [--json] [settings]
       fx library start <publisher>/<name> --as <app> [--set <id>=<value>]...
             [--in <name>=<stream>]... [--entry <file>|--built-in]
             [--module <file>] [--copies <n>] [--wait-secs <n>] [--json]
             [settings]
       fx app start <app> <publisher>/<name> [--set [<program>.]<id>=<value>]...
             [--in [<program>.]<name>=<stream>]... [--entry <file>|--built-in]
             [--copies <n>] [--wait-secs <n>] [--json] [settings]
       fx app update <app> <version> [--set [<program>.]<id>=<value>]...
             [--in [<program>.]<name>=<stream>]... [--entry <file>|--built-in]
             [--wait-secs <n>] [--follow-secs <n>] [--json] [settings]
       fx app update <app> -f <body.json> [--wait-secs <n>] [--follow-secs <n>]
             [--json] [settings]
       fx app stop <app> [--wait-secs <n>] [--json] [settings]
       fx app copy <of> [<as>] [--hours <n>] [--without <program>]...
             [--less <program>=<vcpus>v,<mem>MiB]...
             [--seed <program>=<seed.json|null>]... [--wait-secs <n>]
             [--json] [settings]
       fx app keep <copy> [--wait-secs <n>] [--json] [settings]
       fx app end <copy> [--wait-secs <n>] [--json] [settings]
       fx app describe <app> [--json] [settings]
       fx try <app>@<version> [--since <7d|24h|time>] [--program <name>]
             [--set [<program>.]<id>=<value>]... [--entry <file>|--built-in]
             [--max-inputs <n>] [--timeout-secs <n>] [--json] [settings]
       fx waiting [--app <app>] [--json] [settings]
       fx say /app/<app>/approvals/<n> <choice> [--text <reason>]
             [--seen <sha256:...>] [--wait-secs <n>] [--json] [settings]
       fx web open <host> --app <app> [--site <sha256:...>]
             [--call <path>=<program>:<what>]... [--live <path>=<program>:<view>]...
             [--vm <vm>:<port>] (--anyone | --people | --groups <g1,g2>)
             [--tls acme-http01|acme-dns01|cert-file] [--cert-file <path>]
             [--per-person-s <n>] [--body-kib <n>] [--wait-secs <n>] [--json] [settings]
       fx web close <host> [--reason <text>] [--wait-secs <n>] [--json] [settings]
       fx web ls [--json] [settings]
       fx storage add <name> --nfs <address>:<path> [--user <n>] [--group <n>]
             [--wait-secs <n>] [--json] [settings]
       fx storage add <name> --iscsi <address>[:<port>] --target <iqn>
             [--initiator <iqn>] [--user <name> --credential <name>]
             [--wait-secs <n>] [--json] [settings]
       fx storage add <name> --kind iscsi --portal <address>[:<port>]
             --target-iqn <iqn> [--initiator-iqn <iqn>]
             [--user <name> --chap-secret <name>] [--wait-secs <n>] [--json]
             [settings]
       fx storage add <name> --kind nfs --server <address> --export </path>
             [--user <n>] [--group <n>] [--wait-secs <n>] [--json] [settings]
       fx storage remove <name> [--wait-secs <n>] [--json] [settings]
       fx storage list|ls [--json] [settings]
       fx volume create <name> --size <GiB> [--copies 1|2]
             [--image <namespace>/<name>|--from <volume>/<snapshot>
              |--from-backup <vm>/<backup>[/<disk>]]
             [--machine <id>] [--label <label>]... [--wait-secs <n>] [--json]
             [settings]
       fx volume create <name> --size <GiB> --storage <name> [--lun <n>]
             [--wait-secs <n>] [--json] [settings]
       fx volume grow <name> --size <GiB> [--wait-secs <n>] [--json] [settings]
       fx volume delete <name> [--wait-secs <n>] [--json] [settings]
       fx volume use-copy <volume> --machine <id> --machine-off
             [--wait-secs <n>] [--json] [settings]
       fx volume attach <volume> <vm> [--serial <serial>] [--wait-secs <n>]
             [--json] [settings]
       fx volume detach <volume> <vm> [--wait-secs <n>] [--json] [settings]
       fx volume snapshot|rollback|delete-snapshot <volume> <snapshot>
             [--wait-secs <n>] [--json] [settings]
       fx volume snapshots <volume> [--json] [settings]
       fx network create <name> [--private|--lan] --subnet <cidr>
             --pool <first>-<last> [--gateway <ip>] [--dns <ip>]...
             [--vlan <n>] [--wait-secs <n>] [--json] [settings]
       fx network change <name> [--subnet <cidr>] [--pool <first>-<last>]
             [--gateway <ip>|--no-gateway] [--dns <ip>...|--no-dns] [--vlan <n>]
             [--wait-secs <n>] [--json] [settings]
       fx network delete <name> [--wait-secs <n>] [--json] [settings]
       fx network attach <network> <vm> [--address <ip>] [--wait-secs <n>]
             [--json] [settings]
       fx network detach <network> <vm> [--wait-secs <n>] [--json] [settings]
       fx quota set <principal|everyone> [--vms <n>] [--vcpus <n>]
                    [--memory <GiB>] [--volumes <n>] [--volumes-size <GiB>]
                    [--networks <n>] [--wait-secs <n>] [--json] [settings]
       fx quota delete <principal|everyone> [--wait-secs <n>] [--json] [settings]
       fx quota ls [--json] [settings]
       fx vm create <name> --vcpus <n> --memory <size> --disk <disk>...
             [--image <namespace>/<name>] [--network <network>[=<ip>]]...
             [--label <label>]... [--machine <id>] [--spread <group>]
             [--user <name> [--ssh-key <file>]... [--host-name <name>]]
             [--wait-secs <n>] [--json] [settings]
       fx vm create <name> -f <vm.json> [--wait-secs <n>] [--json] [settings]
       fx vm start <name> [--wait-secs <n>] [--json] [settings]
       fx vm stop <name> [--force | --within <seconds>] [--wait-secs <n>]
             [--json] [settings]
       fx vm restart <name> [--force | --within <seconds>] [--wait-secs <n>]
             [--json] [settings]
       fx vm delete <name> --volumes keep|delete [--wait-secs <n>] [--json]
             [settings]
       fx vm reconfigure <name> [--vcpus <n>] [--memory <size>]
             [--wait-secs <n>] [--json] [settings]
       fx vm reconfigure <name> [--machine <id>] [--spread <group>]
             [--wait-secs <n>] [--json] [settings]
       fx vm reconfigure <name> -f <vm.json> [--if <request>] [--wait-secs <n>]
             [--json] [settings]
       fx vm snapshot <name> <snapshot> [--wait-secs <n>] [--json] [settings]
       fx vm describe <name> [--json] [settings]
       fx vm firewall list <name> [--nic <n|net>] [--json] [settings]
       fx vm firewall allow|deny <name> [--nic <n|net>] [--direction ingress|egress]
             [--proto any|tcp|udp|icmp] [--port <p|a-b>] [--cidr <a.b.c.d/p>]
             [--comment <text>] [--if <request>] [--wait-secs <n>] [--json] [settings]
       fx vm firewall clear <name> [--nic <n|net> | --all] [--if <request>]
             [--wait-secs <n>] [--json] [settings]
       fx vm firewall group <name> (--add <sg> | --remove <sg>) [--nic <n|net>]
             [--if <request>] [--wait-secs <n>] [--json] [settings]
       fx backup now <vm> [--wait-secs <n>] [--json] [settings]
       fx backup schedule <vm> --every <n>h|<n>d|<n>w [--keep-last <n>]
             [--keep-daily <n>] [--keep-weekly <n>] [--keep-monthly <n>]
             [--wait-secs <n>] [--json] [settings]
       fx backup schedule <vm> --off [--wait-secs <n>] [--json] [settings]
       fx backup list [<vm>] [--json] [settings]
       fx backup restore <vm> <backup-id> [--as <new-vm>] [--machine <host>]
             [--size <GiB>] [--no-start] [--dry-run] [--wait-secs <n>]
             [--json] [settings]
       fx machine label <machine> <label>[=on|=off|=]... [--wait-secs <n>]
             [--json] [settings]
       fx machine labels <machine> [--json] [settings]
       fx undo /vm/<name>|/net/<name>|/vol/<name> --to <time|request|last>
             [--dry-run] [--max-inputs <n>] [--wait-secs <n>] [--json]
             [settings]
       fx image upload <file> --name <name> [--kind disk|iso] [--sha256 <hex>]
             [--store-ca <file>] [--wait-secs <n>] [--json] [settings]
       fx image list [--json] [settings]
       fx image delete <name> [--store-ca <file>] [--wait-secs <n>] [--json]
             [settings]
       fx credential set <name> --for <target>... [--note <text>]
             [--credentials-root <file>] [--wait-secs <n>] [--json] [settings]
       fx credential make <name> --for cluster=<key> [--bytes <n>]
             [--wait-secs <n>] [--json] [settings]
       fx credential ls [--json] [settings]
       fx credential end <name> --version <n> [--wait-secs <n>] [--json]
             [settings]
       fx credential rm <name> [--wait-secs <n>] [--json] [settings]
       fx credential recovery-key [--yes] control plane settings
       fx issuer list tokens|nodes|intermediates|images|env [--json] [issuer settings]
       fx issuer alerts [--after <hash>] [--json] [issuer settings]
       fx issuer keys [--jwks] [--json] [issuer settings]
       fx issuer revoke-node <id> [--yes] [issuer settings]
       fx issuer revoke-token <token> [--yes] [issuer settings]
       fx issuer approve <token> <fingerprint> [--yes] [issuer settings]
       fx issuer make-token core|storage|worker <node> --out <path>
             [--address <ip>] [--lifetime-mins <n>] [--from <prefix>] [--yes]
             [issuer settings]
       fx issuer form <node>... [--yes] [issuer settings]
       fx issuer remove-operator <name> [--yes] [issuer settings]
             [control plane settings]
       fx cluster token --audience controlplane|broker [--json]
             [--token-dir <dir>] issuer settings control plane settings
       fx cluster init --felixd <path> --admission <path> [--names <path>]
             [--programs <dir>] --brokers <list> --server-name <name>
             [--namespace <ns>] [--replication-factor <n>] [--yes]
             [--token-dir <dir>] issuer settings control plane settings
       fx grant <principal|role:name> <grant> <name-pattern> [--yes] [--json]
             control plane settings
       fx grant list [<principal|role:name>] [--json] control plane settings
       fx revoke <principal|role:name> <grant> <name-pattern> [--yes] [--json]
             control plane settings
       fx stream ls [--namespace <ns>] [--json] control plane settings
       fx stream mount <stream> <prefix> [--namespace <ns>] [--json]
             control plane settings
       fx stream unmount <stream> [--namespace <ns>] [--json]
             control plane settings
       fx node replace <id> --role <core|storage|worker> --reason <text>
             [--force-compromised] [--keep-evidence] [--retire] [--json]
             [--yes [--cut-off] [--wipe-hook <path>] issuer settings [control plane settings]]
       fx node forget <machine> --machine-off [--wait-secs <n>] [--json] [settings]
       fx vm import <backup|export> [--dry-run] [--name <name>]
             or --conf <id>.conf [--disk <drive>=<file>]... in place of the file
             [--network <bridge>[.<vlan>]=<network>]... [--address <card>=<ip>]...
             [--without <disk|card|tpmstate0>]... [--notes] [--work <dir>]
             [--image-namespace <ns>] [--store-ca <file>] [--wait-secs <n>]
             [--json] [settings]

why walks back from a record to the input that produced it, through every
workload on the way, and prints each step.

ls lists a directory of the name service's tree, / or a path ending in /,
in your view and then the root view, yours shadowing the root's; at / it
lists fx's own paths too. Given a path with no trailing /, it lists the
names under it, or else shows what that one name is bound to. Each name
shows its view and who bound it. fx's own paths answer with no read, and
work with no name service running. It reads only.

/vm, /vol and /node are computed: /vm/<name> is a VM vm-qemu's desired
state holds, /vol/<name> a volume vm-placement keeps a record of, /node/<id>
a machine in felixd's nodes cache. Under each, state is what was last seen,
spec what is wanted (VMs and volumes only) and log the records about it; a
volume's are its file's, by the id its record names, and cat /vol/<name>
shows the record itself: its size, owner, VM, machine, the decision that
made it, its image, and whether it is being deleted. ls lists them, cat
shows one; at <offset|time> shows a spec or a volume's record as of an
offset or time on vm-placement's output stream, or a machine's last fact on
sys.facts; why walks back from the output that set it. Specs, volumes'
records and their history are read in the system namespace, where
vm-placement runs; the rest in the namespace connected to. A deleted VM or
volume has no path, and at before its delete still shows it. A VM that
vm-placement placed and whose machine refuses something for it, such as
its disk, has no desired state until that is done: ls /vm lists it from
vm-placement's record with its state and the machine's reason, and cat
/vm/<name> shows that record for any VM.

/net/<name> is a network the address controller keeps a record of, in
system: ls /net lists each with its kind, VLAN, range and pool, cat
/net/<name> shows the record and why walks back from it to the request that
made it. ls /net/<name>/leases lists each card on it by its address, or by
<vm>:<card> with the word and reason it has none, and the record of
vm-placement's that asked for it. at is not built for /net.

/lib and /app are computed too. /lib/<publisher>/<entry> is the newest
version of a library entry, from the library program's view in system;
at reads its history on wl.library.out and why walks back from the output
it was folded from. /app/<name> is an app admission accepted: spec is the
decision that set what it holds, on wl.admission.out, and /app/<name>/<program>
is the workload /proc/<name>-<program> or the VM /vm/<name>-<program>, which
fx reads in its place. A stopped app is still listed.

cat shows what a path names, resolved as ls resolves it: a stream's last 10
records (or --last, at most 1000), a workload's last 10 outputs, or a cache
entry's value. It reads only.

bind asks the name service to bind <path> to <target> in your own view, or
with --root in the root view (operators only), and waits up to 60 seconds
(or --wait-secs) for its decision; unbind asks it to unbind <path>. A target
is stream:<name>, workload:<id> or cache:<cache>/<key>, such as
stream:orders, workload:stats or cache:prices/eur. Each publishes one
request to sys.names.in and nothing else, and refuses before publishing what
the name service rejects from anyone, such as a path under /proc, /stream or
/sys (built_in).

at replays a workload's module over its recorded inputs, from the nearest
snapshot, and prints its state after the input at <offset>, or after every
input appended before <time> (RFC 3339, such as 2026-10-24T14:02:00Z). It
reads only. --from-start trusts no snapshot and replays from the initial
state. It runs at most 1000000 inputs unless --max-inputs says more.

what-if runs <module>, a component file or the sha256 of a module in the
modules cache, over a workload's recorded inputs and lists every decision
(output, rejection or effect request) it makes otherwise. --set gives it
another value for a setting, over every input, and with it <module> may be left
out: the workload's own module then runs. --output tells only of the outputs of
that name. Effects are
record-only: a recorded response reaches the module only when it asked the
same request, and nothing is ever performed. It compares from --from (the
first input by default) to --to or the last input with a recorded decision,
whichever is first, starting from the nearest snapshot the module can read. It
exits 1 when no input in that range has a recorded decision. --calls puts the
inputs together into the calls they belong to, and says how many of those it
decides the same. It reads only, and runs at most 1000000 inputs unless --max-inputs says more.

run asks the cluster to run <module>, a component file, as workload <id>,
reading the streams the --in paths name, and waits up to 60 seconds (or
--wait-secs) for admission to decide and record it. Admission decides under
the cluster's policy, as you: a workload is changed only by its owner. It
writes the module to the modules cache and one request to sys.intake, and
nothing else. --set gives the module a setting, and the module is run on them
here first, so one that refuses them is refused before anything is sent. Anyone
who may read the cluster's specs can read a setting, so it is no place for a
secret. Everything else is felixd's default, so it refuses a workload whose spec
sets more, or that has output from another module, inputs or settings.

stop asks the cluster to stop workload <id>, and waits as run does. It sends
the request that admission last accepted for the workload again, to be
stopped, and nothing else. Its streams stay, so run with the same module,
inputs and settings goes on from where it stopped. Only its owner or an
operator may stop it; one of the cluster's own programs, or one that an
operator wrote past admission, only an operator.

library shows the workload library, ready-made workloads that need settings
and no code. list prints every entry, and show what one reads and every
setting it takes. The entries are the cluster's own, from the library
program's view in system. fx comes with some too: they are used, and it says
so, when the settings name no cluster, when the cluster keeps no library or
it can't be read, for one entry the cluster does not have, and with
--built-in. start takes one of them for a library it can't read only with
--built-in, since the entry may be withdrawn there. start asks the cluster to run
one as <app>, a new name: --set gives a setting, --in names the stream to
read for one of its names. A name with no --in gets a new, empty stream that
is made with the app, and start prints it, since that is where you send
records; an operator has to grant whoever sends them publish on it. Before
it asks, start checks that admission and at least one machine are new enough,
that the cluster has the module and that the name is free, and says
everything that is missing at once. --entry reads the entry from a file, and
--module uploads the module from one if its sha256 is the entry's. --copies
is how many storage machines keep the app's streams: 3 when it is left out, or
as many as the cluster has. More than it has is refused, as the app would
never start.

app starts, updates, stops and describes apps: one library entry's programs
under one name (docs/components/apps.md). start sends ninelives:app/start@1
to sys.intake in system with every program of the entry, which admission
accepts whole or refuses whole; with several programs, --set and --in name
the program, as <program>.<id>. It checks first that the cluster has each
program's module and that admission and a machine are new enough. update
sends ninelives:app/update@1 for another version of the app's entry, with
the settings, streams and copies the app has now (a setting the version
doesn't have is left out, and said), or the body whole with -f; once
granted, it reads how far the program apps is, on its view
apps/update/<app>, every second for up to 20 minutes (or --follow-secs, 0
for not at all), and prints each state and every program not healthy yet.
It exits 0 when the update is done, and 1 when it went back, ended halfway,
the app was stopped, or nothing ended it in time. An update that changes a
program that runs is refused as not_supported for now. stop sends
ninelives:app/stop@1: the programs stop, and streams and volumes stay. There
is no app delete: each stream or volume is deleted by its own request.
describe prints the app's entry, version, programs and latest update. All
of it is read and sent in system, and waits up to 60 seconds (or
--wait-secs) for admission's decision; a refusal prints its word and exits 1.

volume and network make volumes and networks by name and give them to VMs
(docs/components/volumes-and-networks.md), and vm makes, starts, stops,
changes and deletes VMs. Each but vm import and vm describe sends one typed
request to
sys.intake in system, where admission and the controllers that carry it out
run, and waits up to 60 seconds (or --wait-secs) for admission's decision and
the answer of vm-placement, for volumes and VMs, or of the address
controller, for networks. A refusal prints the word a program compares and
the reason, from whichever said no; it exits 1. volume create makes a volume
on no machine until the first VM that uses it, unless --machine or --label
says where now; --size is in GiB. With --copies 2 it is kept on two machines,
and its VM can start on either. A volume only grows. attach and detach read
the VM's description as admission last granted it and send it whole, with
one disk or card more or less, as a reconfigure that names the latest
request about the VM, so a change someone made in between is refused, not
undone. A VM sees the change from its next start. volume snapshot takes a
snapshot of a volume while no VM has it open, rollback puts the volume back
to one, and delete-snapshot deletes one; each is answered at once, and the
volume's record says when its machine has done it, which volume snapshots
reads: its snapshots, the oldest first, and a roll back under way. volume
create --from <volume>/<snapshot> makes a new volume from one, on that
volume's machine, at least as large as the snapshot. network create makes a
--private network (the default) or the one --lan, on the machines' own
network, whose --pool you set aside in the home's router. network change
reads the network's record from the address controller and sends it whole
with what is given in place, naming the latest request about it; its pool's
last address is the DHCP responder's, as on create, and its VLAN is the
one it has unless --vlan names another.

expect says how often data should reach what a workload reads, such as 1s, 5m,
2h or 1d, or nothing. Mission control warns once nothing came for half as long
again, and 10 seconds more at least. Without a time it shows each input, what
is expected of it and when data last came. --input picks one of several, by the
number shown. A change starts the workload again from its last snapshot.

quota limits what one person's VMs, volumes and networks take together: a
request that would take them over it is refused, and what they have stays,
also where that is more. set replaces the whole quota, so what it doesn't
name is not limited. A person's own quota stands in place of everyone's. ls
says what each person has, and may have.

credential keeps passwords and keys for the cluster
(docs/components/credentials.md), and shows none again. set asks for the value
on the terminal, twice, or reads it from standard input, seals it here to the
core machines' keys and sends that; --for says where it may go:
iscsi=<ip>:<port>, ceph=<ip>:<port>,..., web=https://.../ or bucket=https://...,
up to 8 of them. It becomes the next version. --credentials-root, or
FX_CREDENTIALS_ROOT, is trust/credentials.pem of any machine of the cluster,
which says whose keys to seal to. make has a core machine draw a key of the
cluster's own. end stops one version and rm all of them. Each is signed with
your own key (--cert-file and --key-file), sent in system, and waits up to 60
seconds (or --wait-secs) for admission's decision and as long again for the core machines;
more than half of them have to take it. It exits 1 when it was refused or
somebody else set the version first, and 2 when it is not known yet or a
machine that is away may still give the value out. recovery-key makes the key
that opens every value without the cluster, prints it once and, with --yes,
names it at the control plane, with an operator's token.

storage puts a storage box on record, a share it serves over NFS, a target
over iSCSI, or an external Ceph RBD cluster (--ceph, --osd-cidr, --pool,
--user, --credential, optional --rados-namespace, --osd-ports, --encryption),
for volumes made with --storage in place of a machine
(docs/components/storage-box.md, docs/components/storage-ceph.md). A volume on
a share is a file there. One on a target is a disk that you made on the box,
named by its number with --lun. One on Ceph is an RBD v2 image. Any machine
that reaches the box can run its VM. The address is numbers, not a name. A
target's password or CephX key is stored first, with fx credential set, and
--credential names it. NFS asks for none: who reaches the share can read it.
remove is refused while a volume is on the box.

vm create makes a VM and starts it once vm-placement has put it on a
machine and made its new volumes there. --disk is new:<size>, a new volume,
with ,image=<namespace>/<name>, ,name=<volume>, ,storage=<box> or none, or the name of a
volume that is there; either takes ,serial=<serial>, ,boot and ,ro. The disk
that says boot boots, or else the first, and --image fills it, so it has to
be new. --memory is in MiB, or with M, MiB, G or GiB, such as 2GiB. --user,
--ssh-key (a public key file) and --host-name are told to cloud-init. -f
gives the description whole as JSON, the body of ninelives:vm/create@1, in
place of the flags. --machine names the one machine it runs on, and --spread
a group of yours whose VMs run on different machines. Everything
vm-placement would refuse of a description by itself is refused before
sending. start and stop turn a VM on and off: stop
powers it down and ends it after the driver's own limit. delete takes it off
its machine and says what becomes of its volumes, kept for another VM or
deleted with it. reconfigure changes its --vcpus or --memory, or its
--machine or --spread (a VM isn't moved, so --machine can name only the one
it is on), or sends a description whole with -f, as describe prints it,
every disk named by its volume; the VM sees it from its next start. describe prints that
description, and on standard error the --if to send it back with, so a change
someone made in between is refused, not undone.

image keeps the images that VMs and volumes are made from, by name
(docs/components/vm-images.md): <namespace>/<name>, or <name> for
default/<name>. upload reads a raw disk, a qcow2 or an ISO, checks it against
--sha256, the sum its publisher lists, converts a qcow2, encrypts it and sends
it to the cluster's object storage. One that stopped goes on where it was when
it is uploaded again. The storage's certificate is checked against the CAs
this computer trusts, or the ones in --store-ca or FX_STORE_CA. delete takes
the image out of the library and deletes its bytes; the disks made from it
stay.
machine label sets labels on a machine over those its image gives it, which
vm-placement places VMs and volumes by: <label> or <label>=on gives it one,
<label>=off takes one of its image's away, and <label>= takes back what was
set, so the image's word counts again. A label not named stays as it is.
What is on the machine already stays; a VM that asks for a label it no
longer has can't be reconfigured there. machine labels prints its image's
labels, those set, and the ones it is placed by.

issuer asks the cluster's issuer, as an operator: list reads a registry
table to its end, alerts the alerts after --after (the hash the last run
printed), and keys the assertion keys, or with --jwks the JWK set for
Felix's inline jwks. revoke-node, revoke-token, approve and make-token
change the registry: without --yes each prints what it would send and sends
nothing. approve takes the fingerprint a held core machine shows on its
console, eight groups of four hex digits, as you read it there.
make-token writes the new token's config, padded to a config partition, to
--out, a new file only you can read; it holds the token's secret. The issuer
logs every command with your name.

grant lets a person, by the principal fx login prints, or a role assigned to
people ask admission for something: vm.create, vm.reconfigure, vm.start,
vm.stop, vm.delete, vm.backup, volume.create, volume.grow, volume.delete,
volume.attach, volume.force, volume.snapshot, volume.rollback, storage.add,
storage.remove, storage.use, credential.use, network.create,
network.change, network.delete, network.attach, network.lan, network.vlan,
image.read, image.upload, image.delete, node.reboot, node.poweroff, node.forget,
node.view, machine.labels, credential.set, credential.delete, credential.cluster,
library.offer, app.start, app.stop, app.update, app.copy,
alert.set, alert.delete or workload.run,
on the names <name-pattern> matches: web-1 is that one, web-.* each that
begins web-, and .* every one ('.' is any one character). An image is
<namespace>_<name>, such as default_web-.*, and a program <namespace>_<id>.
It is one Felix rule, publish on
system.sys/ask.<grant>=<name-pattern>, which admission reads; an identity
provider's group is refused, since admission counts no grant a group holds.
revoke removes that rule and nothing else, and Felix ends the sessions of
whom it reaches, who sign in again; it refuses when a group reaches it,
since Felix would then end every session in the tenant. Without --yes each
prints the rule and sends nothing. grant list shows every grant, or those
one principal or role holds and through which role. All three take an
operator's control plane token (fx cluster token --audience controlplane)
and the control plane settings below.

stream ls lists the streams in a namespace along with their MQTT topic prefix
mount, shard count, copies and durability. stream mount <stream> <prefix>
validates an MQTT topic prefix (non-empty, at most 1024 bytes, no '+', '#' or
control characters, not starting with '$') and mounts it onto <stream> via the
Felix control plane so MQTT 3.1.1 / 5.0 clients publishing under that prefix
write directly into the stream with no external bridge. stream unmount <stream>
clears the mount. All three take --namespace (FX_NAMESPACE, default \"default\")
and the control plane settings below.

node replace lists, in order, every step that replaces a machine believed
compromised: cutting it off, revoking it at the issuer and the control plane,
rotating what it could reach, the wipe and the rejoin under a new id, with the
extra steps its role needs, the request each makes, who carries it out and the
grant it needs, and sends nothing. --keep-evidence adds a disk snapshot before
the wipe; --retire leaves out the rejoin. With --yes it runs the issuer's
steps for a worker or storage machine: it reads the role from the issuer,
takes --cut-off as your word that the machine is powered off or unplugged,
revokes it at the issuer and waits 150 s. With --control-plane host:port
(FX_CONTROL_PLANE), --tenant, --token-file and --ca-file (and --cert-file and
--key-file when the control plane asks for a certificate) it then revokes the
machine's Felix principals there. It stops with exit 2 at the first step fx
does not run yet. Run it again to go on: what the issuer shows done is
skipped, and revoking again is harmless.

vm import says what of a VM from Proxmox, ESXi or VirtualBox would come over to
a cluster, what would differ, what stays behind and what isn't possible, with
the option that goes on without it. <backup> is what vzdump wrote, .vma,
.vma.zst or .vma.gz, or - for one on standard input. <export> is an .ova, or an
.ovf with its files beside it. --conf takes a VM's configuration from
/etc/pve/qemu-server instead, and --disk each disk of it, such as
scsi0=/dev/pve/vm-104-disk-0 or a raw, .qcow2 or .vmdk file, with the VM off.
It reads everything to its end, needs no
settings, and sends and writes nothing; sending the VM isn't built yet. A
setting's value that it has no use for, such as a password, is never shown.
It exits 1 when something isn't possible.

Paths: /proc/<id> (a workload's outputs), /stream/<name>, /sys/<name>, which
fx maps itself; /vm, /vol, /node, /net, /lib and /app, computed as above;
any other path, such as /svc/orders or /u/<you>/today, is a
name in the name service's tree, which fx ls and fx cat read and fx bind and
fx unbind change.

Settings, each a flag or the environment variable beside it:
  --brokers <host:port,...>  FX_BROKERS       required
  --server-name <name>       FX_SERVER_NAME   required, the name on the brokers' certificate
  --tenant <id>              FX_TENANT        required
  --namespace <name>         FX_NAMESPACE     default \"default\"
  --token-file <path>        FX_TOKEN_FILE    required, your Felix token, private to you
  --ca-file <path>           FX_CA_FILE       required, the cluster CA
  --cert-file <path>         FX_CERT_FILE     your client certificate, with --key-file
  --key-file <path>          FX_KEY_FILE      its key, private to you
  --timeout-secs <n>         FX_TIMEOUT_SECS  default 30

Issuer settings, for fx issuer and fx node replace --yes, each required:
  --issuer <host:port,...>   FX_ISSUER        the issuer's addresses
  --issuer-name <name>       FX_ISSUER_NAME   the name on its certificate
  --issuer-root <hex>        FX_ISSUER_ROOT   SHA-256 of its root's public key
  --operator-cert <path>     FX_OPERATOR_CERT your operator certificate, PEM
  --operator-key <path>      FX_OPERATOR_KEY  its PKCS#8 key, private to you

Control plane settings, for fx issuer make-token, which first grants the new
node what only it may do (its broker its node, a worker's drivers their claim
on it and its console service its VMs' consoles), for fx issuer remove-operator
--yes, which then revokes the operator's Felix principal, for fx node replace
--yes, and for fx grant and fx revoke: --control-plane <host:port>
(FX_CONTROL_PLANE), whose host is a name or an address on its certificate, with
--tenant, --token-file and --ca-file above, and --cert-file and --key-file
when it asks for a certificate.

fx cluster token keeps your Felix token for the control plane or the
brokers good and prints its file, for --token-file: an assertion from the
issuer for your operator certificate, exchanged at the control plane, then
refreshed. It takes the control plane settings less --token-file, with
--cert-file and --key-file required, and keeps the tokens in --token-dir
(FX_TOKEN_DIR; default $XDG_STATE_HOME/ninelives-fx or
~/.local/state/ninelives-fx), 0700, each file 0600. fx cluster init gets
both tokens and runs felixd init with them (FX_FELIXD, FX_ADMISSION,
FX_BROKERS, FX_SERVER_NAME, FX_NAMESPACE); without --yes it prints what it
would run and the two files' SHA-256.

Exit status: 0 when the walk reached its end, the state was rebuilt, the
comparison ran, whatever it found, the workload was accepted and recorded, or
its stop was, or it was stopped already,
the name service accepted the request, ls or cat showed the path, or library
showed its entries; 1 when
any stopped early, or ls or cat found nothing bound or no name service, or
cat's stream or cache entry is not there, or the request was rejected, not
settled in time or may have been published with its answer lost, or
admission or the name service does not run, or the cluster is not ready for
the entry library start was given, the issuer answered refused or not
found, or revoke found no such rule; 2 for a usage, settings or connection error, a module, an entry or a
name request refused before anything was written, a write Felix refused, or
an issuer answer that breaks the protocol.
";

/// Parses the command line, taking unset settings from `env`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let command = match args.next().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => return Ok(Command::Help),
        Some("--version" | "version") => return Ok(Command::Version),
        Some("why") => "why",
        Some("ls") => "ls",
        Some("cat") => "cat",
        Some("bind") => "bind",
        Some("unbind") => "unbind",
        Some("at") => "at",
        Some("what-if") => "what-if",
        Some("run") => "run",
        Some("stop") => "stop",
        Some("start") => "start",
        Some("rm" | "remove") => "rm",
        Some("issuer") => return parse_issuer(args.as_slice(), env),
        Some("cluster") => {
            if args.as_slice().iter().any(|a| a == "-h" || a == "--help") {
                return Ok(Command::Help);
            }
            return crate::cluster::parse(args.as_slice(), env)
                .map(|c| Command::Cluster(Box::new(c)));
        }
        Some(word @ ("grant" | "revoke")) => {
            if args.as_slice().iter().any(|a| a == "-h" || a == "--help") {
                return Ok(Command::Help);
            }
            return crate::grants::parse(args.as_slice(), word == "revoke", env)
                .map(|g| Command::Grant(Box::new(g)));
        }
        Some("library") => return crate::library::parse(args.as_slice(), env),
        Some("credential") => return crate::credential::parse(args.as_slice(), env),
        Some("undo") => return crate::undo::parse(args.as_slice(), env),
        Some("image") => return crate::image::parse(args.as_slice(), env),
        Some("expect") => return crate::expect::parse(args.as_slice(), env),
        Some("quota") => return crate::quota::parse(args.as_slice(), env),
        Some("alert") => return crate::alert::parse(args.as_slice(), env),
        Some("storage") => return crate::storage::parse(args.as_slice(), env),
        Some("stream") => return crate::stream::parse(args.as_slice(), env),
        Some("app") => return crate::app::parse(args.as_slice(), env),
        Some("waiting") => return crate::approvals::parse_waiting(args.as_slice(), env),
        Some("say") => return crate::approvals::parse_say(args.as_slice(), env),
        Some("try") => return crate::try_update::parse(args.as_slice(), env),
        Some("web") => return crate::web::parse(args.as_slice(), env),
        Some(of @ ("volume" | "network")) => return crate::typed::parse(of, args.as_slice(), env),
        Some("backup") => return crate::backup::parse(args.as_slice(), env),
        Some("machine") => return crate::machine::parse(args.as_slice(), env),
        Some("vm") => {
            if args.as_slice().iter().any(|a| a == "-h" || a == "--help") {
                return Ok(Command::Help);
            }
            if args.as_slice().first().map(String::as_str) != Some("import") {
                return crate::vm::parse(args.as_slice(), env);
            }
            return crate::import::parse(args.as_slice(), env)
                .map(|ask| Command::Import(Box::new(ask)));
        }
        Some("node") => {
            let rest: Vec<String> = args.cloned().collect();
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(Command::Help);
            }
            if rest.first().map(String::as_str) == Some("forget") {
                return crate::typed::parse("node", &rest, env);
            }
            if rest.first().map(String::as_str) == Some("drain") {
                return crate::drain::parse(&rest, env).map(|d| Command::NodeDrain(Box::new(d)));
            }
            return crate::replace::parse(&rest, env).map(|ask| Command::Replace(Box::new(ask)));
        }
        Some(other) => {
            return Err(format!(
                "unknown command {:?}",
                crate::render::escape(other.as_bytes())
            ));
        }
    };
    let mut words: Vec<String> = Vec::new();
    let mut json = false;
    let mut from_start = false;
    let mut calls = false;
    let mut max_inputs = None;
    let mut output = None;
    let mut from = None;
    let mut to = None;
    let mut inputs: Vec<String> = Vec::new();
    let mut run_as = None;
    let mut set: BTreeMap<String, String> = BTreeMap::new();
    let mut wait_secs = None;
    let mut copies = None;
    let mut root = false;
    let mut last = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            json = true;
        } else if command == "at" && arg == "--from-start" {
            from_start = true;
        } else if command == "what-if" && arg == "--calls" {
            calls = true;
        } else if command == "what-if" && (arg == "--from" || arg == "--to") {
            let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
            let slot = if arg == "--from" { &mut from } else { &mut to };
            if slot.is_some() {
                return Err(format!("{arg} given twice"));
            }
            *slot = Some(value.clone());
        } else if command == "run" && arg == "--in" {
            let value = args.next().ok_or("--in needs a path")?;
            inputs.push(value.clone());
        } else if command == "what-if" && arg == "--output" {
            let value = args.next().ok_or("--output needs an output's name")?;
            if output.replace(value.clone()).is_some() {
                return Err("--output given twice".to_owned());
            }
        } else if (command == "run" || command == "what-if") && arg == "--set" {
            let text = args.next().ok_or("--set needs <name>=<value>")?;
            let (name, value) =
                guest_settings::parse(text).map_err(|why| format!("--set: {why}"))?;
            if set.contains_key(&name) {
                return Err(format!("--set {name} given twice"));
            }
            set.insert(name, value);
        } else if command == "run" && arg == "--as" {
            let value = args.next().ok_or("--as needs a path")?;
            if run_as.is_some() {
                return Err("--as given twice".to_owned());
            }
            run_as = Some(value.clone());
        } else if command == "run" && arg == "--copies" {
            let value = args.next().ok_or("--copies needs a value")?;
            if copies.is_some() {
                return Err("--copies given twice".to_owned());
            }
            copies = Some(
                value
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=99).contains(n))
                    .ok_or("--copies is 1 to 99")?,
            );
        } else if (command == "bind" || command == "unbind") && arg == "--root" {
            root = true;
        } else if command == "cat" && arg == "--last" {
            let value = args.next().ok_or("--last needs a value")?;
            if last.is_some() {
                return Err("--last given twice".to_owned());
            }
            last = Some(
                value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=crate::cat::MAX_LAST).contains(n))
                    .ok_or("--last is 1 to 1000")?,
            );
        } else if matches!(command, "run" | "stop" | "start" | "rm" | "bind" | "unbind")
            && arg == "--wait-secs"
        {
            let value = args.next().ok_or("--wait-secs needs a value")?;
            if wait_secs.is_some() {
                return Err("--wait-secs given twice".to_owned());
            }
            wait_secs = Some(
                value
                    .parse::<u64>()
                    .ok()
                    .filter(|t| (1..=3600).contains(t))
                    .ok_or("--wait-secs is 1 to 3600")?,
            );
        } else if (command == "at" || command == "what-if") && arg == "--max-inputs" {
            let value = args.next().ok_or("--max-inputs needs a value")?;
            if max_inputs.is_some() {
                return Err("--max-inputs given twice".to_owned());
            }
            max_inputs = Some(
                value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("--max-inputs is a whole number above 0")?,
            );
        } else if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if let Some(flag) = Setting::ALL.iter().map(|s| s.flag()).find(|f| f == arg) {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            if given.iter().any(|(f, _)| *f == flag) {
                return Err(format!("{flag} given twice"));
            }
            given.push((flag, value.clone()));
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown flag {:?}",
                crate::render::escape(arg.as_bytes())
            ));
        } else {
            words.push(arg.clone());
        }
    }
    let shape = match (command, words.as_slice()) {
        ("why", [record]) => Shape::Why(record.clone()),
        ("why", []) => return Err("give a record, such as /proc/stats@41".to_owned()),
        ("why", _) => return Err("give one record".to_owned()),
        ("ls", [path]) => Shape::Ls(path.clone()),
        ("ls", _) => return Err("give one path, such as / or /svc/orders".to_owned()),
        ("cat", [path]) => Shape::Cat(path.clone()),
        ("cat", _) => return Err("give one path, such as /svc/orders".to_owned()),
        ("bind", [path, target]) => Shape::Bind(path.clone(), Some(target.clone())),
        ("bind", _) => {
            return Err(
                "give fx bind <path> <target>, such as fx bind /svc/orders stream:orders"
                    .to_owned(),
            );
        }
        ("unbind", [path]) => Shape::Bind(path.clone(), None),
        ("unbind", _) => return Err("give one path, such as fx unbind /svc/orders".to_owned()),
        ("at", [position, path, verb]) if verb == "inspect" => {
            Shape::At(position.clone(), path.clone())
        }
        // A computed path's state is read, not rebuilt: no export to call.
        ("at", [position, path]) if crate::computed::asked(path).is_some() => {
            Shape::At(position.clone(), path.clone())
        }
        ("what-if", [module, path]) => Shape::WhatIf(Some(module.clone()), path.clone()),
        ("what-if", [path]) if path.starts_with("/proc/") && !set.is_empty() => {
            Shape::WhatIf(None, path.clone())
        }
        ("run", [module]) => match run_as.take() {
            Some(path) if !inputs.is_empty() => Shape::Run(module.clone(), path),
            Some(_) => {
                return Err("give each stream the workload reads with --in <path>".to_owned());
            }
            None => return Err("give the workload with --as /proc/<id>".to_owned()),
        },
        ("run", _) => {
            return Err(
                "give fx run <module> --in <path>... --as /proc/<id>, such as \
                 fx run stats.wasm --in /stream/orders --as /proc/stats"
                    .to_owned(),
            );
        }
        ("stop", [path]) => Shape::Stop(path.clone()),
        ("stop", _) => return Err("give one workload, such as fx stop /proc/stats".to_owned()),
        ("start", [path]) => Shape::Start(path.clone()),
        ("start", _) => return Err("give one workload, such as fx start /proc/stats".to_owned()),
        ("rm", [path]) => Shape::Rm(path.clone()),
        ("rm", _) => return Err("give one workload, such as fx rm /proc/stats".to_owned()),
        ("what-if", _) => {
            return Err(
                "give fx what-if <module> /proc/<id>, such as fx what-if policy.wasm \
                 /proc/scheduler, or a changed setting, such as fx what-if /proc/boiler-alert \
                 --set above=90"
                    .to_owned(),
            );
        }
        _ => {
            return Err(
                "give fx at <offset|time> /proc/<id> inspect, such as fx at 41 /proc/stats inspect"
                    .to_owned(),
            );
        }
    };
    let conn = conn(&given, env)?;
    Ok(match shape {
        Shape::Why(record) => Command::Why { record, json, conn },
        Shape::Ls(path) => Command::Ls { path, json, conn },
        Shape::Cat(path) => Command::Cat {
            path,
            last: last.unwrap_or(crate::cat::LAST),
            json,
            conn,
        },
        Shape::Bind(path, target) => Command::Bind {
            path,
            target,
            root,
            wait: Duration::from_secs(wait_secs.unwrap_or(WAIT_SECS)),
            json,
            conn,
        },
        Shape::At(position, path) => Command::At {
            position,
            path,
            from_start,
            max_inputs: max_inputs.unwrap_or(MAX_INPUTS),
            json,
            conn,
        },
        Shape::WhatIf(module, path) => Command::WhatIf {
            module,
            set: GuestSettings::try_from(set).map_err(|why| format!("--set: {why}"))?,
            output,
            path,
            from,
            to,
            calls,
            max_inputs: max_inputs.unwrap_or(MAX_INPUTS),
            json,
            conn,
        },
        Shape::Run(module, path) => Command::Run {
            module,
            path,
            inputs,
            settings: GuestSettings::try_from(set).map_err(|why| format!("--set: {why}"))?,
            copies,
            wait: Duration::from_secs(wait_secs.unwrap_or(WAIT_SECS)),
            json,
            conn,
        },
        Shape::Stop(path) => Command::Stop {
            path,
            wait: Duration::from_secs(wait_secs.unwrap_or(WAIT_SECS)),
            json,
            conn,
        },
        Shape::Start(path) => Command::Start {
            path,
            wait: Duration::from_secs(wait_secs.unwrap_or(WAIT_SECS)),
            json,
            conn,
        },
        Shape::Rm(path) => Command::Rm {
            path,
            wait: Duration::from_secs(wait_secs.unwrap_or(WAIT_SECS)),
            json,
            conn,
        },
    })
}

/// How to reach Felix, from flags given or the environment.
pub(crate) fn conn(
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Box<Conn>, String> {
    settings::conn(&|s: Setting| {
        given
            .iter()
            .find(|(f, _)| *f == s.flag())
            .map(|(_, v)| v.clone())
            .or_else(|| env(s.var()))
    })
    .map(Box::new)
    .map_err(|faults| faults.first().map(say).unwrap_or_default())
}

/// What is wrong with a setting, by the flag and variable fx takes it from.
fn say((setting, fault): &(Setting, Fault)) -> String {
    match fault {
        Fault::Missing => format!("{} or {} is required", setting.flag(), setting.var()),
        Fault::Apart => "--cert-file and --key-file go together".to_owned(),
        Fault::Bad(_) if *setting == Setting::TimeoutSecs => {
            "--timeout-secs is 1 to 3600".to_owned()
        }
        Fault::Bad(why) => why.clone(),
    }
}

pub(crate) const ISSUER_SETTINGS: [(&str, &str); 6] = [
    ("--issuer", "FX_ISSUER"),
    ("--issuer-name", "FX_ISSUER_NAME"),
    ("--issuer-root", "FX_ISSUER_ROOT"),
    ("--operator-cert", "FX_OPERATOR_CERT"),
    ("--operator-key", "FX_OPERATOR_KEY"),
    // nl-people beside the issuer: by default each issuer address's host
    // at port 7444 (sign-in.md).
    ("--people", "FX_PEOPLE"),
];

/// `fx issuer`'s words and settings, after the word `issuer`.
fn parse_issuer(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Command, String> {
    use crate::issuer::Ask;
    use ninelives_join::wire::admin::Table;
    let mut args = args.iter();
    let mut words: Vec<String> = Vec::new();
    let mut json = false;
    let mut jwks = false;
    let mut yes = false;
    let mut after = None;
    let mut out = None;
    let mut lifetime = None;
    let mut source = None;
    let mut address: Option<std::net::IpAddr> = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            json = true;
        } else if arg == "--jwks" {
            jwks = true;
        } else if arg == "--yes" {
            yes = true;
        } else if arg == "--out" {
            let value = args.next().ok_or("--out needs a path")?;
            if out.replace(PathBuf::from(value)).is_some() {
                return Err("--out given twice".to_owned());
            }
        } else if arg == "--lifetime-mins" {
            let value = args.next().ok_or("--lifetime-mins needs a value")?;
            let minutes = value
                .parse::<u8>()
                .ok()
                .filter(|m| (1..=60).contains(m))
                .ok_or("--lifetime-mins is 1 to 60")?;
            if lifetime.replace(minutes).is_some() {
                return Err("--lifetime-mins given twice".to_owned());
            }
        } else if arg == "--from" {
            let value = args.next().ok_or("--from needs a prefix")?;
            let prefix = source_prefix(value).ok_or_else(|| {
                format!(
                    "--from {:?} is not an address prefix with no host bits, such as 10.0.4.0/24",
                    crate::render::escape(value.as_bytes())
                )
            })?;
            if source.replace(prefix).is_some() {
                return Err("--from given twice".to_owned());
            }
        } else if arg == "--address" {
            let value = args.next().ok_or("--address needs an address")?;
            let ip = value.parse::<std::net::IpAddr>().map_err(|_| {
                format!(
                    "--address {:?} is not an IP address, such as 10.0.0.11",
                    crate::render::escape(value.as_bytes())
                )
            })?;
            if address.replace(ip).is_some() {
                return Err("--address given twice".to_owned());
            }
        } else if arg == "--after" {
            let value = args.next().ok_or("--after needs a hash")?;
            if after.is_some() {
                return Err("--after given twice".to_owned());
            }
            after = Some(hex32(value).ok_or("--after is the 64 hex digits fx printed")?);
        } else if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if let Some((flag, _)) = ISSUER_SETTINGS
            .iter()
            .chain(crate::controlplane::SETTINGS.iter())
            .find(|(f, _)| f == arg)
        {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            if given.iter().any(|(f, _)| f == flag) {
                return Err(format!("{flag} given twice"));
            }
            given.push((flag, value.clone()));
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown flag {:?}",
                crate::render::escape(arg.as_bytes())
            ));
        } else {
            words.push(arg.clone());
        }
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let ask = match words.as_slice() {
        ["list", "tokens"] => Ask::List(Table::Tokens),
        ["list", "nodes"] => Ask::List(Table::Nodes),
        ["list", "intermediates"] => Ask::List(Table::Intermediates),
        ["list", "images"] => Ask::List(Table::Images),
        ["list", "env"] => Ask::List(Table::Env),
        ["alerts"] => Ask::Alerts { after },
        ["keys"] => Ask::Keys { jwks },
        ["revoke-node", node] => Ask::RevokeNode(node_id(node)?),
        ["revoke-token", token] => Ask::RevokeToken(
            hex16(token).ok_or("a token id is the 32 hex digits fx issuer list tokens prints")?,
        ),
        ["approve", token, groups @ ..] if !groups.is_empty() => Ask::Approve {
            token: hex16(token)
                .ok_or("a token id is the 32 hex digits fx issuer list tokens prints")?,
            fingerprint: console_fingerprint(groups).ok_or(
                "the fingerprint is the eight groups of four hex digits the machine's console shows",
            )?,
        },
        ["make-token", role, node] => Ask::MakeToken {
            role: ninelives_join::state::Role::from_name(role)
                .ok_or("the role is core, storage or worker")?,
            node: node_id(node)?,
            lifetime: lifetime.take(),
            source: source.take(),
            address: address.take(),
            out: out
                .take()
                .ok_or("give the file for the config with --out <path>")?,
        },
        ["form", nodes @ ..] if !nodes.is_empty() => {
            let nodes = nodes
                .iter()
                .map(|n| node_id(n))
                .collect::<Result<Vec<_>, _>>()?;
            if !ninelives_join::wire::admin::valid_founders(&nodes) {
                return Err("fx issuer form takes 1, 3 or 5 core nodes, none twice".to_owned());
            }
            Ask::Form(nodes)
        }
        ["remove-operator", name] => Ask::RemoveOperator(operator_name(name)?),
        _ => {
            return Err(
                "give fx issuer list tokens|nodes|intermediates|images|env, alerts, keys, \
                 revoke-node <id>, \
                 revoke-token <token>, approve <token> <fingerprint>, make-token <role> <node> \
                 --out <path>, form <node>... or remove-operator <name>"
                    .to_owned(),
            );
        }
    };
    if lifetime.is_some() || source.is_some() || out.is_some() || address.is_some() {
        return Err(
            "--out, --address, --lifetime-mins and --from are for fx issuer make-token".to_owned(),
        );
    }
    // The issuer requires a core or storage token's address and refuses a
    // worker's (formation.md); saying so here costs nothing and sends
    // nothing.
    if let Ask::MakeToken { role, address, .. } = &ask {
        use ninelives_join::state::Role;
        match (role, address) {
            (Role::Core | Role::Storage, None) => {
                return Err(format!(
                    "a {} token needs the machine's fixed address: --address <ip>",
                    role.name()
                ));
            }
            (Role::Worker, Some(_)) => {
                return Err("--address is for a core or storage token".to_owned());
            }
            _ => {}
        }
    }
    if yes && !ask.writes() {
        return Err("--yes is for the commands that change the registry".to_owned());
    }
    if after.is_some() && !matches!(ask, Ask::Alerts { .. }) {
        return Err("--after is for fx issuer alerts".to_owned());
    }
    if jwks && !matches!(ask, Ask::Keys { .. }) {
        return Err("--jwks is for fx issuer keys".to_owned());
    }
    let grants = matches!(&ask, Ask::MakeToken { .. } | Ask::RemoveOperator(_));
    if !grants
        && given
            .iter()
            .any(|(f, _)| crate::controlplane::SETTINGS.iter().any(|(c, _)| c == f))
    {
        return Err(
            "the control plane settings are for fx issuer make-token and \
             remove-operator"
                .to_owned(),
        );
    }
    let conn = Box::new(issuer_conn(&given, env)?);
    // Only where they are used: half of them in the environment is no reason
    // to refuse another command.
    let control_plane = if grants {
        crate::controlplane::spelled(&conn.name)?;
        crate::controlplane::settings(&given, env)?.map(Box::new)
    } else {
        None
    };
    Ok(Command::Issuer {
        ask,
        json,
        yes,
        conn,
        control_plane,
    })
}

/// The issuer settings, from flags given or the environment.
pub(crate) fn issuer_conn(
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<crate::issuer::IssuerConn, String> {
    use crate::issuer::IssuerConn;
    let need = |flag: &str| -> Result<String, String> {
        let var = ISSUER_SETTINGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map_or("", |(_, v)| *v);
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} or {var} is required"))
    };
    let addresses: Vec<String> = need("--issuer")?
        .split(',')
        .map(|a| a.trim().to_owned())
        .collect();
    for a in &addresses {
        broker(a).map_err(|_| {
            format!(
                "issuer address {:?} is not host:port",
                crate::render::escape(a.as_bytes())
            )
        })?;
    }
    let name = need("--issuer-name")?;
    let root = hex32(&need("--issuer-root")?)
        .ok_or("--issuer-root is the 64 hex digits of the root's SHA-256")?;
    let people = match need("--people") {
        Ok(list) => {
            let people: Vec<String> = list.split(',').map(|a| a.trim().to_owned()).collect();
            for a in &people {
                broker(a).map_err(|_| {
                    format!(
                        "nl-people address {:?} is not host:port",
                        crate::render::escape(a.as_bytes())
                    )
                })?;
            }
            people
        }
        Err(_) => crate::people::default_addresses(&addresses),
    };
    Ok(IssuerConn {
        addresses,
        name,
        root,
        cert_file: need("--operator-cert")?.into(),
        key_file: need("--operator-key")?.into(),
        people,
    })
}

/// An operator's name, as the issuer's list holds one: 1 to 64 bytes of
/// lowercase letters, digits, `.`, `-`, `_` and `@` (issuer.md,
/// "Operators").
pub(crate) fn operator_name(text: &str) -> Result<String, String> {
    let good = (1..=64).contains(&text.len())
        && text.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_' | b'@')
        });
    if good {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "{:?} is not an operator name: 1 to 64 of a-z, 0-9, '.', '-', '_' and '@'",
            crate::render::escape(text.as_bytes())
        ))
    }
}

/// A node id, as the join checks one.
fn node_id(text: &str) -> Result<String, String> {
    if ninelives_join::wire::valid_node_id(text) {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "{:?} is not a node id: one lowercase label of a-z, 0-9 and -",
            crate::render::escape(text.as_bytes())
        ))
    }
}

/// An address prefix with no host bits, such as `10.0.4.0/24`.
fn source_prefix(text: &str) -> Option<ninelives_join::wire::admin::Source> {
    use ninelives_join::wire::admin::Source;
    let (addr, len) = text.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    let source = match addr.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => Source::V4(a.octets(), len),
        std::net::IpAddr::V6(a) => Source::V6(a.octets(), len),
    };
    source.valid().then_some(source)
}

/// 32 hex digits as 16 bytes.
fn hex16(text: &str) -> Option<[u8; 16]> {
    hex_bytes(text)
}

/// The fingerprint as the console shows it and the operator reads it: eight
/// groups of four hex digits, given as eight words or as one with spaces.
/// Either case. No other spelling.
fn console_fingerprint(words: &[&str]) -> Option<[u8; 16]> {
    let groups: Vec<&str> = words.iter().flat_map(|w| w.split(' ')).collect();
    if groups.len() != 8 || groups.iter().any(|g| g.len() != 4) {
        return None;
    }
    hex_bytes(&groups.concat())
}

/// `2 * N` hex digits, either case, as `N` bytes.
fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    hex_bytes(text)
}

/// The words a command was given.
enum Shape {
    Why(String),
    Ls(String),
    Cat(String),
    /// A path and, for a bind, a target.
    Bind(String, Option<String>),
    At(String, String),
    WhatIf(Option<String>, String),
    Run(String, String),
    Stop(String),
    Start(String),
    Rm(String),
}

#[cfg(test)]
mod tests {
    use ninelives_reader::conn::Broker;

    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn full() -> Vec<String> {
        args(&[
            "why",
            "/proc/stats@41",
            "--brokers",
            "10.0.0.1:7000,broker.example:7000",
            "--server-name",
            "felix.example",
            "--tenant",
            "t1",
            "--token-file",
            "/tmp/token",
            "--ca-file",
            "/tmp/ca.pem",
        ])
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    fn issuer_args(words: &[&str]) -> Vec<String> {
        let mut a = args(&["issuer"]);
        a.extend(args(words));
        a.extend(args(&[
            "--issuer",
            "10.0.0.9:7443,issuer.example:7443",
            "--issuer-name",
            "issuer.example",
            "--issuer-root",
            &"ab".repeat(32),
            "--operator-cert",
            "/tmp/op.pem",
            "--operator-key",
            "/tmp/op.key",
        ]));
        a
    }

    #[test]
    fn remove_operator_takes_a_name_and_the_control_plane() {
        use crate::issuer::Ask;
        let none = |_: &str| None;
        let Command::Issuer {
            ask,
            yes,
            control_plane,
            ..
        } = parse(&issuer_args(&["remove-operator", "bo@example.com"]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::RemoveOperator("bo@example.com".to_owned()));
        assert!(!yes && control_plane.is_none());
        let mut words = vec!["remove-operator", "bo", "--yes"];
        words.extend_from_slice(&[
            "--control-plane",
            "cp.cluster.example:8443",
            "--tenant",
            "cluster",
            "--token-file",
            "/tmp/t",
            "--ca-file",
            "/tmp/ca.pem",
        ]);
        let Command::Issuer {
            yes, control_plane, ..
        } = parse(&issuer_args(&words), &none).unwrap()
        else {
            panic!()
        };
        assert!(yes);
        assert_eq!(control_plane.unwrap().tenant, "cluster");
        for bad in ["Bo", "", "b o", &"a".repeat(65)] {
            assert!(
                parse(&issuer_args(&["remove-operator", bad]), &none)
                    .unwrap_err()
                    .contains("operator name"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn fx_issuer_reads_its_own_settings() {
        use crate::issuer::Ask;
        use ninelives_join::wire::admin::Table;
        let Command::Issuer {
            ask, json, conn, ..
        } = parse(&issuer_args(&["list", "nodes", "--json"]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::List(Table::Nodes));
        assert!(json);
        assert_eq!(conn.addresses, ["10.0.0.9:7443", "issuer.example:7443"]);
        let Command::Issuer { ask, .. } = parse(&issuer_args(&["list", "env"]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::List(Table::Env));
        assert_eq!(conn.root, [0xab; 32]);
        let hash = "0f".repeat(32);
        let Command::Issuer { ask, .. } =
            parse(&issuer_args(&["alerts", "--after", &hash]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            ask,
            Ask::Alerts {
                after: Some([0x0f; 32])
            }
        );
        let Command::Issuer { ask, .. } = parse(&issuer_args(&["keys", "--jwks"]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::Keys { jwks: true });
        // The environment fills a setting, and the Felix settings are not needed.
        let mut a = issuer_args(&["keys"]);
        let i = a.iter().position(|x| x == "--issuer-name").unwrap();
        a.drain(i..i + 2);
        let env = |var: &str| (var == "FX_ISSUER_NAME").then(|| "from.env".to_owned());
        let Command::Issuer { conn, .. } = parse(&a, &env).unwrap() else {
            panic!()
        };
        assert_eq!(conn.name, "from.env");
    }

    #[test]
    fn fx_issuer_reads_the_writes_and_their_options() {
        use crate::issuer::Ask;
        use ninelives_join::state::Role;
        use ninelives_join::wire::admin::Source;
        let Command::Issuer { ask, yes, .. } =
            parse(&issuer_args(&["revoke-node", "node-7", "--yes"]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::RevokeNode("node-7".to_owned()));
        assert!(yes);
        let token = "0a".repeat(16);
        let Command::Issuer { ask, yes, .. } =
            parse(&issuer_args(&["revoke-token", &token]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, Ask::RevokeToken([0x0a; 16]));
        assert!(!yes);
        // The fingerprint as eight words, or as the console's one line,
        // either case.
        let want = Ask::Approve {
            token: [0x0a; 16],
            fingerprint: [
                0xab, 0x12, 0xcd, 0x34, 0x00, 0x01, 0xfe, 0xdc, 0x9a, 0x0b, 0x77, 0x66, 0x01, 0x02,
                0x0f, 0xf0,
            ],
        };
        let groups = [
            "ab12", "CD34", "0001", "fedc", "9a0b", "7766", "0102", "0ff0",
        ];
        let mut words = vec!["approve", token.as_str()];
        words.extend(groups);
        words.push("--yes");
        let Command::Issuer { ask, yes, .. } = parse(&issuer_args(&words), &none).unwrap() else {
            panic!()
        };
        assert_eq!(ask, want);
        assert!(yes);
        let line = groups.join(" ");
        let Command::Issuer { ask, .. } =
            parse(&issuer_args(&["approve", &token, &line]), &none).unwrap()
        else {
            panic!()
        };
        assert_eq!(ask, want);
        let Command::Issuer { ask, .. } = parse(
            &issuer_args(&[
                "make-token",
                "core",
                "core-1",
                "--out",
                "/tmp/c.cfg",
                "--lifetime-mins",
                "45",
                "--from",
                "2001:db8::/32",
                "--address",
                "10.0.0.11",
            ]),
            &none,
        )
        .unwrap() else {
            panic!()
        };
        let mut v6 = [0u8; 16];
        v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(
            ask,
            Ask::MakeToken {
                role: Role::Core,
                node: "core-1".to_owned(),
                lifetime: Some(45),
                source: Some(Source::V6(v6, 32)),
                address: Some("10.0.0.11".parse().unwrap()),
                out: PathBuf::from("/tmp/c.cfg"),
            }
        );
    }

    #[test]
    fn fx_issuer_form_takes_one_three_or_five_node_ids() {
        use crate::issuer::Ask;
        let none = |_: &str| None;
        let Command::Issuer { ask, yes, .. } = parse(
            &issuer_args(&["form", "core-b", "core-a", "core-c", "--yes"]),
            &none,
        )
        .unwrap() else {
            panic!()
        };
        assert!(yes);
        assert_eq!(
            ask,
            Ask::Form(vec![
                "core-b".to_owned(),
                "core-a".to_owned(),
                "core-c".to_owned()
            ])
        );
        for (words, needle) in [
            (&["form"][..], "give fx issuer"),
            (&["form", "a", "b"], "1, 3 or 5"),
            (&["form", "a", "b", "c", "d"], "1, 3 or 5"),
            (&["form", "a", "b", "a"], "none twice"),
            (&["form", "Core_1"], "not a node id"),
            (
                &["form", "a", "--address", "10.0.0.1"],
                "for fx issuer make-token",
            ),
        ] {
            let error = parse(&issuer_args(words), &none).unwrap_err();
            assert!(error.contains(needle), "{words:?}: {error}");
        }
    }

    #[test]
    fn a_core_or_storage_token_needs_an_address_and_a_worker_s_takes_none() {
        use crate::issuer::Ask;
        let none = |_: &str| None;
        for (words, needle) in [
            (
                &["make-token", "core", "core-1", "--out", "x"][..],
                "--address <ip>",
            ),
            (
                &[
                    "make-token",
                    "core",
                    "core-1",
                    "--out",
                    "x",
                    "--address",
                    "10.0.0",
                ],
                "not an IP address",
            ),
            (
                &[
                    "make-token",
                    "core",
                    "core-1",
                    "--out",
                    "x",
                    "--address",
                    "10.0.0.1",
                    "--address",
                    "10.0.0.2",
                ],
                "given twice",
            ),
            (
                &[
                    "make-token",
                    "worker",
                    "w-1",
                    "--out",
                    "x",
                    "--address",
                    "10.0.0.1",
                ],
                "for a core or storage token",
            ),
            (
                &["make-token", "storage", "s-1", "--out", "x"][..],
                "a storage token needs the machine's fixed address",
            ),
        ] {
            let error = parse(&issuer_args(words), &none).unwrap_err();
            assert!(error.contains(needle), "{words:?}: {error}");
        }
        let Command::Issuer { ask, .. } = parse(
            &issuer_args(&[
                "make-token",
                "core",
                "core-2",
                "--out",
                "x",
                "--address",
                "fd00::2",
            ]),
            &none,
        )
        .unwrap() else {
            panic!()
        };
        let Ask::MakeToken { address, .. } = ask else {
            panic!()
        };
        assert_eq!(address, Some("fd00::2".parse().unwrap()));
        let Command::Issuer { ask, .. } = parse(
            &issuer_args(&[
                "make-token",
                "storage",
                "store-2",
                "--out",
                "x",
                "--address",
                "10.0.0.22",
            ]),
            &none,
        )
        .unwrap() else {
            panic!()
        };
        let Ask::MakeToken { role, address, .. } = ask else {
            panic!()
        };
        assert_eq!(
            (role, address),
            (
                ninelives_join::state::Role::Storage,
                Some("10.0.0.22".parse().unwrap())
            )
        );
    }

    #[test]
    fn a_token_takes_the_control_plane_and_no_other_command_does() {
        let cp = [
            "--control-plane",
            "cp.cluster.example:8443",
            "--tenant",
            "cluster",
            "--token-file",
            "/tmp/t",
            "--ca-file",
            "/tmp/ca.pem",
        ];
        let mut words = vec![
            "make-token",
            "storage",
            "store-3",
            "--out",
            "/tmp/s.cfg",
            "--address",
            "10.0.0.23",
        ];
        words.extend_from_slice(&cp);
        let Command::Issuer { control_plane, .. } = parse(&issuer_args(&words), &none).unwrap()
        else {
            panic!()
        };
        let c = control_plane.unwrap();
        assert_eq!(
            (c.address.as_str(), c.tenant.as_str()),
            ("cp.cluster.example:8443", "cluster")
        );
        // Without the settings it parses: the preview says what a run needs.
        let Command::Issuer { control_plane, .. } = parse(
            &issuer_args(&[
                "make-token",
                "core",
                "core-1",
                "--out",
                "/tmp/c.cfg",
                "--address",
                "10.0.0.1",
            ]),
            &none,
        )
        .unwrap() else {
            panic!()
        };
        assert!(control_plane.is_none());
        // A worker's takes them too: its drivers claim it.
        let mut words = vec!["make-token", "worker", "w-1", "--out", "/tmp/w.cfg"];
        words.extend_from_slice(&cp);
        let Command::Issuer { control_plane, .. } = parse(&issuer_args(&words), &none).unwrap()
        else {
            panic!()
        };
        assert!(control_plane.is_some());
        // Any other command refuses them.
        for w in [&["list", "nodes"][..], &["list", "tokens"][..]] {
            let mut words = w.to_vec();
            words.extend_from_slice(&cp);
            assert!(
                parse(&issuer_args(&words), &none)
                    .unwrap_err()
                    .contains("for fx issuer make-token and")
            );
        }
        // In the environment they are for the commands that take them: set,
        // whole or not, they stop no other.
        let half = |v: &str| (v == "FX_CONTROL_PLANE").then(|| "cp.example:8443".to_owned());
        assert!(parse(&issuer_args(&["list", "nodes"]), &half).is_ok());
        assert!(
            parse(
                &issuer_args(&[
                    "make-token",
                    "storage",
                    "store-3",
                    "--out",
                    "/tmp/s.cfg",
                    "--address",
                    "10.0.0.23"
                ]),
                &half
            )
            .unwrap_err()
            .contains("--tenant is required")
        );
        // The group granted holds the issuer's name as its certificate has
        // it.
        let mut words = issuer_args(&[
            "make-token",
            "storage",
            "store-3",
            "--out",
            "/tmp/s.cfg",
            "--address",
            "10.0.0.23",
        ]);
        let at = words.iter().position(|w| w == "--issuer-name").unwrap();
        words[at + 1] = words[at + 1].to_uppercase();
        assert!(parse(&words, &none).unwrap_err().contains("lower case"));
        // The address names its certificate's host.
        let mut words = vec![
            "make-token",
            "storage",
            "store-3",
            "--out",
            "/tmp/s.cfg",
            "--address",
            "10.0.0.23",
        ];
        words.extend_from_slice(&["--control-plane", "10.0.0.5:8443"]);
        assert!(parse(&issuer_args(&words), &none).is_err());
    }

    #[test]
    fn fx_issuer_refuses_writes_it_cannot_send() {
        for (words, needle) in [
            (&["revoke-node", "Node_7"][..], "not a node id"),
            (&["revoke-token", "abc"], "32 hex digits"),
            (&["revoke-token", &"+a".repeat(16)], "32 hex digits"),
            (&["approve", &"0a".repeat(16)], "give fx issuer"),
            (
                &[
                    "approve",
                    &"0a".repeat(16),
                    "ab12 cd34 0001 fedc 9a0b 7766 0102",
                ],
                "eight groups",
            ),
            (
                &[
                    "approve",
                    &"0a".repeat(16),
                    "ab12cd340001fedc9a0b776601020ff0",
                ],
                "eight groups",
            ),
            (
                &[
                    "approve",
                    &"0a".repeat(16),
                    "ab12 cd34 0001 fedc 9a0b 7766 0102 0ffg",
                ],
                "eight groups",
            ),
            (
                &[
                    "approve",
                    &"0a".repeat(16),
                    "ab12  cd34 0001 fedc 9a0b 7766 0102 0ff0",
                ],
                "eight groups",
            ),
            (&["make-token", "core", "core-1"], "--out"),
            (
                &["make-token", "admin", "core-1", "--out", "x"],
                "core, storage or worker",
            ),
            (
                &[
                    "make-token",
                    "worker",
                    "w-1",
                    "--out",
                    "x",
                    "--from",
                    "10.0.4.1/24",
                ],
                "no host bits",
            ),
            (
                &[
                    "make-token",
                    "worker",
                    "w-1",
                    "--out",
                    "x",
                    "--lifetime-mins",
                    "61",
                ],
                "1 to 60",
            ),
            (&["list", "nodes", "--yes"], "--yes is for"),
            (&["keys", "--out", "x"], "for fx issuer make-token"),
        ] {
            let error = parse(&issuer_args(words), &none).unwrap_err();
            assert!(error.contains(needle), "{words:?}: {error}");
        }
    }

    #[test]
    fn fx_issuer_refuses_what_it_does_not_take() {
        for (words, needle) in [
            (&["list"][..], "give fx issuer"),
            (&["list", "operators"], "give fx issuer"),
            (&["alerts", "--after", "abc"], "64 hex digits"),
            (&["keys", "--after", &"00".repeat(32)], "--after is for"),
            (&["alerts", "--jwks"], "--jwks is for"),
            (&["keys", "--brokers", "x:1"], "unknown flag"),
        ] {
            let error = parse(&issuer_args(words), &none).unwrap_err();
            assert!(error.contains(needle), "{words:?}: {error}");
        }
        for drop in [
            "--issuer",
            "--issuer-name",
            "--issuer-root",
            "--operator-cert",
            "--operator-key",
        ] {
            let mut a = issuer_args(&["keys"]);
            let i = a.iter().position(|x| x == drop).unwrap();
            a.drain(i..i + 2);
            let error = parse(&a, &none).unwrap_err();
            assert!(error.contains(drop), "{drop}: {error}");
        }
        let mut a = issuer_args(&["keys"]);
        let i = a.iter().position(|x| x == "--issuer-root").unwrap();
        a[i + 1] = "zz".repeat(32);
        assert!(parse(&a, &none).unwrap_err().contains("--issuer-root"));
    }

    #[test]
    fn reads_flags_with_defaults() {
        let Command::Why { record, json, conn } = parse(&full(), &none).unwrap() else {
            panic!()
        };
        assert_eq!(record, "/proc/stats@41");
        assert!(!json);
        assert_eq!(conn.namespace, "default");
        assert_eq!(conn.timeout, Duration::from_secs(30));
        assert_eq!(conn.brokers.len(), 2);
        assert_eq!(conn.brokers[1], Broker::Name("broker.example:7000".into()));
        assert!(conn.identity.is_none());
    }

    #[test]
    fn i7_refuses_to_start_without_a_ca_server_name_or_token() {
        for drop in [
            "--ca-file",
            "--server-name",
            "--token-file",
            "--brokers",
            "--tenant",
        ] {
            let mut a = full();
            let i = a.iter().position(|x| x == drop).unwrap();
            a.drain(i..i + 2);
            let error = parse(&a, &none).unwrap_err();
            assert!(error.contains(drop), "{drop}: {error}");
        }
        let mut a = full();
        a.extend(args(&["--cert-file", "/tmp/c.pem"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn the_environment_fills_what_flags_leave_out() {
        let env = |var: &str| match var {
            "FX_CA_FILE" => Some("/env/ca.pem".to_owned()),
            "FX_NAMESPACE" => Some("prod".to_owned()),
            "FX_SERVER_NAME" => Some("ignored.example".to_owned()),
            _ => None,
        };
        let mut a = full();
        let i = a.iter().position(|x| x == "--ca-file").unwrap();
        a.drain(i..i + 2);
        let Command::Why { conn, .. } = parse(&a, &env).unwrap() else {
            panic!()
        };
        assert_eq!(conn.ca_file, PathBuf::from("/env/ca.pem"));
        assert_eq!(conn.namespace, "prod");
        // A flag wins over the environment.
        assert_eq!(conn.server_name, "felix.example");
    }

    #[test]
    fn refuses_bad_settings() {
        for extra in [
            &["--namespace", "prod.sys"][..],
            &["--timeout-secs", "0"],
            &["--timeout-secs", "x"],
            &["--tenant", "t2"],
            &["--token", "secret"],
            &["/proc/other@1"],
        ] {
            let mut a = full();
            a.extend(args(extra));
            assert!(parse(&a, &none).is_err(), "{extra:?}");
        }
        let mut a = full();
        let i = a.iter().position(|x| x == "--brokers").unwrap();
        a[i + 1] = "no-port".into();
        assert!(parse(&a, &none).is_err());
        assert!(parse(&args(&["fetch"]), &none).is_err());
        assert_eq!(parse(&args(&[]), &none), Ok(Command::Help));
    }

    #[test]
    fn reads_fx_at() {
        let at = |extra: &[&str]| {
            let mut a = args(&["at"]);
            a.extend(args(extra));
            a.extend(full().into_iter().skip(2));
            parse(&a, &none)
        };
        let Command::At {
            position,
            path,
            from_start,
            max_inputs,
            json,
            ..
        } = at(&["41", "/proc/stats", "inspect"]).unwrap()
        else {
            panic!()
        };
        assert_eq!((position.as_str(), path.as_str()), ("41", "/proc/stats"));
        assert!(!from_start && !json);
        assert_eq!(max_inputs, MAX_INPUTS);
        let Command::At {
            from_start,
            max_inputs,
            json,
            ..
        } = at(&[
            "--from-start",
            "2026-10-24T14:02:00Z",
            "/proc/stats",
            "inspect",
            "--max-inputs",
            "50",
            "--json",
        ])
        .unwrap()
        else {
            panic!()
        };
        assert!(from_start && json);
        assert_eq!(max_inputs, 50);
        // A computed path's state is read, so it takes no export.
        for given in [&["41", "/vm/web-1"][..], &["41", "/node/node-a/log"]] {
            let Ok(Command::At { path, .. }) = at(given) else {
                panic!("{given:?}")
            };
            assert_eq!(Some(path.as_str()), given.get(1).copied());
        }
        for bad in [
            &["41", "/proc/stats"][..],
            &["41", "/svc/orders"],
            &["41", "/proc/stats", "dump"],
            &["41", "/proc/stats", "inspect", "more"],
            &["41", "/proc/stats", "inspect", "--max-inputs", "0"],
            &["41", "/proc/stats", "inspect", "--max-inputs", "x"],
            &[
                "41",
                "/proc/stats",
                "inspect",
                "--max-inputs",
                "5",
                "--max-inputs",
                "6",
            ],
        ] {
            assert!(at(bad).is_err(), "{bad:?}");
        }
        // The replay flags are fx at's alone.
        let mut a = full();
        a.extend(args(&["--from-start"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn reads_fx_what_if() {
        let what_if = |extra: &[&str]| {
            let mut a = args(&["what-if"]);
            a.extend(args(extra));
            a.extend(full().into_iter().skip(2));
            parse(&a, &none)
        };
        let Command::WhatIf {
            module,
            path,
            from,
            to,
            calls,
            max_inputs,
            json,
            ..
        } = what_if(&["policy.wasm", "/proc/scheduler"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (module.as_deref(), path.as_str()),
            (Some("policy.wasm"), "/proc/scheduler")
        );
        assert_eq!((from, to), (None, None));
        assert_eq!(max_inputs, MAX_INPUTS);
        assert!(!json && !calls);
        let Command::WhatIf {
            from,
            to,
            calls,
            max_inputs,
            json,
            ..
        } = what_if(&[
            "--from",
            "2026-10-24T14:02:00Z",
            "policy.wasm",
            "/proc/scheduler",
            "--to",
            "90",
            "--max-inputs",
            "50",
            "--calls",
            "--json",
        ])
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(from.as_deref(), Some("2026-10-24T14:02:00Z"));
        assert_eq!(to.as_deref(), Some("90"));
        assert_eq!(max_inputs, 50);
        assert!(json && calls);
        for bad in [
            &["policy.wasm"][..],
            &["/proc/scheduler"],
            &["policy.wasm", "--set", "above=90"],
            &["/proc/a", "--set", "above"],
            &["/proc/a", "--set", "above=1", "--set", "above=2"],
            &["policy.wasm", "/proc/scheduler", "more"],
            &["policy.wasm", "/proc/scheduler", "--from"],
            &[
                "policy.wasm",
                "/proc/scheduler",
                "--from",
                "1",
                "--from",
                "2",
            ],
            &["policy.wasm", "/proc/scheduler", "--from-start"],
            &["policy.wasm", "/proc/scheduler", "--max-inputs", "0"],
        ] {
            assert!(what_if(bad).is_err(), "{bad:?}");
        }
        let Command::WhatIf {
            module,
            set,
            output,
            ..
        } = what_if(&["/proc/a", "--set", "above=90", "--output", "alert"]).unwrap()
        else {
            panic!()
        };
        assert_eq!((module, output.as_deref()), (None, Some("alert")));
        assert_eq!(set.iter().next(), Some(("above", "90")));
        // --from and --to are what-if's alone.
        let mut a = full();
        a.extend(args(&["--from", "1"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn parses_stop() {
        let none = |_: &str| None;
        let conn = [
            "--brokers",
            "a:5000",
            "--server-name",
            "a",
            "--ca-file",
            "/ca",
            "--token-file",
            "/t",
            "--tenant",
            "t",
            "--namespace",
            "n",
        ];
        let stop = |more: &[&str]| parse(&args(&[&["stop"], more, &conn].concat()), &none);
        let given = stop(&["/proc/stats", "--wait-secs", "5", "--json"]).unwrap();
        let Command::Stop {
            path, wait, json, ..
        } = given
        else {
            panic!()
        };
        assert_eq!(
            (path.as_str(), wait.as_secs(), json),
            ("/proc/stats", 5, true)
        );
        assert!(matches!(
            stop(&["/proc/stats"]).unwrap(),
            Command::Stop { wait, json: false, .. } if wait.as_secs() == WAIT_SECS
        ));
        for (bad, said) in [
            (&[][..], "give one workload"),
            (&["/proc/a", "/proc/b"], "give one workload"),
            (&["/proc/a", "--in", "/x"], "unknown flag"),
            (&["/proc/a", "--wait-secs", "0"], "1 to 3600"),
        ] {
            let why = stop(bad).unwrap_err();
            assert!(why.contains(said), "{bad:?}: {why}");
        }
        let start = |more: &[&str]| parse(&args(&[&["start"], more, &conn].concat()), &none);
        let given = start(&["/proc/stats", "--wait-secs", "5", "--json"]).unwrap();
        let Command::Start {
            path, wait, json, ..
        } = given
        else {
            panic!()
        };
        assert_eq!(
            (path.as_str(), wait.as_secs(), json),
            ("/proc/stats", 5, true)
        );
        assert!(matches!(
            start(&["/proc/stats"]).unwrap(),
            Command::Start { wait, json: false, .. } if wait.as_secs() == WAIT_SECS
        ));
        for (bad, said) in [
            (&[][..], "give one workload"),
            (&["/proc/a", "/proc/b"], "give one workload"),
            (&["/proc/a", "--in", "/x"], "unknown flag"),
            (&["/proc/a", "--wait-secs", "0"], "1 to 3600"),
        ] {
            let why = start(bad).unwrap_err();
            assert!(why.contains(said), "{bad:?}: {why}");
        }
        for cmd in ["rm", "remove"] {
            let rm = |more: &[&str]| parse(&args(&[&[cmd], more, &conn].concat()), &none);
            let given = rm(&["/proc/stats", "--wait-secs", "5", "--json"]).unwrap();
            let Command::Rm {
                path, wait, json, ..
            } = given
            else {
                panic!()
            };
            assert_eq!(
                (path.as_str(), wait.as_secs(), json),
                ("/proc/stats", 5, true)
            );
            assert!(matches!(
                rm(&["/proc/stats"]).unwrap(),
                Command::Rm { wait, json: false, .. } if wait.as_secs() == WAIT_SECS
            ));
            let why = rm(&[]).unwrap_err();
            assert!(why.contains("give one workload"), "{why}");
        }
    }

    #[test]
    fn reads_the_settings_of_fx_run() {
        let run = |extra: &[&str]| {
            let mut a = args(&["run", "t.wasm", "--in", "/stream/o", "--as", "/proc/s"]);
            a.extend(args(extra));
            a.extend(full().into_iter().skip(2));
            parse(&a, &none)
        };
        // A value is everything after the first =, and may be empty.
        let given = ["--set", "above=80", "--set", "by=/a=b", "--set", "note="];
        let Command::Run { settings, .. } = run(&given).unwrap() else {
            panic!()
        };
        let got: Vec<(&str, &str)> = settings.iter().collect();
        assert_eq!(got, [("above", "80"), ("by", "/a=b"), ("note", "")]);
        let long = format!("a={}", "x".repeat(4097));
        for (bad, said) in [
            (&["--set", "above"][..], "name=value"),
            (&["--set", "Above=1"], "a-z, 0-9"),
            (&["--set", "=1"], "a-z, 0-9"),
            (&["--set", long.as_str()], "at most 4096 bytes"),
            (&["--set", "a=1", "--set", "a=2"], "--set a given twice"),
        ] {
            let why = run(bad).unwrap_err();
            assert!(why.contains(said), "{why}");
        }
        let why = parse(&args(&["run", "t.wasm", "--set"]), &none).unwrap_err();
        assert_eq!(why, "--set needs <name>=<value>");
        // Each is within its bound, and together they are not.
        let value = "x".repeat(4096);
        let many: Vec<String> = (0..9)
            .flat_map(|n| ["--set".to_owned(), format!("s{n}={value}")])
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let why = run(&many).unwrap_err();
        assert!(why.contains("at most 32768 bytes together"), "{why}");
        // It is no flag of the commands beside it.
        let mut a = full();
        a.extend(args(&["--set", "above=80"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn reads_fx_run() {
        let run = |extra: &[&str]| {
            let mut a = args(&["run"]);
            a.extend(args(extra));
            a.extend(full().into_iter().skip(2));
            parse(&a, &none)
        };
        let Command::Run {
            module,
            path,
            inputs,
            settings,
            wait,
            json,
            ..
        } = run(&[
            "stats.wasm",
            "--in",
            "/stream/orders",
            "--as",
            "/proc/stats",
        ])
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (module.as_str(), path.as_str()),
            ("stats.wasm", "/proc/stats")
        );
        assert_eq!(inputs, ["/stream/orders"]);
        assert!(settings.is_empty());
        assert_eq!(wait, Duration::from_secs(WAIT_SECS));
        assert!(!json);
        let Command::Run {
            inputs, wait, json, ..
        } = run(&[
            "--in",
            "/stream/orders",
            "--as",
            "/proc/stats",
            "stats.wasm",
            "--in",
            "/proc/prices",
            "--wait-secs",
            "5",
            "--json",
        ])
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(inputs, ["/stream/orders", "/proc/prices"]);
        assert_eq!(wait, Duration::from_secs(5));
        assert!(json);
        for bad in [
            &["stats.wasm", "--as", "/proc/stats"][..],
            &["stats.wasm", "--in", "/stream/orders"],
            &["--in", "/stream/orders", "--as", "/proc/stats"],
            &["a.wasm", "b.wasm", "--in", "/stream/o", "--as", "/proc/s"],
            &[
                "a.wasm",
                "--in",
                "/stream/o",
                "--as",
                "/proc/s",
                "--as",
                "/proc/t",
            ],
            &[
                "a.wasm",
                "--in",
                "/stream/o",
                "--as",
                "/proc/s",
                "--wait-secs",
                "0",
            ],
            &[
                "a.wasm",
                "--in",
                "/stream/o",
                "--as",
                "/proc/s",
                "--max-inputs",
                "5",
            ],
            &["a.wasm", "--in"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
        // --in and --as are run's alone.
        let mut a = full();
        a.extend(args(&["--in", "/stream/orders"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn ls_takes_one_path_and_the_usual_settings() {
        let ls = |words: &[&str]| {
            let mut a = args(&["ls"]);
            a.extend(args(words));
            a.extend(full().into_iter().skip(2));
            parse(&a, &none)
        };
        let Ok(Command::Ls { path, json, conn }) = ls(&["/svc/", "--json"]) else {
            panic!("ls parses");
        };
        assert_eq!((path.as_str(), json), ("/svc/", true));
        assert_eq!(conn.tenant, "t1");
        assert!(ls(&[]).is_err());
        assert!(ls(&["/a", "/b"]).is_err());
        assert!(ls(&["/a", "--from-start"]).is_err());
        assert!(USAGE.contains("fx ls <path>"));
    }

    fn with(command: &str, words: &[&str]) -> Result<Command, String> {
        let mut a = args(&[command]);
        a.extend(args(words));
        a.extend(full().into_iter().skip(2));
        parse(&a, &none)
    }

    #[test]
    fn bind_takes_a_path_and_a_target_unbind_a_path() {
        let Ok(Command::Bind {
            path,
            target,
            root,
            wait,
            json,
            conn,
        }) = with("bind", &["/svc/orders", "stream:orders"])
        else {
            panic!("bind parses");
        };
        assert_eq!(
            (path.as_str(), target.as_deref(), root, wait, json),
            (
                "/svc/orders",
                Some("stream:orders"),
                false,
                Duration::from_secs(WAIT_SECS),
                false
            )
        );
        assert_eq!(conn.tenant, "t1");
        let Ok(Command::Bind {
            path,
            target,
            root,
            wait,
            json,
            ..
        }) = with(
            "unbind",
            &["/svc/orders", "--root", "--wait-secs", "5", "--json"],
        )
        else {
            panic!("unbind parses");
        };
        assert_eq!(
            (path.as_str(), target, root, wait, json),
            ("/svc/orders", None, true, Duration::from_secs(5), true)
        );
        for bad in [
            &[][..],
            &["/svc/orders"],
            &["/svc/orders", "stream:a", "stream:b"],
            &["/svc/orders", "stream:a", "--wait-secs", "0"],
            &["/svc/orders", "stream:a", "--last", "5"],
            &["/svc/orders", "stream:a", "--in", "/stream/x"],
        ] {
            assert!(with("bind", bad).is_err(), "{bad:?}");
        }
        for bad in [&[][..], &["/a", "/b"], &["/a", "--from-start"]] {
            assert!(with("unbind", bad).is_err(), "{bad:?}");
        }
        // --root is bind's and unbind's alone.
        assert!(with("ls", &["/svc/", "--root"]).is_err());
        assert!(with("run", &["a.wasm", "--root"]).is_err());
        assert!(USAGE.contains("fx bind <path> <target>"));
        assert!(USAGE.contains("fx unbind <path>"));
    }

    #[test]
    fn cat_takes_one_path_and_how_many_records() {
        let Ok(Command::Cat {
            path, last, json, ..
        }) = with("cat", &["/svc/orders"])
        else {
            panic!("cat parses");
        };
        assert_eq!((path.as_str(), last, json), ("/svc/orders", 10, false));
        let Ok(Command::Cat { last, json, .. }) =
            with("cat", &["/proc/stats", "--last", "1000", "--json"])
        else {
            panic!("cat parses");
        };
        assert_eq!((last, json), (1000, true));
        for bad in [
            &[][..],
            &["/a", "/b"],
            &["/a", "--last", "0"],
            &["/a", "--last", "1001"],
            &["/a", "--last"],
            &["/a", "--last", "1", "--last", "2"],
            &["/a", "--root"],
        ] {
            assert!(with("cat", bad).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("fx cat <path>"));
    }
}
