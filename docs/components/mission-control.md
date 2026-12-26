# Mission control

Decisions: [0012](../decisions/0012-mission-control-is-a-dioxus-client.md)
and [0016](../decisions/0016-mission-control-for-teams.md). Code: [tools/mission-control](../../tools/mission-control/).

## What it does

Mission control shows a NineLives cluster on one screen, in a browser, as a
desktop app or on a phone. Its main pages each answer a question: Overview
(where the cluster stands and what needs you), Programs (is each program keeping
up, with its records, lease history, effects, spec and state), Run (start new
work: an entry of the Library, or a WebAssembly module of your own), Cluster (which machines are up and
what each runs, at any past moment), Capacity (how much room is left and what
happens if a machine is lost), Requests (what was asked for, and admission's
answers), Why (what caused this record, the same walk as `fx why`) and Stats (how
the last hour, day or week went). A program is what felixd calls a workload. The
pages say program; ids, stream names, `fx` commands, record fields and grants keep
felixd's word, and so does this document where it is about them. One
moment is shared by every page: live by default, or a past moment picked on
Cluster's timeline or in Why, with `[` and `]` stepping 30 seconds and `L`
returning to live.

It is built for teams as well as for one person: people sign in with their
company's identity provider, see the tenants and the parts of the cluster
their Felix roles reach, act on many things at once, and export what happened
for an auditor (0016).

### What Proxmox gets right and wrong

Mission control is measured against the Proxmox VE web interface, which most
small clusters run today. What it gets right, and mission control keeps:

- **One tree of everything.** A resource tree on the left, Datacenter at the
  top, then nodes, guests, storage and pools, switchable between a server,
  folder, pool and tag view. Everything is two clicks away and the tree shows
  each object's state as an icon.
- **The object decides the tabs.** Select a node and the content panel shows
  the node's tabs (Summary, Shell, System, Updates, Disks, Task History);
  select a guest and it shows the guest's (Summary, Console, Hardware,
  Snapshots, Backup). The header above them carries the object's actions:
  start, shutdown, migrate, console.
- **A task log that never goes away.** The bottom panel lists running and
  recent tasks from every node, live; double-click one for its log.
- **Search everywhere.** In the header, on the Datacenter and on each node.
- **Permissions on paths.** Roles are named lists of privileges, granted on
  paths (`/vms/100`, `/pool/dev`) that propagate down, to users or groups
  that a realm (PAM, LDAP, AD, OIDC) supplies.

What has aged, and mission control does differently:

- **It looks and reads like 2010.** ExtJS widgets, small grey type, cramped
  forms. The guest page is a wall of settings with the state you care about
  in a corner. Proxmox's own Datacenter Manager has moved to a Rust (Yew) UI.
- **Navigation is two levels of tabs**, one horizontal and one vertical,
  which users on Proxmox's forum call a slot machine. Storage settings are
  hard to find.
- **The phone gets a read-only view**, and the desktop view breaks on a small
  screen.
- **Logs are plain text** with no colour, filter or link from a line to the
  object it is about. A task says who did what, never why.
- **Bulk actions exist only per node** (bulk start, shutdown, migrate), not
  on any selection in a list.
- **No audit of permission changes**, and settings such as saved layouts live
  in one browser.
- **One cluster per window.** Datacenter Manager adds a cross-cluster view,
  `category:value` search and custom views, which mission control borrows.

### Layout

Mission control is an admin console: four fixed regions on the specimen-dark
tokens, at every width from a phone to a wall screen.

- **Top bar.** Cluster and tenant switcher (a tenant switch signs in to that
  tenant), global search with `type:`, `state:`, `tag:` and `tenant:` terms,
  the replay position (LIVE or a past moment), a count of requests waiting on
  you, and the person's name, roles and sign-out.
- **Resource tree** on the left, in the first column of every page, below the
  pages. Datacenter
  (cluster scope, only for people with `cluster:*` grants), then tenants, then
  machines and what runs on each, then the resource types enabled plugins
  declare (VMs under their host, volumes and networks under the cluster). It opens as the tree of
  names, as `fx ls` lists it, and can be grouped, like Proxmox's, by machine,
  by tenant, by tag and by state (needs you, degraded, healthy). Each row shows
  the object's state as a dot and a word, never colour alone. The tree takes
  the height the pages leave and scrolls in it, with the mouse or, once the
  focus is on it, with the arrow keys. It is never lower than four rows: in a
  window too short for that, the whole column scrolls.
- **Pages**, at the top of the same column: Overview first, then five
  groups with a line between them. Each group has a name for a screen reader.

  | Group | Entries |
  |---|---|
  | Programs | Programs, Library, Run |
  | Machines | Machines |
  | Infrastructure | Virtual machines, Volumes, Networks: each resource type an enabled plugin declares, in the group it names. Images join once they have a page |
  | Activity | Activity, Stats |
  | Access | Access |

  Two entries hold three pages each, as one row of tabs above the page's heading:
  Machines, Cluster and Capacity under Machines; Requests, Why and Audit under
  Activity. A tab is a link to a page with an address of its own, so the back
  button, a middle click and a copied address work. The row stays when the page
  has nothing from a cluster yet. The entry stays marked on each of its tabs and
  on the pages opened from them, such as one machine's. `src/nav.rs` holds the
  entries, the tabs and the names the search box knows a page by. `workloads`
  finds Programs, and the address `/workloads` opens it.
- **Object pane.** A header with the object's name, kind, state and the
  actions the person may take on it, then one row of tabs chosen by the kind
  (a machine: Summary, Programs, Drains, Hardware, Requests; a program:
  Summary, Records, Leases, Effects, Spec, Why). One level of tabs, never two, so
  one machine's page does not show the row that Machines is in.
- **Request strip** at the bottom: every request made in the tenant, newest
  first, live, with who asked, what, admission's answer and the time. One
  click opens its Why, and a link opens them all under Activity. It can be collapsed to one line that still counts
  waiting and refused requests. Activity's Requests page lists the same
  requests in full, so it has no strip and uses the whole height.

Lists are dense tables: 32-pixel rows, a sticky header, sortable columns, a
column chooser, a filter box, and a checkbox column. Selecting rows (click,
shift-click, `Ctrl A`) shows a bulk bar with the actions every selected row
allows. On a phone the pages and the tree become a drawer and tables drop to the columns
marked essential, but every action stays available.

### Roles

Six role templates ship as Felix policy lines for a tenant `T` (and, for the
operator tenant, cluster scope). A tenant admin applies one through the Access
page, which shows the lines first; after that it is an ordinary Felix role.

| Template | What it can do | Felix grants (summary) |
|---|---|---|
| Viewer | See every program, record and request in the tenant | `stream.subscribe` and `cache.read` on `T/*/*` |
| Operator | Viewer, plus submit and stop work | Viewer, plus `stream.publish` on the tenant's intake stream |
| Machine operator | Drain, reboot and power machines (0014), in the operator tenant | `node.view:cluster:*`, `cache.write` on felixd's `drains` cache, `stream.publish` on `sys.intake`, and admission's `node.*` grants; never Felix's `node.manage`, which changes broker membership |
| VM operator | Operator, plus create, start, stop, delete and open the console of VMs | Operator, plus admission's `vm.*` grants from `vm-qemu` on `vm:*` |
| Tenant admin | Manage the tenant's roles, assignments and identity providers | `tenant.manage`, `rbac.view`, `rbac.policy.manage`, `rbac.assignment.manage` on `tenant:T` |
| Auditor | Read everything and export the audit, change nothing | Viewer, `rbac.view:tenant:T`; in the operator tenant also `audit.view:cluster:*` |

The exact lines are in `src/access.rs` and tested there. Plugins add grant
names of their own (`vm.create`, `plugin.install`; decision 0015); the
Access page lists each enabled plugin's grants and which roles hold them,
and a tenant admin adds them to a role like any other line. Installing a
plugin never changes a role by itself.

### Size

It is made for a cluster of 500 machines and 5,000 programs, and checked at that
size. A long list draws its first 100 rows. Below them is "Show 100 more" and how
many are shown, such as "100 of 5,000 shown". This holds for All programs,
Machines on a cluster, the programs a machine holds and Overview's "Needs you".
Changing a filter goes back to 100 rows. These lists put what needs a person
first, so it is in the first rows. A program picked from outside the drawn rows
still opens below the table.

The tree shows at most 50 rows under one heading, then a line such as "450 more"
that opens a page with the whole list. Under Machine and Tenant, a heading that
is cut keeps what needs attention.

## What it does not do

- It does not fill every page from a cluster yet. The desktop build shows a
  cluster on Overview, Programs, Machines and each machine's page, Virtual
  machines, Volumes, Networks and a page for each of those, Names,
  Requests, Why, Audit (one of its sources), the resource tree and the request
  strip, starts entries from the Library, runs a module of the person's own from
  Run, stops a program from Programs, makes a volume, a network or a virtual
  machine, starts, stops and restarts a virtual machine, and attaches and detaches a
  volume; every other page says "not available yet" and what it waits for. The web
  build, and the sample opened from the first screen, show a fixed sample
  cluster and say so.
- It never runs on a NineLives machine and is never served by one (S1, S7).
- It does not manage machines in this build. Drain, reboot, power, join
  tokens and revocation are designed in
  [0014](../decisions/0014-mission-control-manages-machines.md). The sample's
  Machines and node pages preview them (the request, who carries it out, the
  grants and admission's answer) and send nothing. On a cluster those two pages
  only read, and say that the operations come later.
- It keeps nothing of its own. Every figure comes from records or the
  metrics a reader is allowed to see, and nothing it shows is cached past the
  page.
- It does not write anything fx cannot, but for a VM's restart, which has no `fx` command yet:
  `fx run`'s spec through intake, a
  stop request for one workload, the requests of `fx volume`, `fx network` and
  `fx vm`, and the machine operations in 0014. In this build the start of a
  library entry, the run of a module of one's own, the stop of one program and
  the forms under "Making and changing them" are wired up.
- It does not delete, grow or reconfigure a virtual machine, a volume or a
  network, undo a change, or open a console. Those are done with
  [`fx`](fx.md).
- It does not invent a look. Colours, type, spacing and radii are the shared
  tokens; the specimen sets the component shapes.
- It has no users, groups, roles, passwords, second factors or sessions of
  its own, and no server. People and groups come from the tenant's identity
  provider, roles are Felix's, and every check is made by Felix, admission
  or the issuer (0016).
- It never shows two tenants' data on one page and never holds two tenants'
  tokens at once.
- It does not enforce permissions. It greys out what a person's grants do
  not allow and says which grant is missing; the request would be refused
  anyway. What an absent plugin would add is not greyed out but not shown
  at all (decision 0015, rule 9).

## Interfaces

**Styles.** `assets/tokens.css` is the GetFelix design language's tokens, v1.2,
which KBL uses too; a change to a shared token goes to both repositories.
`assets/app.css` sets NineLives' `--brand-mark` and the components, using
tokens only. Inter is bundled (`assets/inter-latin.woff2`); JetBrains Mono is
not, and monospace text falls back to `ui-monospace`.

**Shape and motion.** v1.2 takes from Material 3 Expressive what helps in a
dense console, and leaves its very round shapes and bouncy springs.

- Corners are small, and larger only on a larger surface: 2 px where two parts
  of one control meet, 4 px for a tag in a row, 6 px for controls and rows,
  8 px for tiles and menus, 10 px for cards.
- Only what is round is round: a dot, a face, a meter. A button, a field, a
  chip or a tab is never a pill.
- Shape says what a control is doing. Tabs and choices sit together as one
  control in parts; the chosen part takes its full corners and the accent; a
  pressed control tightens at its corners.
- A selected row is filled and bold, with no stripe. Where the system
  forces its own colours and drops fills, what is chosen has an outline.
- A shape that says nothing goes: the circle in a hero card's corner is gone.
- Changes of colour and shape follow Material 3's standard springs, written as
  CSS `linear()` easings, in 140 to 220 ms without a bounce. With reduced
  motion they are instant. A web view without `linear()` gets plain easings.

**Data.** The desktop build reads what `felixd ps` reads, through the same
crate as `fx` ([fx.md](fx.md#interfaces)) and with the person's own Felix token
and client certificate:

| Shown | Read from |
| --- | --- |
| Workloads and their state | the `workloads` and `leases` caches, and the last record of each output stream, by felixd's own rules |
| How far behind a workload is | its last output, latest snapshot or merge log, against the ends of its inputs |
| Machines | the `nodes` and `drains` caches |
| Requests | the last 50 on `sys.intake`, for workloads and for VMs, volumes, networks and the like, and admission's answers on `wl.admission.out`. The copies of rules and revocations that nodes write there are no requests, and are left out |
| Virtual machines | Where each is and what its machine refuses: `vm-placement`'s records on `wl.vm-placement.out`, in the namespace `system`. How it runs: `vm-placement`'s view in the `views` cache there, and the `observed` cache in the namespace the app is connected to |
| Volumes | `vm-placement`'s records of them on the same stream |
| Networks and leases | The address controller's records on `wl.ipam.out`, in `system` |

It looks every two seconds, and every read is bounded, so a look costs the
same however long the streams are. A record is read once: while a stream has
not moved, a look asks only where it ends. After a look that took longer than
two seconds it rests for as long as the look took. Over a link with a 20 ms
round trip, 5,000 programs take under 10 seconds the first time and under 6
after that, and a test holds it to both. What a bound leaves out is shown as "not
known", and so is how far behind a workload is when an input it has read from is
gone, or when a machine has it and it has no output stream. Lease history and
effects are not read yet. Machine figures (CPU, memory, disk, network) need the
machines' reports, which are designed in [figures.md](figures.md) and not
built.

How far behind a workload is can be a range. A workload that writes nothing
for an input, as a filter does, leaves no mark of having read it until its next
snapshot. Until then its lag is shown as "up to 500". It keeps up when it is at
most 10 records behind. When it could be further behind and could also be at the
end, Overview says "May be behind". It counts as behind when more than 10
records are certainly waiting: nothing has run it yet, or its merge log has not
taken them. An input is waiting until the workload has stepped through it, so
for one with several inputs or effects this includes what is merged and not yet
stepped.

**Machines on a cluster.** Machines lists every machine with an entry in
`nodes`, and every machine that stopped reporting (see below). Those that need a
person come first: stopped reporting, then an entry this build cannot read, then
one that takes no work because it cannot read its drain mark, then draining. The
rest follow by name. Each row has its state, the programs whose leases name it
out of how many it takes, its labels and its version. The filter matches names,
states, labels and versions, and is part of the page's address. A machine's name
opens its page.

A machine's page shows what its entry says: version, how many programs it takes
and how many it counts that it holds, which programs it claims, labels, the
effects it performs, record level and determinism ABI, cores and memory, and a
hash that changes when the machine reboots. It says whether the machine is
marked to drain and whether it has read a drain mark. Below are the programs it
holds, each linking to Programs, and the virtual machines last seen on it, each
linking to its page.

What a cluster does not show:

- CPU, memory and disk use, the image version and hardware beyond cores and
  memory are not recorded.
- There is no history of leases.
- An entry carries no time. "Last seen" is when this app last read it, so for
  a machine lost before the app opened there is none.
- Drain, reboot, power off and revoke are not offered, and nothing is written.

The pages use the look the feed already takes, so they add no connection and no
polling. When the list cannot be read, the page says why: being read, out of
date with the time it was read, refused with the grant it needs
(`cache.read` on `nodes` and `drains`), or failed. If the look fails before it
reaches the machines, the page says the programs could not be read. A machine
that is not in the list gets a page that says so.

**Why on a cluster.** Why follows any record back with the walk `fx why` does,
from an address such as `/why?from=/proc/stats@41`. The path is the one `fx why`
takes, and the page shows that command. A workload's last output and each
request link there. The walk reads when the page is opened, on a connection of
its own. It is shorter than `fx why`: 32 records, a claim no more than 8,192
records back, and one minute in all. A walk that stops keeps what it read and
says where it stopped and why. "Publisher is the holder" compares who the
broker recorded for the record and for the claim it was written under. For a
record of felixd's own, such as a claim, there is no such check, so the page
says what the record says of itself and who published it. A
payload is shown as text when it is text, otherwise in hex, up to 2,048 bytes.

**Library.** What can be started, in sections by what it does, with a search
over names, summaries and settings and a tab for each category. The search and
the category are the page's address, as a table's view is. An entry names its
category in its manifest; one this build has no words for is shown by its id.
One whose module no release ships yet says that it can't be started. Each entry
has a page: who publishes it, what it may see, its settings, and
what the page of a run will show. The entries are read by `nl-library`, the
crate that checks them ([library.md](library.md)). They are the ones in
`library/entries/` and come with the app, on the sample and on a cluster alike:
nothing keeps a list in a cluster yet.

**Starting an entry.** Start on an entry's page opens a form
(`/library/<publisher>/<name>/start`): a name, where its records come from (a
stream made with it, or one there is), its settings, and how many machines keep
its streams. What is wrong with a field is said under it. Beside the form the
page says what the cluster still lacks, such as the entry's module, a machine
that can run it, or a free name, and looks again when the form changes and
every ten seconds. Under that is the `fx library start` command that sends the
same. Start sends one request, as the person, and waits up to 30 seconds for
admission's answer. The answer comes even if the person goes to another page
meanwhile. When the answer to the request itself is lost, the page says that it may have
arrived and where to look, and never that nothing was sent.

The checks and the request are `ninelives-start`'s, which `fx library start`
uses too, so both start the same thing or refuse it for the same reason. Starting
an entry never uploads its module: when a cluster lacks one, `fx library start
--module` puts it there.

**Stopping a program.** On a cluster, the program picked on Programs has a Stop
button, unless it is one of the cluster's own or is stopped already. Pressing it
says what happens: the program stops, its streams and records stay, and one
started with `fx run` is started again from where it stopped by the same module,
inputs and settings. One started from the Library cannot be started again yet:
the Library refuses a name that is taken, and `fx run` refuses to drop the label
the Library gave it. It also shows the `fx stop` command that does the same. Confirming
sends one request, as the person: the program's spec with the state `stopped`.
The page then says what became of it, with a link to admission's decision in
Why. Only the program's owner or an operator may stop it. One stop waits for an
answer at a time, the answer is kept when the person goes to another page, and a
request whose answer was lost is never sent again by itself. The request is
`ninelives-start`'s, the one `fx stop` sends.

**A workload's spec on a cluster.** The page lists what the spec says a person
would ask: what it reads, its module and upgrades, its owner, labels, limits and
what it may ask for from outside the log. It is the newest spec, from the
`workloads` cache. The one a past record ran under is in Why.

**A workload's records on a cluster.** Below the picked workload are its last 50
records, and the claims in its last 256: each time a machine took it, with the
machine's own name for itself and who the broker says published it. Both are read when the workload is picked, on a connection of their own. The
page says when the workload has written more since, and reads again when asked.
It says that a workload has written nothing yet only when no machine ever took
it, by the `epochs` cache. A broker that just came up may know no stream of one
that has records, and the page then says that the read failed.

**Paths.** A page writes a record and a workload the way fx takes them:
`/proc/stats@41`, `/sys/intake@12`, `/stream/sensors.temp@7`, and `/proc/stats`
for the workload. The search box takes the same: a record opens in Why, a
workload on Programs, and any other path on Names. It also takes a page's name. Drains and grants have no
path yet.

**Names.** `/names` and the paths under it show the tree of names
([names.md](names.md)): a directory's entries, or what a name is bound to, in
whose view, who bound it and by which request. `/node`, `/vm` and `/proc` are
made from the same records as the machines, virtual machines and workloads
elsewhere. Each page gives the `fx` command that shows the same. The tree is
read as the person the token names, their own view over the root view, through
the same code as `fx ls` (the reader's `names`), and only what changed is read
again. A machine that stopped reporting has no path, as in `fx ls /node`; the
tree counts it as lost and the Machine grouping still lists it. Not built
yet: the tree at a past moment, and binding a name. Without the name service
the page says it is not running and shows the rest.

**Volumes and networks** (`/r/volume`, `/r/network`, and a page for each). Both
are things of their own, with a path and a history, and stay when a VM goes
([volumes-and-networks.md](volumes-and-networks.md)). What a cluster shows of them,
and of its virtual machines (`/r/vm`), is under "Virtual machines, volumes and
networks on a cluster" below, and how to make and change them under "Making and
changing them".

On the sample, a volume's page starts with its state, what that means and the VM it is attached
to. Under that are its size, the room set aside for it and what is used of it, its
machine, the VM it was made for, its owner, its snapshots and its history. Each
snapshot sets the volume's whole size aside again (0033).

| State | What it means |
|---|---|
| attached | One VM has it, and no other can use it |
| free | No VM has it. A VM that is given it runs on its machine |
| not placed | It is on no machine and takes no room until a VM uses it |
| detaching | It was detached, and the VM still has it open |
| machine down | Its only copy is on a machine that does not report |
| deleting | Its machine has not said yet that the file is gone |

A network's page has its kind (private or LAN), its VLAN or tunnel, its range and
how much of it is in use, its gateway and DNS servers, its leases, and which
machines hear each other on its VLAN. A lease is an address, the VM and card that
have it, and the decision that gave it, or why the card got none. When a switch
drops the VLAN the page names the machines and what to do. On a VLAN it says that
a VLAN is not encrypted. A VM's page lists its disks and its network cards, and
each links to the volume or the network, as those link back to the VM.

The sample's volumes and networks are in `src/volumes.rs` and `src/networks.rs`,
with the fields of the records they are read from. The pages are drawn from
what the plugins declare, by `src/pages/resource.rs`.

**Virtual machines, volumes and networks on a cluster.** The lists and the pages come
from the records that `vm-placement` and the address controller keep.
The first look reads each of the two streams from the start, or its last 1,048,576
records; each later look reads what is new. A cluster has these records once its
controllers run, which `fx cluster init --programs` starts
([system/controllers](../../system/controllers/README.md)). Until then the lists are
empty.

What needs a person comes first in each list, and a Problem column says what it is,
in the machine's own words where a machine gave a reason. When older records were
not read, or a name cannot be shown, the page says that something may be missing.

*Volumes.* The list has each volume's state, size, machine, VM and owner. First is one
whose machine cannot do what was asked, then one whose
machine is down, then one whose record this build cannot read. A volume's page
adds what its state means, its image, its file and the decision that made it.

- A volume's machine is down when Machines says that it stopped reporting. If the
  machines cannot be read, or the machine is not among them, the page says that it
  does not know whether the machine is up.
- The decision is on admission's log in `system`. Its link opens Why when the app is
  connected to `system`. In another namespace the same offset is another record, so
  there the page gives the `fx why` command.
- Reading needs `stream.subscribe` on `wl.vm-placement.out` in `system`. Without it
  the page names that grant, and the other pages work as before.

The records do not hold the room a volume uses, its snapshots, the VM it was made
for or its history, so the pages leave these out and say so once. Nor do they
say that a detach is under way: a volume reads as free while the VM it was detached
from may still have it open.

*Virtual machines.* What is known of one comes from two reads, each with a grant of
its own: where it is, who owns it and what its machine refuses
(`stream.subscribe` on `wl.vm-placement.out` in `system`), and what it should be and
what its machine last said of it (`cache.read` on `views` in `system` and on
`observed`). With only one of them the page shows what that one holds, and names the
grant for the other.

| State | What it means |
|---|---|
| running, starting, stopping, stopped | What its machine says. One that is wanted off and still runs is stopping |
| waiting to start | It is wanted on, and its machine has not started it or said anything of it |
| being made | `vm-placement` has placed it, and its disks are not all there yet |
| paused | Its machine's disk is full, or has no room for a copy |
| crashed, fenced | It ended without being asked to, or its machine lost the right to run it |
| machine down | Its disks are on a machine that does not report |

A VM's page has its machine, vCPUs, memory, owner and the decision that made it, its
disks, each linking to its volume, and its network cards with their addresses, or
why a card has none. When what is wanted of a VM changed after it started, the page says that
it takes that at its next start, if not sooner. A disk that `vm-placement` gave it and that is not in its entry yet reads
"not handed over yet".

*Networks.* The list has each network's kind, range, how much of it is in use and its
gateway. A network's page adds its DNS servers, the decision that made it and its
leases: the address, VM, card, MAC and decision of each, or why the card got none.
Reading needs `stream.subscribe` on `wl.ipam.out` in `system`.

The records do not hold what a VM uses of its CPU and memory, its console, whether
the machines hear each other on a network, or any history, so the pages leave these
out and say so once.

**Making and changing them.** On a cluster, each list and the Run page lead to a form that
makes a virtual machine, a volume or a network (`/run/vm`, `/run/volume`, `/run/network`).
A VM's page has Start, or Stop and Restart, and Attach a volume and Detach a volume. A volume's
page has Attach or Detach. On the sample the same forms open, and nothing is sent.

Each form checks what `fx` checks before it connects, in the same words, and puts
each fault at its field. It guesses nothing that `fx` does not: vCPUs, memory and
the disk have to be given. The form shows the `fx` command for the same, and the request
exactly as it will be sent under "The exact request", which is closed until you open it.
`fx` has no command for a restart, so that form says so and has the request open. What only the cluster knows, such as whether a machine
has room, is the cluster's to say.

Pressing the button sends one request to `sys.intake` in `system`, as you. That takes
`stream.publish` there and, from admission, the grant for the thing itself, such as
`vm.create` on `vm:<name>`. The page then waits up to 30 seconds in all for two answers:
admission's, and that of the controller which carries it out, `vm-placement` or the
address controller. Each has a link to Why, or the `fx why` command when the app is not
connected to `system`. A refusal names who refused, the reason and the word for it,
and for a VM that no machine can take, each machine and why. One request waits for its
answers at a time. The answer is kept when you go to another page.

An answer is not yet the thing done. After it the machine makes the disk or starts the
VM, and its page shows what the machine says of it, also when it cannot.

What an attach or a detach is made from is read once, when its form opens, and for each VM
that is picked. Filling in the rest reads nothing. "Read again" reads what is new.

A disk shows as "not handed over yet" under Disks on the VM's page until its machine has it
ready for the VM. A VM that is started before that runs without the disk, so the form that
starts it names the disks that would be left out, and the answer to an attach says to wait.

**Restart** sends one `ninelives:vm/restart@1`, which takes the grants to stop and to start the
VM. Its machine powers the VM down, ends it after two minutes if it does not go, and starts it
again with the changes that were made to it. A VM that is off is started. While a disk of the
VM is not handed over, the VM runs on, and it restarts once the disk is there
([vm-placement.md](vm-placement.md)).

A VM that runs is given a new disk at once where its machine can do that
([volumes-and-networks.md](volumes-and-networks.md#attaching-while-a-vm-runs)), and otherwise
has it from its next start. So when you attach a volume to one that runs, you choose:

- **Attach without a restart.** One request, and the VM runs on.
- **Attach and restart.** Two requests, each sent once: the attach, and then the restart, only
  if `vm-placement` answered that it changed the VM. Nothing stops the VM before that, so
  after an attach that is refused it runs on as it was.

  The restart carries `if`, the attach's request. If somebody else asks for something about the
  VM in between, such as a stop, admission refuses the restart as `changed_since`, so the app
  does not start a VM that a colleague stopped. Start, Stop and Restart by themselves carry no
  `if`, as with `fx`.

  The app waits for no disk: `vm-placement` holds the restart back until the machine has it
  ready. If the machine cannot get it ready, the VM runs on without it, and the machine's
  reason shows at the top of the VM's page and on the volume's. The restart stays asked for.
  It comes once the disk is there, or once you detach the volume.

  If the restart is refused, the volume is attached all the same, and the page says so. If the
  answer to either request does not come, the page says what is not known and where to look
  before asking again.

Detaching leaves what is on the volume. A VM that runs keeps the volume open until it
stops, and no other VM can have it before that. The volume that a VM boots from cannot be
detached.

The forms leave some of what `fx vm create` takes to `fx`: a disk's serial or read-only
flag when a VM is made, and a boot disk other than the first. Attaching and detaching a network
is done with `fx` too.

**Requests** (`/activity`) lists the last 50 requests with admission's answers.

**Run on a cluster** leads to the Library and has a form that does what `fx run`
does with a module of your own. You choose a `.wasm` file, of at most 64 MiB (a
larger one is turned away before it is read), give the program a name (the
file's is suggested), say which streams it reads and how many machines keep what
it writes, and add the module's settings, one `name=value` a line. Under More
are how often it saves its state, the fuel for one record and the memory it may
use, filled with felixd's defaults.

Beside the form, **Can it run?** shows what the check found. The app reads the
module without compiling or running it: that it is a valid component, that it
imports nothing, which workload contract it is on, and whether that contract
takes settings. The rule and its words are felixd's, and a test of fx's holds
the two together. Then the app looks at the cluster: whether admission runs, whether the streams exist, whether
a program of that name already has other settings, inputs or a module, and, for
a module that needs a recent felixd, whether the machines have it. Every reason
is listed at once. The check is repeated when the form changes and every ten
seconds, and Run stays off until it has passed for exactly what is typed.

The app does not compile the module, unlike `fx run`: a desktop app should not
carry a Wasm engine, and the cluster checks the module anyway. So the cluster is
the first to run it. A module has no list of the settings it knows, and one it
does not accept, like anything else only running it would find, shows as a failed
program with the reason. The page says this before you press Run, and an accepted
request does not mean the program runs well.

Under it are the request as it will be sent and the `fx run` command for the
same. `fx run` has no flag for copies or for the fields under More, so when you
change one the page says the command would ask for the default.

Run uploads the module to the `modules` cache under its sha256 and sends one
request to `sys.intake`, both as you, then waits up to 30 seconds for
admission's answer. The answer links to the program and to Why. When the module
was stored and the request was refused or its answer lost, the page says so. When
your token may not write one of the two, it names the grant: `cache.write` on the
`modules` cache, or `stream.publish` on `sys.intake`.

The upload adds no authority. It uses your own grant, the same writes `fx run`
makes, and the module's key is the hash of its bytes: a felixd that reads it
checks the hash, so a wrong value under a key is refused, and storing a module
starts nothing until admission accepts a request that names it. The checks, the
upload and the request are `ninelives-start`'s, which `fx run` calls too.

A machine is lost when its entry in `nodes` goes away, which felixd lets
happen when the machine stops renewing it. It stays listed as lost for an
hour, unless it was drained first. Mission control keeps nothing between
starts, so after a start it finds only the lost machines a lease still names.

The pages read a `Feed` (`src/feed.rs`): the machines, the workloads, the
requests, the names, the virtual machines, the volumes and the networks, each with how much is known of
it: being read, current, out of date, refused or failed. `src/follow.rs` fills it from a cluster. A page that a
cluster does not fill says "not available yet" and what it waits for (`waits`
in `src/pages.rs`). To see this without a
cluster, add `?state=` and one of `ready`, `empty`, `loading`, `stale`,
`refused` or `failed` to a page's address in the web build. It is still the
sample, and still says so.

**Operations.** Creating, starting and stopping a VM, and attaching and detaching a
volume, which is a reconfigure, are sent from a cluster's pages as described above. The others are
designed, previewed on the sample and not sent. Every operation on a machine
or a VM is a request made with the person's own credentials and decided by
the authority that decides it from the command line
([0014](../decisions/0014-mission-control-manages-machines.md) for machines,
[0015](../decisions/0015-plugins.md) for VMs). Mission control holds no
authority of its own. Each one exists first as an `fx` command on the same
path, and each is planned before it is sent, as Run plans a workload: the
exact request, who carries it out, the grant it needs and admission's
answer, quorum check included for machines.

| Operation | Request | Carried out by | Grant | `fx` |
|---|---|---|---|---|
| Drain, drain and return, undrain | `put` or `delete` of the machine's key in felixd's `drains` cache; a return adds the return intent as a node fact (felixd #82) | felixd's agent on the machine | `cache.write` on `drains` | `fx node drain [--return]`, `fx node undrain` |
| Reboot, power off | `ninelives:node/reboot@1` or `poweroff@1` on `sys.intake`: machine, boot id, deadline ([0031](../decisions/0031-one-intake.md)) | Admission, then `nl-ops` on the machine, through the init's request FIFO | admission's `node.reboot` or `node.poweroff` on `node:<id>` | `fx node reboot`, `fx node poweroff` |
| Power on, hard power off, reimage | A `ninelives:node/` request of that kind on `sys.intake` | Admission, then the BMC or hypervisor driver, fenced at its target ([0013](../decisions/0013-actuation-contract.md)) | `node.power` or `node.reimage` on `node:<id>` | `fx node power`, `fx node reimage` |
| Make join token, approve core join | Issuer Admin command 1 or 3 | The issuer | An operator certificate on the list the offline root signed; desktop and mobile builds only | `fx node token`, `fx node approve` |
| Revoke token, revoke node | Issuer Admin command 2 or 4 | The issuer | As above | `fx node revoke` |
| Create a VM | `ninelives:vm/create@1` on `sys.intake`, fields from its schema | Admission, then `vm-placement` picks a machine and writes desired state; `storage-local`, `net-bridge` and `nl-vm-driver` act on it | `vm.create` on `vm:<name>`, the name from the request | `fx vm create` |
| Start, stop, reconfigure, delete a VM | `ninelives:vm/start@1`, `stop@1`, `reconfigure@1` or `delete@1` on `sys.intake` | Admission, then the VM control program folds the request and writes desired state; `nl-vm-driver` on the VM's host acts on that, fenced by the VM's lease. A delete is done once desired state is removed, with no driver up | `vm.start`, `vm.stop`, `vm.reconfigure` or `vm.delete` on `vm:<name>` | `fx vm start`, `stop`, `reconfigure`, `delete` |
| Migrate a VM | `ninelives:vm/migrate@1` | Admission, then the control program writes the new desired state; `nl-vm-driver` on both machines acts on it, and the lease moves once the target runs ([#337](https://github.com/GetFelix/ninelives/issues/337)) | `vm.migrate` on `vm:<name>` | `fx vm migrate` |
| Open a VM's console | None on the log; a session through `nl-vm-console`, recorded when it opens and closes ([#332](https://github.com/GetFelix/ninelives/issues/332)) | `nl-vm-console`, over mutual TLS as the person | `vm.console` on `vm:<name>` | `fx vm console` |

Every row that writes a request also needs `stream.publish` on `sys.intake`
beside the grant in its row; the
Roles table and the session's grants carry both. A driver never acts on a
request itself: it acts only on the desired state that a control program
wrote after admission accepted the request (T84).

The VM rows come from `vm-qemu`'s declarations, not from mission control: a
plugin that is not enabled adds no row, and another plugin's resource types
add their own the same way. The machine rows are fixed by 0014. The node page
([#335](https://github.com/GetFelix/ninelives/issues/335)) and the VM pages
([#334](https://github.com/GetFelix/ninelives/issues/334)) preview them
against the sample; none is sent until the read path
([#274](https://github.com/GetFelix/ninelives/issues/274)), `nl-ops` and the
VM driver ([#264](https://github.com/GetFelix/ninelives/issues/264)) exist.

**Alerts (designed, previewed, not sent).** An alert rule is set by a
request like any other write (`ninelives:alert/set@1` on `sys.intake`,
[figures.md](figures.md#alerts)): subject, figure, limit, for how long, target.
Whether it fires is decided by a workload that folds the machines' reports
and the rules, so a firing traces back with `fx why` and replay checks it.
The notification is an effect (`ninelives:notify/mail@1` or
`ninelives:notify/webhook@1`, 0013), sent at most once per firing under that
workload's lease; a webhook's secret is a credential its executor resolves
and never on the log. Stats shows the sample's rules, whether each would be
firing over the sample's reports, and the record each was written as
([#339](https://github.com/GetFelix/ninelives/issues/339)).

**Sign-in (planned, not built).** OIDC authorization code with PKCE as a
public client, against an issuer the tenant trusts; the IdP's token is
exchanged at the control plane's `/token/exchange` for a Felix token narrowed
with `permissions` to what the pages use. Tokens live in memory in the web
build, and the refresh token in the platform key store on desktop and mobile.
Switching tenants exchanges again (0016). The flow, the device-bound person
certificate it needs for S10 and the Access page's data are designed in
[sign-in.md](sign-in.md).

**Access (planned, not built).** The tenant's roles and assignments from
Felix's RBAC API (`rbac.view`), and changes to them through the same API
(`rbac.policy.manage`, `rbac.assignment.manage`), each shown as the exact
policy lines added and removed before it is sent. In this build the Access
page shows the sample tenant's roles and who reaches what, and its changes
are previews. `src/access.rs` parses `action:object` grants and answers
"may this person do X on Y, and if not, which grant is missing".

**Audit.** One timeline of who asked for what, with a text filter, source
filters, "Refused only", a table of what was read, and two exports: JSON Lines
or CSV, each led by a manifest. The manifest says who exported it and when,
the range read from each source, any records that are missing or were left
out, the sources not read, and a SHA-256 of the records. `src/audit.rs` holds
the merge, the filter and the export.

On a cluster the desktop app reads one source: the requests on `sys.intake`
and admission's answers. It reads them when the page opens and on "Read
again", on a connection of its own, and takes the last 2,048 records there. The
copies of rules and revocations that nodes put there are not listed, unless
admission refused one. Each row links to Why. The exporter's name is the `sub` claim of the token, or "not
known" when the token has none. The manifest tells two things apart:

- **Missing** records were trimmed before the read, so Felix no longer has
  them.
- Records **not read** are older than the 2,048 limit. Felix still has them.

An answer that may lie before the part of admission's output that was read
shows as "not known", never as "waiting".

Not built yet: the control plane's `GET /v1/audit` (cluster scope,
`audit.view:cluster:*`), machine requests and what `nl-ops` did (0014),
`sys.plugins` requests and their answers (0015), and the issuer's Admin log.
The page and every export say these were not read. The sample shows all five.

**Views.** A table's filters, columns, sort and the tree's grouping are kept
in the page's address (`?view=` with the filter terms), so a view is a link.

**The page itself.** Keys that work wherever focus is and the saved export go
through `src/page.rs`. The web build calls the browser's interfaces, because
the content security policy a host sends with it
([`csp.txt`](../../tools/mission-control/csp.txt), 0020) lets no string run as
code. The desktop and mobile builds use a script in the system's web view for
the keys. They write the export themselves, to a new file in the person's
Downloads folder, or in the home directory when there is none, that only the
person may read, and the page says where it is. The web view could not: the
window opens no address but the app's own, and a download has another.

**Builds.** `--features web` (the default), `desktop` or `mobile`, built with
`dx`. Keys: `[` and `]` step the moment, `L` returns to live, `Ctrl K`
focuses the search box.

**Connecting.** The desktop app opens on a form with one field for each
setting `fx` takes, filled from the same `FX_*` variables or from the last
connection that worked. Checking it reads the files, connects, and reads one
key of the `workloads` cache. What is wrong is shown at the setting to look
at, with the client's own message. When a check passes, the settings are kept in
`ninelives/mission-control.env` under the person's configuration directory
(`~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` or `~/.config`
on Linux). The file holds names and paths. What the token and key files hold
is never kept, shown or logged. The app then opens on that cluster, with its
name, tenant and namespace in the top bar. "Connection" there leads back to the
form, which can also open the sample. On Windows the app shows the sample only,
until the reader can check who may read a file there.

## Invariants

- I1. Every page shows that the data is a sample while it is one: the top bar
  carries a "Sample data" chip on every route.
- I2. The web build sends nothing, and links no network client. The desktop
  build connects to the brokers its settings name. It reads, and it writes only
  when the person asks: a request on `sys.intake` that starts an entry of the
  library (Start), one that stops a program (once confirmed), one that makes or
  changes a virtual machine, a volume or a network, and, for a module of the
  person's own (Run), the module to the `modules` cache and one request. The
  requests about VMs, volumes and networks go to `sys.intake` in `system`. Attach and
  restart is the one button that sends more than one request: two at most, the
  restart only after `vm-placement` answered that the attach is done. No request is ever repeated by itself.
  Submit on the sample's Run is disabled, and nothing is sent while the sample
  is open.
- I3. One moment for every page. Picking a moment on Cluster or Why changes
  the moment every other page shows, and the top-bar button returns all of
  them to live.
- I4. Styles use tokens only. The shared tokens in `assets/tokens.css` are the
  same as in KBL's copy, and `assets/app.css` defines no token but `--brand-mark`.
- I5. The sample tells one consistent story: worker-2 stops reporting at
  13:52:02, temp-stats moves to worker-3, exactly one machine holds each
  lease at any moment, and the workload that needs an operator is listed
  first.
- I6. Every control a person's grants do not allow is disabled and names the
  missing grant; no control is enabled that the grants refuse. The answer
  comes from one function, `access::Grants::check`.
- I7. A cluster-scope action is allowed only by a grant over exactly
  `cluster:*`; no wildcard a tenant admin could write reaches it.
- I8. One tenant at a time: switching tenants drops every record and token of
  the previous tenant before the new tenant's are shown.
- I9. An audit export holds only records the person read, in sequence order
  per source, and its manifest names every gap, everything a read limit left
  out and every source not read; a CSV cell never starts with
  `=`, `+`, `-`, `@`, a tab or a carriage return unescaped.
- I10. A bulk action is one request per selected object, each with its own
  admission verdict shown before sending; machine operations in one bulk
  action share a set id.
- I11. A view is fully described by its address: loading the same address
  shows the same filters, columns, sort and grouping.

## Failure modes

- **The read path fails or is slow.** A page shows what it last read with its
  time, says it is out of date and why, and the top bar says NOT LIVE. That
  happens as soon as the list behind a page cannot be read, or when a look
  takes over ten seconds. It
  connects again every five seconds, reading the token file anew, so a broker
  restart or a new token needs no restart of the app. It never shows a sample
  in place of real data.
- **One workload cannot be read.** Its row says "not known" and why, and
  Overview counts it as "Not known" and says its list may be wrong. The other
  rows are not held up, and the top bar stays LIVE.
- **The token may not read something.** The page names what could not be read
  and the grant it needs, and drops what it showed of it. It connects again
  once the token file changes.
- **A record version it does not know** (planned). Shown as raw bytes in hex
  with "no schema for version N", as the sample shows for record 9,407,
  never guessed at.
- **The web view lacks a feature** (desktop on an old WebKitGTK). The pages
  use plain CSS grid and SVG; a missing feature degrades layout, not data.
- **The IdP is down or refuses** (planned). Nobody new can sign in; people
  already signed in keep working until their Felix token expires, then are
  asked to sign in again. Nothing is cached that would let a page work
  signed out.
- **The cluster is newer than the app.** When a machine runs a felixd whose
  records this app was not built to read, Overview says so, with both versions,
  and that a newer app reads them. A record in a form the app does not know is
  shown as not readable, never guessed at, and the rest goes on working. An
  older cluster needs no message: the app reads what every earlier felixd wrote.
- **A token expires mid-action** (planned). The request is refused by Felix,
  the page says so and offers to sign in again; a bulk action stops at the
  first refusal and shows which requests went and which did not.
- **Roles change while someone is signed in.** Felix re-reads RBAC at
  refresh; mission control re-reads the token's permissions after each
  refresh, so a control greys out within one token lifetime. Until then a
  request is refused by Felix, which is the check that counts.
- **Audit records were trimmed before they were read.** The page and the
  export's manifest name the missing range; the export is never presented as
  complete.
- **There are more requests than the Audit page reads.** The page and the
  manifest say older ones exist and were not read, apart from any that were
  trimmed.
- **The Audit page cannot read the requests.** It says why, or names the grant
  the token lacks, and shows no records and no export. A broker that just came
  up may not know the stream yet: that is an error too, never an empty audit.
  "Read again" tries again.
- **The answer to a start is lost, or does not come in 30 seconds.** The page
  says that the request may have arrived, or that it stands and may still be
  accepted, and to look under Activity before trying again. It is never sent again by
  itself. The answer is kept while the app is open, also when the person goes to
  another page or back to the connection settings, and the next start form
  shows it.
- **A module of one's own is refused by the checks.** The page lists why, and
  nothing is written.
- **The token may not write the module, or may not publish the request.** The
  page names the grant. If the module was stored before the request was refused,
  it says that the module is stored and nothing runs from it.
- **The upload of a module fails part way.** The page says that part of it may be
  stored and that no request was sent. Trying again writes the same keys.
- **The answer to a run request is lost, or does not come in 30 seconds.** The
  page says that the module is stored, that it is not known whether anything
  runs, and to look under Activity before trying again. It is never sent again
  by itself. The answer is kept while the app is open.
- **The answer to a stop is lost, or does not come in 30 seconds.** The page
  says that the program may have been asked to stop, or was asked, and to look
  under Activity before trying again. It is never sent again by itself.
- **The answer about a VM, a volume or a network is lost, or does not come in 30
  seconds.** The page says that the request may have been sent, or that it was accepted and
  not answered yet, and where to look before asking again. It is never sent again by itself.
- **`vm-placement` or the address controller does not run.** Admission accepts the request
  and nobody carries it out. The page says who did not answer, and to see whether it runs.
- **An attach with a restart ends after the attach.** The restart was refused, or its answer is
  lost. The volume is attached, and the VM has it from its next start at the latest. The page
  says so, and says to look at the VM's state before asking for a restart again if the first
  may still come. When somebody else asked for something about the VM meanwhile, the page
  claims nothing about its state and says to look.
- **The machine never gets the disk ready.** The VM runs on, with the machine's reason at the
  top of its page. The restart waits.
- **The app is closed during an attach with a restart.** Before the second request is sent,
  the VM runs on and has the volume from its next start at the latest. After it, closing the
  app changes nothing.
- **It panics, or is closed, while a start waits.** The request is one record,
  so it is there or it is not, and nothing is left half done. Requests shows it, and
  admission's answer, when the app is open again. The lints that deny `unwrap`, `expect`,
  indexing and unchecked integer arithmetic keep the known causes out.

## Security

It runs as the person who opened it, on their own computer, with nothing
installed on any machine. The web build has no credentials and makes no
network request except loading its own files. The desktop build
follows [0011](../decisions/0011-fx-is-a-client.md): the person's own token
and client certificate (S10), reads limited by their grants, and its only
writes recorded requests that admission decides. The browser build never
holds a certificate: it shows the sample only
([0020](../decisions/0020-browser-read-path.md)).

Everything it shows from the log is rendered as text, never as markup, so a
record cannot inject a page element. The Why page and the record views show
payloads as escaped text or hex.

The desktop build parses the module a person chooses, to read its imports and
exports. It compiles and runs none of it.

For teams (0016): who a person is comes from the tenant's IdP and what they
may do from Felix's RBAC and admission's grants, so a compromised or buggy
mission control can do no more than the person's own token. The threats it
adds are on the client, in the threat model's section on
[the person's computer](../threat-model.md#the-persons-computer) (T110 to
T120). In short:

- **A malicious script in the page** could press the person's buttons. The
  token stays in the app outside the page, but Dioxus would give the page any
  file it asks for, so the policy has to stop it asking. Defences:
  no third-party script, no record rendered as markup, and a content security
  policy. The browser build's (`csp.txt`) allows only the app's own files. The
  desktop build's (`DESKTOP_POLICY` in `src/main.rs`) names the
  few addresses the app needs, so the page can ask for no other file and
  connect to no other computer; it has to allow inline script, which Dioxus
  starts from. It is not a wall: T111 lists the ways out
  that it leaves, one of which is the connect form.
- **A stolen refresh token.** Mission Control holds none yet. Signing in will
  keep it in the platform key store, never in a file, and it is revoked with
  the person's Felix principal.
- **An IdP that asserts any group** gets only grants made to
  `group:<that issuer>#...`, because Felix prefixes every group with its
  issuer; adding an issuer needs `tenant.manage`.
- **An audit export with formulas** that run when opened in a spreadsheet:
  every CSV cell that starts with a formula character is prefixed with `'`
  and quoted (I9).
- **A name or a reason written by somebody else** shows in the forms, among them the VMs and
  volumes to choose from. It is shown as text with control and direction characters replaced,
  and a name that cannot be shown as it is cannot be chosen.
- **A change made on what is no longer so.** Attaching and detaching send the VM's description
  whole. The request carries `if`, the latest request about the VM when it was made, so
  admission refuses it if somebody asked for something about the VM since.
- **A private key pasted into a form** is refused at its field and is not part of the
  request that is shown. The log keeps every request.
- **A bulk action as a weapon**: twenty drains are twenty requests, each
  admitted on its own and as a set, so a bulk action never does what the
  same person could not do one at a time.

## Test plan

- I1: `scripts/mission_control_pages.py` opens every route of the web build
  in Chrome at 1440, 1024 and 390 px and finds the chip. It also fails a page
  that does not render, logs an error, is wider than the screen or cuts
  content off, and one that breaks a WCAG 2.2 A or AA rule axe-core can
  check. CI keeps the screenshots with each run. The pages are served under
  `csp.txt`, and anything it refuses fails the page; the keys, the timeline
  and the saved export are used under it too. A fault that has to wait is
  listed in the script with its issue.
- The pages' places: unit tests in `src/nav.rs` hold every entry and tab to a page
  and a name the search finds. The same script checks at each width that the right
  tab and entry are marked, and presses each tab: it opens its page, the row does
  not move, the back button returns, and `/workloads` opens Programs.
  At 1440 and 1024 px, and in the open drawer at 390, every entry has to be inside
  the window without scrolling.
- Run a module: unit tests in `tools/start` hold the checks, the refusals and
  the shown request to what is published, against a cluster in memory. In the
  desktop build, tests in `src/running.rs` cover a module that is too large, not
  WebAssembly, on a contract the form can't run, or given settings its contract
  does not take,
  the form becoming the request, and what each refusal leaves behind. Tests in
  `src/run.rs` cover the form, one request at a time and the wording of each
  outcome. The page check opens each state of the form by address
  (`/run?state=run-refused`).
- I2: the buttons are rendered with `disabled`. `mission-control.yml` lists
  the web build's crates and fails if the reader or a network client is among
  them. In the desktop build a unit test reads the app's source: only
  `src/starting.rs`, `src/running.rs` and `src/changing.rs` may name `ninelives-start`, and none
  may name an upload or a publish of its own. That crate's tests hold it to a
  request on `sys.intake` and a module. The reader's own tests hold it to calls
  that read.
- I3: a unit test on the shared moment; manually, `[` on Cluster then Why.
- I4: a CI check compares `assets/tokens.css` with the shared file's hash
  when the shared file has a home in a repository.
- I5: unit tests in `src/data.rs` (worker-2 is the only lost machine, one
  temp-stats holder at each moment, needs-operator first) and in the pages
  (the lose-a-machine simulator, the presets' admission verdicts, the
  heatmap's timeouts).
- Size: `?state=big` on the web build is the sample with 500 machines and 5,000
  programs (`src/feed/big.rs`). The page script opens Overview, Programs and
  Machines with it at 1440 px, presses the tree's groupings and two sidebar
  entries and types into both filters. It fails at more than 4,000 elements,
  5 s to draw a page or 500 ms to answer a press.
- Chart geometry is tested in `src/chart.rs` without a renderer.
- I6, I7: unit tests in `src/access.rs`: each role template allows what its
  table row says and nothing it does not; Felix's wildcard and implication
  cases; `node.view:*` does not reach cluster scope; a missing grant is named.
- I8: a unit test on the session: switching tenants clears the previous
  tenant's state.
- I9: unit tests in `src/audit.rs`: merge order, gap detection with offsets
  from 0, the manifest for a partial read and for sources not read, the hash,
  and CSV escaping of `=`, `+`, `-`, `@`, tab, carriage return, quotes and
  newlines. `src/auditing.rs` tests how a read becomes entries. The reader's
  `requests` tests cover a window smaller than the stream, a trimmed, empty or
  missing stream, and an answer outside what was read.
- I10: unit tests on the bulk plan: one request per row, one set id for
  machine operations, a set refused when together it breaks quorum.
- I11: a round-trip test on the view encoding.
- Volumes and networks: unit tests in `src/volumes.rs` and `src/networks.rs` for
  each state and its sentence, the room set aside, the addresses in use, and the
  machines that don't hear each other. Those in `src/plugins.rs` check that a VM and
  its disks and networks lead to each other, and that every field a page declares
  is filled. `scripts/mission_control_pages.py` opens a volume in each state and
  each kind of network, and fails if a cluster's page shows one of the sample's.
- Virtual machines, volumes and networks on a cluster: tests in `src/vms/read.rs`,
  `src/volumes/read.rs` and `src/networks/read.rs` turn the reader's records into what
  the pages show. Those in `src/vms/tests.rs`, `src/volumes/kept.rs` and
  `src/networks/kept.rs` hold each state and what is said of records that were not
  read, or of the one read that is missing. Tests in `src/pages/resource/` hold the
  order, the counts, a machine that is not known to be up, a disk that is not handed
  over, and where a decision leads. Those in `src/follow/tests.rs` check that one of
  them that cannot be read changes nothing else. The page script opens every list and
  page in every `?state=`.
- Making and changing them: tests in `src/changing/tests.rs` hold each form's request to the
  one `fx` makes of the same input, each fault to its field, and each answer to what is
  told of it, a lost one among them. Those in `src/changes/tests.rs` hold one request at a time,
  and what the page says of an attach with a restart at each way it can end. Those in
  `tools/start` run its two requests against a cluster in memory: each refused, not answered or
  lost, and somebody else's request in between, with nothing sent twice. The page script opens each form and each kind of answer by address
  (`/r/vm/db?state=ask-attach-restart`). Sending from the app to a real cluster with these
  controllers is not tested.
- Machines on a cluster: tests in `src/follow/tests.rs` turn a look into the
  pages' machines (draining, an entry that cannot be read, a lost machine and
  its leases). Tests in `src/pages/machines/found.rs` hold the order, the counts
  and the filter, and in `src/pages/node/found.rs` what a machine's page lists.
  The page script opens both pages in every `?state=`.
- The sample's node page: unit tests in `src/nodeops.rs`. A reboot names the machine,
  its boot, a deadline and the request id; a lost machine cannot be rebooted
  but can be drained; drains are marks in `drains`; an undrain needs a mark;
  the issuer's commands name the node.

## Open questions

- Per-tenant audit reads need a Felix change: until then only an operator can
  read the control-plane audit log.
- Step-up sign-in (asking the IdP for a fresh login before a reimage or a
  revoke) needs Felix to check `auth_time` or `acr` at exchange.
- How the web build is served for a team: a static site anyone can load is
  harmless while it reads nothing, but the hosting choice matters once it
  holds credentials.
