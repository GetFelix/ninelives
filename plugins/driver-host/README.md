# driver-host

The host loop of a NineLives plugin's driver ([#264](https://github.com/GetFelix/ninelives/issues/264)): what runs a plugin's resources on one machine, through felixd-driver, for every plugin that keeps its resources on a machine. vm-qemu's driver ([`vm-driver`](../vm-driver/)) and storage-local's ([`storage-local-driver`](../storage-local-driver/)) both run on it; each says what is its own through `HostPlugin`.

| Item | Does |
|---|---|
| `HostPlugin` | What the loop needs of a plugin beyond felixd-driver's `Plugin`: its name, what the machine has for its resources, the resource keys its list names, what of a resource is on this machine (here, fenced), what is here, and a drain without the claim |
| `run` | Claims the host (`<host>.<plugin>`), opens its action log, says what the machine has, follows `<plugin>.host.<host>` in the controller's view from the newest version acted on (kept in `Config::state`, never followed back), and runs a task per resource listed, or still here and not listed. A resource off the list is acted on only once the list was read again at no lower version and still leaves it off (`Stops`, #478). Every two minutes it says again what the machine has, by which the controller knows that the machine is on, and settles the steps left open on resources that are no longer here |
| `Config`, `placement` | What a driver is started with, below |
| `resource_task` | One resource: claims it, holds the claim and runs felixd-driver's `Resource::run`; tried again when its loop fails; drained without the claim when another host holds it at an epoch or its target fenced this host; waits out a claim an earlier run on this host left |
| `Roster`, `Stops`, `read_floor`, `raise_floor` | The loop's bookkeeping, tested without Felix |
| `felix::Felix` | How a service on the machine reaches Felix: `from_env` reads the environment felixd's own service has (`FELIX_BROKERS`, `FELIX_SERVER_NAME`, `FELIX_AUTH_TENANT`, `FELIX_AUTH_TOKEN_FILE`, `FELIX_CA_FILE`, and the client certificate and key together), and `connect` opens one connection over mutual TLS that reads the token file again each time Felix asks. `felix::Node` is the machine's name and incarnation from `FELIXD_NODE_ID` and `NINELIVES_INCARNATION`, which the join writes for the services that list them in `join_env`. The drivers and `nl-guest-dhcp` start from these |

**What a driver is started with.** Its machine's name and incarnation (from the node certificate); its own Felix token, as `nl/<machine>/<incarnation>/<plugin>`, since the controller takes nothing from another; a name for the run; a directory it keeps; and two namespaces. In `namespace`, the one that the machine's felixd agent is a node of, it holds its claims and writes its action log and observed entries (`felixd init --grant-driver <plugin>` there, and felixd's `driver_host_policies` for each machine's principal). In `control`, which is `system`, it reads the controller's view and output and publishes its events, and may do nothing else ([vm-placement.md](../../docs/components/vm-placement.md#a-machines-drivers)).

**Not yet:** a test against a broker, which felixd's own runtime has for the parts below this loop.

**What a driver is started with.** Its machine's name and incarnation (from the node certificate); its own Felix token, as `nl/<machine>/<incarnation>/<plugin>`, since the controller takes nothing from another; a name for the run; a directory it keeps; and two namespaces. In `namespace`, the one that the machine's felixd agent is a node of, it holds its claims and writes its action log and observed entries (`felixd init --grant-driver <plugin>` there, and felixd's `driver_host_policies` for each machine's principal). In `control`, which is `system`, it reads the controller's view and output and publishes its events, and may do nothing else ([vm-placement.md](../../docs/components/vm-placement.md#a-machines-drivers)).

**Not yet:** a test against a broker, which felixd's own runtime has for the parts below this loop.

```
cargo test
```

The loop's rules with a VM are tested in vm-driver, through its plugin.
