# Your first VM

NineLives is a distributed operating system in the spirit of Plan 9, whose
programs keep their state on the Felix log. VMs, their disks and their
networks are such state: each is a record that a program on the log keeps,
and `fx` asks for a change by publishing a request that admission decides
and a controller carries out.

This guide goes from a cluster that has just been formed to a Debian VM
that runs with a disk of its own, a second volume and a card on a network of
its own, then changes it, stops it, lets someone else make VMs, and deletes
it all.

Every `fx` command in the blocks below is one that the end-to-end test runs
against a real Felix broker and felixd
([`scripts/fx_e2e.py`](../../scripts/fx_e2e.py),
[`tools/fx/tests/cluster.rs`](../../tools/fx/tests/cluster.rs)), in the
order it runs them. `scripts/tests/test_first_vm_guide.py` fails when one
isn't. The test's names begin `e2e-`, this guide's `lab-`; otherwise the
lines are the same. The output shown is from the test's run of 26 December
2026, with the names changed; the test checks what fx prints with `--json`,
not this text, so yours may read a little differently.

> **Not in a release yet.** NineLives has no release: no tag, no published
> machine image ([#620](https://github.com/GetFelix/ninelives/issues/620)),
> no fx binary. Everything here is built from source. The pinned Felix
> (0.8.1) and felixd (0.2.0-preview.6) are released
> ([`images/components.toml`](../../images/components.toml)). Each section
> says what isn't built yet.

- [Where this works today](#where-this-works-today)
- [Before you start](#before-you-start)
- [A network and a volume](#a-network-and-a-volume)
- [A Debian image](#a-debian-image)
- [The VM](#the-vm)
- [Change it](#change-it)
- [Stop and start it](#stop-and-start-it)
- [Let someone else make VMs](#let-someone-else-make-vms)
- [Delete it all](#delete-it-all)
- [Try it on one computer](#try-it-on-one-computer)

## Where this works today

As of 26 December 2026:

| Where | What runs |
|---|---|
| One broker, with drivers that stand in for one machine (the end-to-end test, CI's `fx-cluster` job) | Every command in this guide. No QEMU starts, and the image is a 1 MiB stand-in |
| The real programs as processes on one computer, with QEMU (tried by hand; no script in the repository) | A network, a volume and a Debian VM made with fx alone; the guest booted from its own disk, got its address, took an SSH login and kept a file over a stop and a start |
| A cluster of the real machine images in qemu ([`scripts/vm_cluster_test.py`](../../scripts/vm_cluster_test.py) in CI; the image from a bucket was tried by hand) | An issuer, core, storage and compute machines. fx makes a network, a volume and a Debian VM, which takes an SSH login and keeps a file over a stop and a start; a VM's disk is filled from an image in a bucket; a private network without a VLAN joins VMs on two machines |
| Machines of your own | Not tried. A compute machine needs hardware virtualization (`/dev/kvm`) |

## Before you start

**A cluster.** Forming one is in [formation.md](../components/formation.md):
the issuer, its tokens and the ceremony, then `fx cluster init` once for
`system` with `--programs` and once for `default`. With `--programs DIR`,
fx starts NineLives' admission and its controllers in `system`: `ipam`
(networks and addresses), `vm-placement` (VMs and volumes), `images`,
`tunnel` (which machines carry private networks between them), and
`volume-copies` and `vm-ha`, for volumes with two copies and their VMs. The
first can take ten minutes while a core machine's felixd gets
its new rights; fx waits.

> **Not in a release yet.** No release ships the modules for `--programs`.
> Build `admission.wasm` and one for each controller above as CI's `fx-cluster`
> job does ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)):
> `cargo build --target wasm32-unknown-unknown` in `system/admission` and
> `system/controllers`, then `wasm-tools component new` on each.

**A compute machine** joined to it: a worker, from the compute image, with
a token from `fx issuer make-token worker` ([join.md](../components/join.md)).
Its image runs what a VM needs of its machine: `vm-qemu`, `storage-local`,
`net-bridge`, `guest-dhcp`, and `nl-tunnel` for a private network like the
one below.

A network can also be a VLAN of your own switches, with `--vlan`
([fx.md](../components/fx.md#fx-volume-and-fx-network)). That takes the
`network.vlan` grant and a switch that carries the VLAN between the
machines.

**fx**, built from [`tools/fx/`](../../tools/fx/README.md#building-and-testing)
with `cargo build --locked --release`. fx is a client on your own computer;
nothing of it runs on the machines.

**fx's settings**, as flags or in the environment
([fx.md, Configuration](../components/fx.md#configuration)):

| Variable | |
|---|---|
| `FX_BROKERS` | The brokers, `host:port`, comma separated |
| `FX_SERVER_NAME` | The name on the brokers' certificate |
| `FX_TENANT` | The cluster's tenant |
| `FX_NAMESPACE` | `system`, as the test sets it |
| `FX_TOKEN_FILE` | Your Felix token for the brokers. An operator's comes from `fx cluster token --audience broker` |
| `FX_CA_FILE` | The cluster's CA |
| `FX_CERT_FILE`, `FX_KEY_FILE` | Your client certificate and its key, which `fx cluster token` also gives |

**Grants.** Admission decides each request by the grants of whoever sent
it, on the names in it. The commands below need `network.create`,
`network.attach`, `network.delete`, `volume.create`, `volume.attach`,
`volume.delete`, `vm.create`, `vm.start`, `vm.stop`, `vm.reconfigure` and
`vm.delete` on `lab-.*`, and `image.read` on `lab_.*` (an image's key is
`<namespace>_<name>`). An operator gives them with `fx grant`, one grant at a
time, as in [Let someone else make VMs](#let-someone-else-make-vms); an
operator who will run these commands gives them to themselves first. The
test's operator holds them on its `e2e-` names from the start.

## A network and a volume

```sh
fx network create lab-net --subnet 10.20.0.0/24 --pool 10.20.0.10-10.20.0.99
fx volume create lab-data --size 2GiB
```

The network is answered `written` by `ipam`: a private network, with
addresses for VMs' cards from the pool. The last address of the pool is
the DHCP responder's, so cards get 10.20.0.10 to 10.20.0.98.

The volume is answered `made` by `vm-placement`, on no machine yet: the
first VM that uses it decides which machine holds it.

## A Debian image

The VM's boot disk is filled from an image that the cluster knows by name,
here `lab/debian`. The `images` controller keeps the record of each image
([vm-images.md](../components/vm-images.md)).

To put one there, `fx image upload debian.qcow2 --name lab/debian` turns
a cloud image into a raw one, encrypts it and sends it to the cluster's S3-compatible bucket, by links that a storage machine signs. It needs
`image.upload` on `lab_debian`, and the cluster needs two stored values
first ([vm-images.md](../components/vm-images.md),
[fx.md](../components/fx.md#fx-credential)): the bucket's access key, with
`fx credential set bucket --for bucket=https://...`, and the images' own key,
which nobody sees, with `fx credential make images-key --for cluster=images-key`.
The machine that gets the VM fetches the image from the bucket by itself, on
port 443 and with a public certificate.

The end-to-end test has no bucket: it publishes the image's two requests as
`fx image upload` does, and fills no disk from it.

## The VM

```sh
fx vm create lab-vm --vcpus 2 --memory 1GiB --image lab/debian --disk new:4GiB --disk lab-data --network lab-net
fx vm start lab-vm
```

The create is answered `placed`, with the machine `vm-placement` chose. Its
boot disk is a new 4 GiB volume, `lab-vm-disk0`, filled from `lab/debian`;
its second disk is `lab-data`; its card gets 10.20.0.10 from the pool. The
start is answered `changed`, and the machine starts it.

To log in, give `--user` and `--ssh-key` to `fx vm create` too, which go to
the guest by cloud-init ([fx.md](../components/fx.md#fx-vm)). The test runs
without them, since no guest boots there.

What the cluster now holds:

```sh
fx ls /vm
fx ls /vol
fx ls /net
fx ls /net/lab-net/leases
```

```
lab-vm  wants on; running on e2e-h1 (acted on desired version 14)

lab-data      attached: 2 GiB, of p:dev, in VM lab-vm on e2e-h1, made by decision 7, id v7
lab-vm-disk0  attached: 4 GiB, of p:dev, in VM lab-vm on e2e-h1, made by decision 10, from image lab/debian, id va-d0

lab-net  private, tunnel 4096, 10.20.0.0/24, pool 10.20.0.10 to 10.20.0.98, 1 card, made by wl.admission.out@6

10.20.0.10  card 0 of VM lab-vm, MAC 02:4e:00:00:00:00, asked by wl.vm-placement.out@5 (wl.ipam.out@5)
```

`e2e-h1` is the test's one machine, and `p:dev` its operator.

**A refusal** says who refused and why, and fx exits 1. A VM no machine
has room for:

```sh
fx vm create lab-big --vcpus 1 --memory 64GiB --disk new:1GiB
```

is refused by `vm-placement` as `no_room`. A name you hold no grant on is
refused by admission as `no_grant`, and an image that isn't there by
`vm-placement` as `no_image`.

## Change it

Detach the data volume and attach it again. A VM sees a change to its
disks from its next start.

```sh
fx volume detach lab-data lab-vm
fx volume attach lab-data lab-vm
```

Each is answered `changed`. A volume is in one VM at a time: attaching
`lab-data` to another VM while `lab-vm` has it is refused as `attached`.

To change the VM's description, read it, edit it and send it back with the
`--if` that `fx vm describe` printed. If someone changed the VM in between,
admission refuses it as `changed_since`, so nothing they did is undone
unseen.

```sh
fx vm describe lab-vm > lab-vm.json
fx vm reconfigure lab-vm -f lab-vm.json --if 19
```

```
{"disks": [{"boot": true, "volume": "lab-vm-disk0"}, {"volume": "lab-data"}], "memory_mib": 1024, "nics": [{"network": "lab-net"}], "vcpus": 2}
```

is the description; the test sets `memory_mib` to 2048 before sending it.
`19` is the `--if` its run was given; use the one yours prints. For one
number, there are flags:

```sh
fx vm reconfigure lab-vm --vcpus 3
```

## Stop and start it

```sh
fx vm stop lab-vm --within 30
fx vm start lab-vm
fx vm stop lab-vm --force
fx ls /vm
```

A stop asks the guest to power down, and ends it if it hasn't gone in 30
seconds (two minutes without `--within`, an hour at most). `--force` ends it
at once, as pulling the plug does. The start between them brings it back
with 2 GiB and 3 vCPUs.

```
lab-vm  wants off; stopped on e2e-h1 (acted on desired version 44)
```

## Let someone else make VMs

An operator gives a person grants by their principal, the 64 hex digits
their first sign-in prints ([sign-in.md](../components/sign-in.md)). `fx grant` and `fx revoke` write
the tenant's rules at Felix's control plane, so they take an operator's
control plane token, as
`--control-plane <host:port> --token-file <file> --ca-file <file>`: the
token from `fx cluster token --audience controlplane`. Without `--yes` they
print the rule and send nothing.

```sh
fx grant <principal> vm.create lab-alice-.* --yes <control plane settings>
fx grant list <principal> <control plane settings>
FX_TOKEN_FILE=alice.jwt fx vm create lab-alice-1 --vcpus 1 --memory 512MiB --disk new:1GiB
fx revoke <principal> vm.create lab-alice-.* --yes <control plane settings>
```

> **Not in main yet.** A person's own sign-in through an identity provider
> (`fx login`) is designed and partly built, not usable
> ([sign-in.md](../components/sign-in.md)). The test gets the second
> person's token, `alice.jwt` here, from Felix's development sign-in.

Admission sees a new rule within a few seconds. With it, alice's VM is
`placed`, and the VM is alice's: the decision names alice as who asked, and
the VM's record as its owner. A name outside `lab-alice-.*` is refused as
`no_grant`. The revoke also ends alice's sessions and token at Felix; after
signing in again, alice's next VM is refused as `no_grant`.

## Delete it all

```sh
fx vm delete lab-vm --volumes delete
fx vm delete lab-alice-1 --volumes delete
fx volume delete lab-data
fx network delete lab-net
```

A VM's delete says what becomes of its volumes, with no default: `keep` or
`delete`. It is answered `deleting`, and `deleted` once its machine says the
VM is gone. `delete` takes the volumes made for the VM with it; `lab-data`,
made by itself, is only detached, and goes with its own delete. The network
goes once its lease is released. `fx ls /vol` and `fx ls /net` are then
empty.

## Try it on one computer

The end-to-end test starts Felix's control plane and one broker, felixd
with NineLives' admission, and the three controllers, on 127.0.0.1, and runs
every command above against them:

```sh
python3 -I scripts/fx_e2e.py fetch --out /tmp/fx-e2e/bin
```

then build the modules and run the test as CI's `fx-cluster` job does
([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)). It takes
about 20 seconds to come up and 15 for the steps. `fetch` downloads Felix
and felixd as `images/components.toml` pins them, checked by SHA-256.
