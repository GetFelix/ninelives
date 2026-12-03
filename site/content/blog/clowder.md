+++
title = "A clowder: one NineLives cluster across many sites"
description = "A proposal, nothing built: a NineLives configuration that spans data-center hypervisors, cloud VMs and edge sites, and the three hard parts of making it work."
date = 2026-12-03
slug = "clowder"
aliases = ["/devlog/clowder/"]

[extra]
card = "/img/blog/clowder/1-clowder.svg"

[taxonomies]
tags = ["clowder", "design", "proposal"]
+++

A group of cats is called a clowder. In NineLives it is the name for one cluster that spans very different places: hypervisors in a data center, VMs in a cloud account, and small edge sites at the end of a WAN link. It runs VMs, containers, virtual networks and block storage, and it is driven from the log like everything else in NineLives.

This is a proposal. Nothing here is built, and the three designs it links to are open for argument. The name covers a configuration only. An open-source Kubernetes operator from Red Hat is already called Clowder, so it would be a poor product name anyway.

{{ <figure src="/img/blog/clowder/1-clowder.svg" alt="Three machines in a row, labelled dc hypervisor, cloud vm and edge site, each with a cat on top wearing a collar. The dc and cloud machines share a solid link and a log below them. The edge machine hangs off a dashed, wavy link labelled wan, and its cat's collar is amber, labelled lease held." caption="Every cat wears a collar: the lease that says who looks after it. The edge cat keeps its collar while the WAN link drops." /> }}

## Why it is a configuration and not a new system

A clowder uses the parts NineLives already has, spread across more than one site. The mapping is short:

- **State lives in caches.** Controllers write what should exist (this VM, with this disk, on this network) into a Felix cache. Hosts write what actually exists into another one.
- **Events go on streams.** A VM starting, a disk filling up, a host going quiet: each is a record, in order, kept.
- **Work is handed out with leases.** A host holds a lease on each thing it looks after, and a queue hands out jobs that need doing once. When a host goes away, its leases lapse and someone else can pick the work up.

The scheduler, address management and policy are felixd workloads, so their decisions can be replayed like any other workload's. The hosts carry those decisions out with QEMU/KVM, containerd, OVN, eBPF, WireGuard, and Ceph or LINSTOR.

So a clowder is NineLives with more roles turned on and a few rules about which sites hold what. Three of those rules take real design work.

## Hosts NineLives doesn't boot

A data center already has hypervisors with their own Linux, and a cloud account may insist on the provider's image. On those hosts NineLives can't install its image, its init or its verified boot. Only a felixd agent would run there.

That changes what the cluster can promise. Such a host should never hold Felix data or keys, should be marked so the scheduler can keep sensitive work off it, and should be treated as if its administrators can read every credential on it. It also has to run the same felixd build as everyone else for replayable workloads, which is awkward on a host that upgrades on its own schedule.

The proposal is [decision record 0010](https://github.com/GetFelix/ninelives/blob/main/docs/decisions/0010-felixd-agent-on-foreign-hosts.md): what the agent needs from the host, how it joins with the existing join design, what it gives up, and how the threat model changes.

## Work that can't be replayed

felixd's guarantees rest on replay. A workload's state is a fold over its inputs, so another machine can rebuild it and nothing is written twice. Starting a VM is not like that. Neither is attaching a disk or programming a network port. Doing it twice is not the same as doing it once, and you can't take it back.

The proposal is a second kind of workload, a driver, in [felixd's design](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md). A driver acts at least once, with an idempotency key built from log offsets, so a retry finds its own earlier work. Every lease carries a fencing token that storage and the network check, so a host that lost its lease can't write to a disk someone else now owns. And a host that loses touch with the cluster keeps its VMs running. Silence alone never kills a VM. They are stopped only once a new owner has fenced them off.

## Edge sites over a WAN

An edge site loses its link. Sometimes for seconds, sometimes for an afternoon. Felix today replicates each shard with Raft and expects a majority to answer within a LAN's timings. Leases are judged by one broker's clock. A site cut off from the center can't renew its leases, and the center would hand its work to someone else after a few seconds of silence.

A site needs to keep local authority while the link is down, reconcile when it comes back, and not lose its leases on every hiccup. There are a few ways to get there: a local broker per site that replicates upstream asynchronously, a read-only local copy with a queue of operations, or a lease authority scoped to the site that the center grants for a long time. Each one has its own way to end up with two owners for the same thing. That question belongs in Felix, and [Felix issue #3610](https://github.com/GetFelix/felix/issues/3610) sets out those approaches and their trade-offs.

## What's undecided

Almost everything, which is why these are proposals:

- the minimum kernel and packaging for the agent, and whether it adopts VMs it didn't create;
- whether the fencing token is the lease's cache version, felixd's epoch, or both;
- how much evidence the cluster needs before it moves a VM off a silent host;
- which of the edge approaches Felix should build, and what clock drift between sites it may assume.

If you run hypervisors, a cloud fleet or edge sites and have a view on any of this, [open a discussion](https://github.com/GetFelix/ninelives/discussions).
