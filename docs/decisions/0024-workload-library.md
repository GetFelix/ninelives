# 0024: The workload library is signed data that the cluster keeps

**Status:** Accepted, 2026-12-25. Nothing in it is built. It rests on
[0014](0014-mission-control-manages-machines.md) (recorded requests, no
authority of a client's own) and [0015](0015-plugins.md) (publishers, trust,
what a plugin is). The design is [workload-library](../workload-library.md),
and the workloads considered for it are in
[workload-library-candidates](../workload-library-candidates.md).

## Context

A cluster that boots today is empty. To run anything, a person has to find or
write a Wasm module, know its inputs and give `fx run` the flags for it, and
VMs will ask for more than that. People who come from Proxmox at home, or run
a small company's servers, expect a list of things to start, each with a form,
a page to watch it on and a way to update it.

The list has to grow without a release of Mission control: a new entry shows
up in sessions that are open. And it must not become a way around what the
system promises: that every change has a recorded requester and a decision,
that what runs is known by its hash, and that code we did not check gets no
more than it was given.

## Decision

**A library entry is one signed manifest that holds data and no code. The
cluster checks it and keeps it as a record, and every client draws the entry
from that record alone. Starting one is an ordinary recorded request, made with
the person's own credentials and decided by admission.**

- **Three kinds.** A *stream* is a Wasm module in felixd. A *system* is a VM
  from a ready disk image. An *app* is one or more container images inside a
  small VM of its own, started by a runner image that we build and sign.
- **Pinned by hash.** A module, a disk image and a container image are named by
  digest, never by a tag. A manifest with an unknown field, a tag or markup is
  refused.
- **It adds no ability.** Anything new on a machine comes from a plugin (0015).
  An entry names the interfaces it needs, and a plugin provides them.
- **Nothing starts or updates by itself.** An update that asks for more than
  the version before waits for a person.
- **On from the start.** Every cluster is offered GetFelix's entries, and an
  operator can turn that off. Offering one runs nothing. A tenant's own entries
  come next, and other publishers after that, since each is one more key that
  can be stolen.
- **A repository of their own** holds the entries, with its own reviewers and
  CI, since they change every week.

## Options considered

- **Compose files.** Most home-server app stores use them, so there are many to take. Turned down as the format: they allow tags, host folders and privileged containers, and say nothing about permissions, health figures or backups. A converter that drafts an entry from one, for a person to finish, keeps the benefit.
- **Helm charts.** Turned down: they are templates that make Kubernetes objects, and we would need Kubernetes as well.
- **Install scripts**, as Proxmox users share. Turned down: code from the internet running as root on a host.
- **Mission control fetches a list from the web.** Simplest. Turned down: people would see different libraries, an offline cluster would have none, and nothing would record what was offered.
- **Wait for native containers in felixd ([felixd #75](https://github.com/GetFelix/felixd/issues/75)).** Less memory per app. Turned down for now: a container shares the host's kernel, NineLives has no namespaces or container runtime today, and VMs are nearly here.
- **Entries in the ninelives repository.** Turned down: entries change every week and need other reviewers and CI than an operating system.

## Consequences

- Two small felixd changes come first: settings in a workload's spec, which
  change only at an input, as a module does, and a workload's own input stream,
  made by admission.
- We take on keeping entries current. Of the 106 outside projects looked at,
  several had urgent security releases in the last two months. A bot opens the
  update and CI decides.
- The library repository needs signing keys, CI with VMs, and an owner.
- An S3 store from the library cannot hold the image it starts from. The first
  store has to live outside the cluster or be loaded by hand.
- An app in a VM of its own costs more memory and a slower start than a
  container on the host. Both have to be measured.
- The threat model needs rows for a bad entry, a stolen publisher key and an
  app that lies about its health, with the first code that reads an index.

## Reopen when

- felixd's native tier ([felixd #75](https://github.com/GetFelix/felixd/issues/75))
  lands with isolation strong enough for other people's containers.
- The app runner's measured cost makes a small home cluster run out of memory.
- Entries need logic that settings and hashes cannot express.
