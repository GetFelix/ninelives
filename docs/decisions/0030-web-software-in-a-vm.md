# 0030: Web software in a VM is passed through after sign-in, and its requests are not recorded

**Status:** Accepted, 2026-12-25. An exception to
[0027](0027-questions-are-records-first.md) for one kind of program; the rest of
0027 stands. Part of the [web gateway](../components/web-gateway.md)
([#548](https://github.com/GetFelix/ninelives/issues/548)). Nothing in it is built.

## Context

0027 makes every question from the web a record before anything acts on it. That
fits a program written for NineLives, whose page asks small questions and gets
answers.

Most of what people want to run first is a finished web site in a container:
Nextcloud, Vaultwarden, Gitea, Grafana. [0028](0028-small-vms-before-the-native-tier.md)
runs it in a small VM. Its browser side loads hundreds of files, uploads
gigabytes, downloads for minutes and holds WebSockets open. As calls that is
slow, fills the log with bytes nobody will read, and for WebSockets isn't possible
at all. Its cookies and passwords would be in the records.

Without an exception such a VM has only an address on its network, as on Proxmox.
Then each program has its own sign-in open to whoever reaches it, and its
certificate is the person's problem. That is the part people most want taken off
their hands.

## Decision

**An address may name a VM's port instead of a program that takes calls. The
gateway checks who is there, as for any address, and then passes the connection
through. The log has the address, who may use it, who signed in and when, and
counts. It does not have the requests or the answers. Only a VM can be reached
this way, the address says so wherever it is shown, and a workload never is.**

What the log has:

- the request that opened the address, who made it and which VM and port it
  names;
- each session: who, which address, from when until when;
- per address and minute: requests, bytes each way, errors, and how long answers
  took. Never per person, a path or a client address.

What it doesn't have, and what that costs:

- **No trace.** `fx why` and Mission Control can say that a person had a session
  with the program at 14:05. They can't say what the person did there. If a file
  is gone from Nextcloud, only Nextcloud's own log can say who deleted it.
- **No replay.** What happened inside can't be run again or tried against a new
  version. An update of such a program is tested on a copy of its volume.
- **No second try.** If the VM or the gateway stops in the middle of a request,
  the browser gets an error and nobody knows how far it got. A call would be
  answered later, or answered `unknown`.
- **State that isn't on the log.** It is on the VM's volume, as for any VM. Its
  history is its backups.

A question that another program asks the same VM over its channel is still a
record first, as 0027 says.

## Options considered

- **Record every request all the same.** Turned down for the reasons above. It
  would also put people's files and passwords on a stream.
- **Record the head of each request and not its body.** It looks like a trace and
  isn't one: without the bodies nothing can be replayed or explained, and paths
  and queries hold private things.
- **Leave these VMs outside the gateway.** Keeps 0027 whole. Turned down: people
  would still run them, with less protection and as little on the log.
- **Let workloads be reached this way too.** It would be the easy way to build a
  page for a workload, and soon every app would skip the log. Turned down: it is
  what 0027 is for.

## Consequences

- NineLives has two kinds of app on the web, and people have to be able to tell
  them apart. The page that opens an address, the app's page and `/web/<host>`
  all say "requests are not recorded" for one of this kind.
- The gateway passes HTTP on, so there are two parsers that can read one request
  differently. It writes each request anew from what it understood, and refuses
  what is unclear.
- The gateway reaches into guest networks from the edge machine's outer network
  card. A person who takes over an edge machine can reach the ports that open
  addresses name, and see what goes by, passwords included.
- Between the edge machine and the VM the bytes are plain HTTP on the guest
  network, unless the program itself speaks TLS.
- The program keeps its own sign-in, since it can't yet be told who the gateway
  let in. People may sign in twice.

## Reopen when

- A common program of this kind can say on its channel what it did, so that part
  of the trace could be on the log.
- Someone needs to prove who did what inside such a program and its own log won't
  do.
- Measurements show that recording these requests costs little.
