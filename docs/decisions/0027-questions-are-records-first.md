# 0027: A question between programs is a record before anything acts on it

**Status:** Accepted, 2026-12-25. It applies [0013](0013-actuation-contract.md) and
felixd's effect rules to calls between programs, into VMs and from the web.
Nothing new in it is built.
**Exception, 2026-12-25:** web software in a VM is passed through after sign-in
without a record per request ([0030](0030-web-software-in-a-vm.md)).

## Context

felixd's workloads talk through streams, and their requests to the outside are
recorded with their answers. Three new paths are coming that could each become
a way around that:

- a workload asks something of a program in a VM, over a serial channel
  ([#508](https://github.com/GetFelix/ninelives/issues/508));
- a browser or another service calls an app through a web gateway;
- a workload calls a web service
  ([felixd #455](https://github.com/GetFelix/felixd/issues/455)).

Each is simplest to build as a direct connection. Then a crash loses the call,
`fx why` stops at the edge of the VM, and replay has to call the outside again
or guess.

## Decision

**A question from one program to another, into a VM, in from the web or out to
it, is a record on the log before anything acts on it, and its answer is a
record before the program that asked sees it. The serial channel, the gateway
and the web service only carry a question that is already recorded, and hold no
state that the log does not have.**

- **Into a VM.** An executor service on the VM's machine reads the recorded
  question, sends it over a virtio serial port, and writes the answer. It is
  fenced as 0013 says.
- **From the web.** The gateway checks who is calling, publishes the call on the
  app's input stream with the caller's identity, and reads the answer from the
  app's output. It can be restarted or run twice.
- **To the web.** The executor service of felixd #455, with the secret left out
  of both records.
- **An answer that may never come is "unknown"**, not a retry hidden from the
  program that asked.
- **Large bytes go beside the log.** The record holds their name, length and
  SHA-256, as for VM images. They are in the image store or the chunk store.
- **A guest gets no other path.** It has no Felix token, no address of the host
  and no way to publish. What it sends is data from an untrusted source.

What this does not cover: traffic between VMs on a network of their own, and
what goes on inside a VM. The log says which VMs were on which network, and
when each was started, stopped and asked something. It does not say what they
told each other.

## Options considered

- **A direct connection, with a record written after.** Faster. Turned down:
  the record is missing exactly when the machine fails, which is when someone
  asks.
- **Give the guest a Felix client and a token.** Turned down: a guest is
  untrusted, and guests have no path to the host or to Felix
  ([#346](https://github.com/GetFelix/ninelives/issues/346)).
- **vsock instead of a serial port.** A better fit for many streams at once.
  Turned down for now: the kernel has it turned off, and one port with framed
  messages is enough for questions.
- **The guest network.** Turned down: the host would need an address on it.

## Consequences

- Every question costs a trip through the log. Within one site that is
  milliseconds. This is wrong for a program that asks a thousand small
  questions to answer one, and such a program belongs inside one VM or one
  workload.
- Questions and answers are kept as long as their stream keeps them, so what
  is personal in them needs a retention rule. An entry can set one.
- The gateway cannot hold a session in memory. Live updates to a browser come
  from a Felix stream through felix-gateway.
- One history covers a workload, a VM and the web call between them, which
  neither Proxmox nor Golem Cloud can show.

## Reopen when

- The measured cost makes a common kind of app impossible.
- Something needs a stream of bytes both ways, such as audio, and not
  questions with answers.
- Felix offers records that are ordered but not kept, for calls nobody will
  ever look up.
