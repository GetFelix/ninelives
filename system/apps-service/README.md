# nl-apps, the service

What the program [`apps`](../controllers/) can't do itself
([apps.md](../../docs/components/apps.md#what-apps-asks-for),
[0025](../../docs/decisions/0025-apps-are-directories.md)). It asks admission for a step of
an update, and looks at how an app's programs do. felixd's agent on the same machine calls
it, over a Unix socket. It decides nothing and writes nothing on the machine. No `unsafe`.

| Module | What it is |
|---|---|
| `service` | The two effects. Only for `apps` in its own namespace, and only a step is ever asked for |
| `look` | Whether each program runs, and is as healthy as its entry asks. It reads what `fx` reads, with `fx`'s reader: what is wanted in `system`, and what a machine's drivers say of its VMs in the namespace that every machine is a node of (`--machines`, `default`) |
| `config` | What it is started with |

An effect isn't fenced, since admission takes each step of an update once.

## Run it

```sh
nl-apps --socket /run/nl-apps/apps.sock --agent-uid 990
```

felixd's agent is started with both effects on that socket:

```sh
--executor-service ninelives:app/ask@0.1.0=/run/nl-apps/apps.sock
--executor-service ninelives:app/look@0.1.0=/run/nl-apps/apps.sock
```

How to reach Felix is in the environment, as felixd has it. `config::USAGE` lists it.

## Build and test

```sh
cargo test
```

The tests run over a log in memory. It hasn't run against a broker.

**Not yet:** its place in the image, with a user, a certificate and a token of its own that
holds `app.step`; and a felixd release that takes typed requests, which admission's rules
need too.
