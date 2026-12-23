# nl-ops

Reboots or powers off its own machine on an admitted `sys.nodeops` request ([0014](../docs/decisions/0014-mission-control-manages-machines.md), [nl-ops.md](../docs/components/nl-ops.md)), at most once per boot.

What is here is the part that runs once a record and admission's answer for it are in hand. Reading the log comes with admission's answers for `sys.nodeops` (nl-ops.md, "Open questions"); nothing in an image runs this yet.

| Module | Does |
|---|---|
| `request` | Reads a `ninelives:node/op@1` record, canonical only, at most 1 KiB; `reboot` and `poweroff` are its kinds |
| `check` | This machine, this boot, a deadline neither passed nor more than 900 s ahead, admission's accept of this very request, not already acted on, in that order |
| `journal` | `acted` in the state directory: this boot's request ids, synced before the byte; another boot's journal is emptied on open, a torn last line dropped |
| `fifo` | One byte, `r` or `p`, to the init's request FIFO, opened non-blocking |
| `act` | All of the above for one record, and the line it logs |

```
cargo test
```

The tests make the journal and a FIFO in a temporary directory.
