# Component designs

One document per component, written and reviewed before the component's
code. The required sections are in
[CONTRIBUTING.md](../../CONTRIBUTING.md#component-designs).

| Component | Design | Status |
|---|---|---|
| init (PID 1) | [init.md](init.md) ([#46](https://github.com/GetFelix/ninelives/issues/46)) | First slice in [`init/`](../../init/) ([#47](https://github.com/GetFelix/ninelives/issues/47)); services and shutdown next ([#48](https://github.com/GetFelix/ninelives/issues/48)) |
| kernel configuration | [kernel.md](kernel.md) ([#3](https://github.com/GetFelix/ninelives/issues/3)) | In review ([0001](../decisions/0001-linux-kernel.md), [0007](../decisions/0007-kernel-from-upstream-source.md)) |
| Data partition | [data.md](data.md) ([#4](https://github.com/GetFelix/ninelives/issues/4)) | Built: the image build writes its filesystem. The init's mount is part of [#48](https://github.com/GetFelix/ninelives/issues/48). |
| Packet filter (S7, S18) | [firewall.md](firewall.md) ([#62](https://github.com/GetFelix/ninelives/issues/62)) | Built in the init binary: config, ruleset, loader. The firewall service that runs it comes with [#48](https://github.com/GetFelix/ninelives/issues/48). |
| Image build | [image.md](image.md) | Design in review; not built ([#1](https://github.com/GetFelix/ninelives/issues/1)) |
| First-boot join and machine credentials | [join.md](join.md) ([#5](https://github.com/GetFelix/ninelives/issues/5), [#63](https://github.com/GetFelix/ninelives/issues/63), [#64](https://github.com/GetFelix/ninelives/issues/64), [#73](https://github.com/GetFelix/ninelives/issues/73)) | Design in review ([0008](../decisions/0008-ca-keys-and-machine-certificates.md), [0009](../decisions/0009-node-tokens-from-felix-exchange.md) proposed); the config partition, the clock rules, the run's steps around the exchange, the exchange's messages, the machine's keys, the checks on the Issued answer, the TLS connection, the order of the exchange, the credential writes and the `nl-join` binary that runs them are built ([join/](https://github.com/GetFelix/ninelives/tree/main/join)); no image runs it yet |
| `fx` (M4) | [fx.md](fx.md) ([#12](https://github.com/GetFelix/ninelives/issues/12)) | Design in review ([0011](../decisions/0011-fx-is-a-client.md) proposed); first slice, `fx why`, in review |
| Mission control | [mission-control.md](mission-control.md) | Design in review ([0012](../decisions/0012-mission-control-is-a-dioxus-client.md) proposed); first build, on sample data, in review |
