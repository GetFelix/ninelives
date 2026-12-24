# Component designs

One document per component, written and reviewed before the component's
code. The required sections are in
[CONTRIBUTING.md](../../CONTRIBUTING.md#component-designs).

| Component | Design | Status |
|---|---|---|
| init (PID 1) | [init.md](init.md) ([#46](https://github.com/GetFelix/ninelives/issues/46)) | Built in [`init/`](../../init/): boot, the drop, the data partition, cgroups, one sandboxed launcher per service, restart and ordered shutdown, with the test image's checks. The image starts no Felix service yet, so [#48](https://github.com/GetFelix/ninelives/issues/48)'s clean-shutdown test waits on [#6](https://github.com/GetFelix/ninelives/issues/6) |
| kernel configuration | [kernel.md](kernel.md) ([#3](https://github.com/GetFelix/ninelives/issues/3)) | In review ([0001](../decisions/0001-linux-kernel.md), [0007](../decisions/0007-kernel-from-upstream-source.md)) |
| Data partition | [data.md](data.md) ([#4](https://github.com/GetFelix/ninelives/issues/4)) | Built: the image build writes its filesystem and the init mounts it before the drop ([#4](https://github.com/GetFelix/ninelives/issues/4)). |
| Packet filter (S7, S18) | [firewall.md](firewall.md) ([#62](https://github.com/GetFelix/ninelives/issues/62)) | Built in the init binary: config, ruleset, loader ([#62](https://github.com/GetFelix/ninelives/issues/62)). |
| Image build | [image.md](image.md) | Built: production, development and test images for x86_64 and aarch64, booted in qemu by CI ([#1](https://github.com/GetFelix/ninelives/issues/1)). Debian source packages and source archives are not kept yet ([#100](https://github.com/GetFelix/ninelives/issues/100)) |
| Trust updater (`nl-trust`) | [trust-updater.md](trust-updater.md) ([#107](https://github.com/GetFelix/ninelives/issues/107)) | Design in review; not built |
| First-boot join and machine credentials | [join.md](join.md) ([#5](https://github.com/GetFelix/ninelives/issues/5), [#63](https://github.com/GetFelix/ninelives/issues/63), [#64](https://github.com/GetFelix/ninelives/issues/64), [#73](https://github.com/GetFelix/ninelives/issues/73)) | Design in review ([0008](../decisions/0008-ca-keys-and-machine-certificates.md), [0009](../decisions/0009-node-tokens-from-felix-exchange.md) proposed); the config partition, the clock rules, the run's steps around the exchange, the exchange's messages, the machine's keys, the checks on the Issued answer, the TLS connection, the order of the exchange, the credential writes and the `nl-join` binary that runs them are built ([join/](https://github.com/GetFelix/ninelives/tree/main/join)); no image runs it yet |
| Renewal helper (`nl-renew`) | [renew.md](renew.md) ([#63](https://github.com/GetFelix/ninelives/issues/63)) | Design in review; not built. The issuer's side is built |
| Replacing a compromised machine | [replace-compromised.md](replace-compromised.md) ([#75](https://github.com/GetFelix/ninelives/issues/75)) | Proposed; not built |
| Machine certificate issuer (`nl-issuer`) | [issuer.md](issuer.md) ([#73](https://github.com/GetFelix/ninelives/issues/73)) | Design in review ([0008](../decisions/0008-ca-keys-and-machine-certificates.md), [0009](../decisions/0009-node-tokens-from-felix-exchange.md)); `nl-issuer` (provisioning, serving joins, renewals, assertions, fetches and Admin) is built in [`issuer/`](../../issuer/) and runs on the issuer image; chrony is not built, so provisioning waits at the clock |
| Security log | [security-log.md](security-log.md) ([#269](https://github.com/GetFelix/ninelives/issues/269)) | Design in review; not built |
| `fx` (M5) | [fx.md](fx.md) ([#12](https://github.com/GetFelix/ninelives/issues/12)) | Design in review ([0011](../decisions/0011-fx-is-a-client.md) proposed); `fx why`, `fx at` and `fx what-if` in [`tools/fx/`](../../tools/fx/); `fx run` in review |
| Name service | [names.md](names.md) ([#11](https://github.com/GetFelix/ninelives/issues/11)) | Design in review; not built |
| Mission control | [mission-control.md](mission-control.md) | Design in review ([0012](../decisions/0012-mission-control-is-a-dioxus-client.md) proposed); first build, on sample data, in [`tools/mission-control/`](../../tools/mission-control/) |
| Attested join for core machines | [attested-join.md](attested-join.md) ([#268](https://github.com/GetFelix/ninelives/issues/268)) | Design in review; not built |
| Machine operations (`nl-ops`) | [nl-ops.md](nl-ops.md) ([#325](https://github.com/GetFelix/ninelives/issues/325)) | Design in review; the request, checks, journal and FIFO write are built in [`ops/`](../../ops/); nothing feeds it requests yet |
| Guest network floor (compute profile) | [guest-network.md](guest-network.md) ([#346](https://github.com/GetFelix/ninelives/issues/346)) | Design accepted; not built |
| VM disks on two machines (`nl-storage-replicated`) | [storage-replicated.md](storage-replicated.md) ([#333](https://github.com/GetFelix/ninelives/issues/333)) | Accepted ([0022](../decisions/0022-vm-disks-on-two-machines.md)); not built, and not offered until measured on real hardware. A throwaway prototype and its results are in [experiments](../experiments/replicated-disks/README.md) |
