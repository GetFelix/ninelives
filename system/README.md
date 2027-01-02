# system

Programs that run on the log: the scheduler and the name service (M5). The `fx` command that people use to work with them is a client, in [`tools/fx/`](../tools/fx/) ([0011](../docs/decisions/0011-fx-is-a-client.md)).

| Program | What it is |
|---|---|
| [`admission/`](admission/) | Admission ([admission.md](../docs/components/admission.md)): felixd's, with a rule for each request about VMs, volumes, networks, machines, library entries, apps and alert rules. Built and replay-tested; not deployed yet |
| [`library/`](library/) | The program that keeps the list of what can be started ([library.md](../docs/components/library.md)): it offers the entries that come with NineLives and those people of the cluster offer. Built and replay-tested; not deployed yet |
| [`names/`](names/) | The name service's program ([names.md](../docs/components/names.md)), slice 1: a felixd workload deciding bind and unbind requests on `sys.names.in` and keeping the tree. Built and replay-tested; not deployed yet |
| [`figures/`](figures/) | Figures of machines and VMs ([figures.md](../docs/components/figures.md)): a machine's report, the history folded from it and the alert rules, as a library |
| [`apps-service/`](apps-service/) | `nl-apps`, the service that asks admission for an update's steps and looks at how an app's programs do ([apps.md](../docs/components/apps.md#what-apps-asks-for)). Built and tested without a cluster; in no image yet |
| [`figures-service/`](figures-service/) | `nl-figures`, the service that writes the report on every machine. Built and tested on any Linux; in the production image, on every machine |
| [`figures-workloads/`](figures-workloads/) | `figures` and `alerts`, the two felixd workloads over those reports: the history that graphs are drawn from, and who is told when a figure is over its limit or a machine is quiet. Built and replay-tested; not deployed yet |
| [`tunnel/`](tunnel/) | Which machines private networks go to ([tunnel.md](../docs/components/tunnel.md)): the list, and `nl-tunnel`, the service that says this machine's key and hands the list to net-bridge. Built and tried on a broker; in the compute image |
| [`links/`](links/) | `nl-links`, the service on the storage machines that signs links to the bucket for images ([vm-images.md](../docs/components/vm-images.md#signed-links-nl-links)). Built and tried on a broker; in the production image, on storage machines |
| [`views/`](views/) | One entry of a workload's view, read from Felix by its key, for `nl-links` and storage-local's driver |
| [`machine-felix/`](machine-felix/) | How a machine's own services reach Felix, for `nl-credentials`, `nl-figures`, `nl-tunnel` and `nl-links` |
| [`controllers/`](controllers/) | The felixd workloads around the cluster's controllers: `ipam`, for networks and addresses ([guest-leases.md](../docs/components/guest-leases.md)), and `tunnel`, for which machines private networks go to. What each decides is in a crate of its own. Built and replay-tested; not deployed yet |
| [`credentials/`](credentials/) | Stored passwords and keys ([credentials.md](../docs/components/credentials.md)): sealing a value, who may set one, the core machines' books and the rules for giving it to a service, as a library |
| [`credentials-service/`](credentials-service/) | `nl-credentials`, the service that does it on each core machine. Built and tried on a broker with three of them; in the production image, on core machines |
| [`web/`](web/) | Web address specs and deterministic `/web/<host>` route state ([web-gateway.md](../docs/components/web-gateway.md)), as a wasm32-safe library shared by admission, reader, `fx` and `nl-web` |
| [`web-gateway/`](web-gateway/) | `nl-web`, the stateless edge web gateway ([web-gateway.md](../docs/components/web-gateway.md)): ACME HTTP-01 & key-local rustls TLS, stateless OIDC cookies & JWKS Bearer JWTs, idempotent Wasm calls, static/live pass-through and unrecorded VM passthrough (ADR 0030) |
