# system

Programs that run on the log: the scheduler and the name service (M5). The `fx` command that people use to work with them is a client, in [`tools/fx/`](../tools/fx/) ([0011](../docs/decisions/0011-fx-is-a-client.md)).

| Program | What it is |
|---|---|
| [`admission/`](admission/) | Admission ([admission.md](../docs/components/admission.md)): felixd's, with a rule for each request about VMs, volumes, networks, machines, library entries, apps and alert rules. Built and replay-tested; not deployed yet |
| [`names/`](names/) | The name service's program ([names.md](../docs/components/names.md)), slice 1: a felixd workload deciding bind and unbind requests on `sys.names.in` and keeping the tree. Built and replay-tested; not deployed yet |
| [`figures/`](figures/) | Figures of machines and VMs ([figures.md](../docs/components/figures.md)): a machine's report, the history folded from it and the alert rules, as a library. The two workloads that run it aren't built yet |
| [`figures-service/`](figures-service/) | `nl-figures`, the service that writes the report on every machine. Built and tested on any Linux; in no image yet |
| [`credentials/`](credentials/) | Stored passwords and keys ([credentials.md](../docs/components/credentials.md)): sealing a value, who may set one, the core machines' books and the rules for giving it to a service, as a library. The service isn't built yet |
