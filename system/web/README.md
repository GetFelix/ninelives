# system/web (`nl-web-routes`)

Deterministic web address specifications, `/web/<host>` bindings, route matching,
and certificate state for the NineLives web gateway
([web-gateway.md](../../docs/components/web-gateway.md),
[0030](../../docs/decisions/0030-web-software-in-a-vm.md),
[#548](https://github.com/GetFelix/ninelives/issues/548)).

Shared by `system/admission` (including its `wasm32-unknown-unknown` workload),
`tools/reader`, `tools/fx`, and `system/web-gateway` (`nl-web`).
