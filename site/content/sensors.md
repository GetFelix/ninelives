+++
title = "MQTT & Sensor Pipelines"
description = "Publish MQTT 3.1.1 and 5.0 telemetry straight into durable Felix streams and compose replayable 10-module WebAssembly sensor pipelines with zero external bridge."
template = "page.html"

[extra]
kicker = "Sensors & IoT"
+++

IoT gateways, PLCs, and edge probes speak MQTT, but industrial alerting and compliance pipelines need durable storage, exact failover, and auditability. NineLives connects **native MQTT topic prefix mounts** directly to a **10-module Composable Sensor Durable Wasm Suite** — no Mosquitto bridge, no Telegraf sidecar, and no Kafka Connect.

```text
MQTT 3.1.1 / 5.0 devices (TLS :8883 / WSS :8884)
        │  topic: sensors/coldroom-2/temp
        ▼
Felix storage broker (opt-in FELIX_MQTT_LISTEN)
        │  prefix mount "sensors/" -> stream sensors.raw
        ▼
Durable Felix stream: sensors.raw
        │
        ├──▶ mqtt-normalize ──▶ sensor-quality ──▶ smooth-signal
        │                                               ├──▶ rate-of-change
        │                                               ├──▶ heartbeat-watch
        │                                               └──▶ excursion-budget
        ▼
Mission Control Connections · fx why · fx what-if · fx try
```

## 1. Mount an MQTT topic prefix onto a Felix stream

Production images keep MQTT ports closed by default, and **core brokers always remain internal-only**. On **storage brokers** where you opt in (`FELIX_MQTT_LISTEN=0.0.0.0:8883`, and optionally `FELIX_MQTT_WS_LISTEN=0.0.0.0:8884`), mount a literal topic prefix straight onto any durable stream with `fx stream`:

```sh
fx stream ls
fx stream mount sensors.raw sensors/
```

`fx stream mount` checks the prefix locally (rejecting empty prefixes, wildcards `+` / `#`, `$SYS/`-style system prefixes, and control characters), warns if you omit a trailing `/`, and surfaces HTTP `409` overlap conflicts cleanly. To detach a mount later, run `fx stream unmount sensors.raw`.

> **Upstream runtime note:** Native broker-key MQTT topics align with **`felix v0.9.0-preview.1`** and **`felixd v0.2.0-preview.9`**, staged alongside the `v0.1.0-preview.6` release line.

## 2. Compose the 10-module Sensor Durable Wasm Suite

Every module is a deterministic WebAssembly component in Mission Control's **Library → Sensors & IoT** category. Each reads from a Felix stream or an upstream `/proc/<id>` and writes immutable, offset-addressed records to its own output stream, so pipelines survive machine loss without dropped or duplicate alerts.

| Tier | Module | What it does |
| --- | --- | --- |
| Tier 1 | `getfelix/mqtt-normalize` | Normalizes raw MQTT topics, scalar or nested JSON payloads, and Sparkplug B metrics into flat keyed readings. |
| Tier 1 | `getfelix/heartbeat-watch` | Tracks per-device reporting cadence, flags silent sensors or MQTT LWT offline markers, and clears on recovery. |
| Tier 1 | `getfelix/sensor-quality` | Filters physical range violations, EMI spikes, and stuck probes, routing clean readings forward and faults aside. |
| Tier 1 | `getfelix/smooth-signal` | Denoises per-device readings with EWMA, rolling median, or Hampel outlier filtering while keeping raw provenance. |
| Tier 1 | `getfelix/rate-of-change` | Computes slope per minute and Welford baseline drift sigma per sensor, alerting on rapid ramps or drops. |
| Tier 2 | `getfelix/calibrate-scale` | Applies linear calibration, unit conversion presets (`c-to-f`, `bar-to-psi`, `w-to-kw`), clamping, and rounding. |
| Tier 2 | `getfelix/counter-totalizer` | Crash-proof trapezoidal rate integrator (`kW` to `kWh`, `L/min` to `L`) and rollover-safe monotonic counter totalizer. |
| Tier 2 | `getfelix/excursion-budget` | Tracks cumulative HACCP / SLA excursion duration and degree-minutes across a rolling compliance window. |
| Tier 2 | `getfelix/machine-state` | Debounced equipment state machine (`off`, `idle`, `running`, `faulted`) tracking runtime hours, cycles, and OEE. |
| Tier 2 | `getfelix/sensor-correlate` | Cross-sensor redundant probe divergence and guarded fault detection per device with plain-language explanations. |

Chain stages directly from the CLI with `fx library start`:

```sh
fx library start getfelix/calibrate-scale \
  --as cal-temp \
  --in in=sensors.raw \
  --set preset=none --set offset=-0.3 --set decimals=2

fx library start getfelix/excursion-budget \
  --as coldchain \
  --in in=/proc/cal-temp \
  --set above=-15 --set window=24h --set budget=30m
```

Or wire them visually in Mission Control: open **Workloads & Apps → Library**, filter by **Sensors & IoT**, and fan any stage out from **Connections** by clicking **`+`** on a running program.

## 3. Audit and replay sensor decisions

Because raw MQTT payloads and every intermediate Wasm output stay on the Felix log:

- **`fx why /proc/coldchain@<offset>`** traces any alarm back through smoothing, quality gating, and calibration to the exact raw MQTT reading.
- **`fx what-if /proc/coldchain --set above=-16`** replays historical telemetry under a stricter threshold with zero side effects and diffs every changed alert.
- **`fx try <app>@<version>`** compares an entire multi-stage update call by call before switching live traffic.

## Next steps

- Read the complete operational guide — including `mosquitto_pub` MQTT 3.1.1 / 5.0 examples, TLS/mTLS requirements, and troubleshooting — in [docs/guides/mqtt-sensors.md](https://github.com/GetFelix/ninelives/blob/main/docs/guides/mqtt-sensors.md).
- Start a local cluster on your computer with the [Quick start](/quick-start/).
