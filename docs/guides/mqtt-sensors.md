# Native MQTT Sensors to Durable Wasm Pipelines

Felix brokers ship a built-in MQTT 3.1.1 / 5.0 listener that writes published
messages straight into durable Felix streams using **topic prefix mounts**.
Combined with NineLives' **Sensor Durable Wasm Suite** and Mission Control's
**Connections** view, IoT gateways, PLCs, and edge sensors publish directly
into replayable, deterministic Wasm pipelines with **zero external bridge**
(no Mosquitto bridge, no Telegraf sidecar, no Kafka Connect).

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
Mission Control Connections · fx why · fx at · fx what-if
```

- [Security model and storage-broker opt-in](#security-model-and-storage-broker-opt-in)
- [1. List streams and mount an MQTT prefix](#1-list-streams-and-mount-an-mqtt-prefix)
- [2. Publish sensor telemetry with `mosquitto_pub`](#2-publish-sensor-telemetry-with-mosquitto_pub)
- [3. Chain Sensor Durable Wasm Suite workloads](#3-chain-sensor-durable-wasm-suite-workloads)
- [4. Wire and inspect pipelines in Mission Control Connections](#4-wire-and-inspect-pipelines-in-mission-control-connections)
- [5. Audit decisions and test threshold changes with `fx why` and `fx what-if`](#5-audit-decisions-and-test-threshold-changes-with-fx-why-and-fx-what-if)
- [6. Unmount and troubleshoot](#6-unmount-and-troubleshoot)

---

## Security model and storage-broker opt-in

By default, NineLives production images keep MQTT ports closed so no unplanned
listener is exposed on the network ([requirement S7](../requirements.md),
[threat T72](../threat-model.md)):

- **Core brokers (`broker` in `images/production/init.toml`) MUST stay
  internal-only.** They run with `FELIX_NODE_ROLE=internal` and expose only
  the internal peer port (`udp/5001`). Never enable `FELIX_MQTT_LISTEN` or
  `FELIX_MQTT_WS_LISTEN` on a core machine: tenant clients and edge devices
  must never talk to a core broker.
- **Storage brokers (`broker-storage`) are the only brokers that serve client
  traffic.** To accept native MQTT connections, opt in on storage brokers only:

| Variable | Value | Purpose |
|---|---|---|
| `FELIX_MQTT_LISTEN` | `0.0.0.0:8883` | Native MQTT 3.1.1 / 5.0 over TLS (TCP) |
| `FELIX_MQTT_WS_LISTEN` | `0.0.0.0:8884` | Optional MQTT over WebSockets / TLS (TCP) |

In a hardened image or packet-filter policy (S7), add `tcp/8883` (and
`tcp/8884` if WebSockets are enabled) **only** to `broker-storage`'s `listen`
list — never to `broker` on core nodes. The MQTT listener reuses the storage
broker's existing TLS certificate (`FELIX_TLS_CERT` / `FELIX_TLS_KEY`) and
client CA (`FELIX_TLS_CLIENT_CA`, S10).

In a local dev cluster or single-broker test setup, pass the same two variables
to the storage broker process so devices on the dev network can connect on
`:8883` / `:8884`.

---

## 1. List streams and mount an MQTT prefix

`fx stream` talks to the Felix Control Plane HTTP API using your control-plane
settings (`FX_CONTROL_PLANE`, `FX_TENANT`, `FX_NAMESPACE`, `FX_TOKEN_FILE`,
`FX_CA_FILE`, and `--cert-file`/`--key-file` when mTLS is required).

First, list the streams in your namespace along with their current MQTT topic
prefix mounts and shard/durability settings:

```sh
fx stream ls
```

```text
STREAM             MOUNT  SHARDS  COPIES  DURABILITY
sensors.raw        -      1       3       durable (Quorum)
wl.excursion.out   -      1       3       durable (Quorum)
```

Use `--json` for machine-readable output:

```sh
fx stream ls --json
```

Next, mount the MQTT topic prefix `sensors/` onto the durable stream
`sensors.raw`:

```sh
fx stream mount sensors.raw sensors/
```

```text
mounted MQTT topic prefix "sensors/" on stream sensors.raw (namespace default)
```

### Prefix validation and overlap rules

`fx stream mount` validates prefixes locally before calling
`PATCH /v1/tenants/<tenant>/namespaces/<namespace>/streams/<stream>`:

- Must be **non-empty** and at most **1024 bytes**.
- Must **not** contain MQTT wildcards (`+` or `#`) — mounts match by literal
  topic prefix.
- Must **not** start with `$` (reserved for broker system topics such as `$SYS/`).
- Must **not** contain control characters (NUL, newline, tab, etc.).
- **Trailing `/` tip:** if you mount `"sensors"` without a trailing `/`, `fx`
  warns that it will also match sibling prefixes such as `"sensors2/temp"`.
  Prefer trailing slashes (`sensors/`, `plant/line-4/`) for clean topic
  subtrees.
- **Overlap protection (HTTP 409):** Felix rejects overlapping topic mounts in
  the same namespace (for example, mounting `sensors/line1/` when `sensors/` is
  already mounted on another stream). `fx stream mount` surfaces the `409`
  conflict clearly and points you to `fx stream ls` to review active mounts.

---

## 2. Publish sensor telemetry with `mosquitto_pub`

Ensure the publishing device or gateway identity holds `stream.publish` on the
mounted stream (for example `stream:<tenant>/<namespace>/sensors.raw`), then
publish directly to a storage broker's MQTT TLS port (`8883`) — no bridge
required.

### MQTT 3.1.1 (TLS with client certificate)

```sh
mosquitto_pub \
  -h storage-1.cluster.internal \
  -p 8883 \
  -V mqttv311 \
  --cafile "$FX_CA_FILE" \
  --cert device-coldroom-2.pem \
  --key device-coldroom-2.key \
  -u device-coldroom-2 \
  -P "$(cat device-coldroom-2.jwt)" \
  -q 1 \
  -t "sensors/coldroom-2/temp" \
  -m '{"device":"coldroom-2","value":-18.4,"unit":"C","ts":"2026-12-25T14:00:00Z"}'
```

### MQTT 5.0

```sh
mosquitto_pub \
  -h storage-1.cluster.internal \
  -p 8883 \
  -V mqttv5 \
  --cafile "$FX_CA_FILE" \
  --cert device-coldroom-2.pem \
  --key device-coldroom-2.key \
  -u device-coldroom-2 \
  -P "$(cat device-coldroom-2.jwt)" \
  -q 1 \
  -t "sensors/coldroom-2/temp" \
  -m '{"device":"coldroom-2","value":-12.1,"unit":"C","ts":"2026-12-25T14:05:00Z"}'
```

Verify records are landing directly in the durable Felix stream:

```sh
fx cat /stream/sensors.raw --last 5
```

Every MQTT publish under `sensors/` is now an immutable, offset-addressed
record on `/stream/sensors.raw` with Quorum durability.

---

## 3. Chain Sensor Durable Wasm Suite workloads

Because every durable Wasm workload writes its output to `/proc/<id>`
(`wl.<id>.out`), you can compose an end-to-end telemetry pipeline simply by
pointing each stage's `--in` at the upstream stage's `/proc/<id>`.

### Full sensor processing pipeline

A typical industrial sensor chain stages raw MQTT payloads through
normalization, quality gating, smoothing, and stateful alerting:

1. **`mqtt-normalize`** — parses raw MQTT envelopes/topics on `/stream/sensors.raw`
   into canonical `{device, value, ts}` sensor records (`/proc/norm`).
2. **`sensor-quality`** — flags out-of-range spikes, NaN/null payloads, and
   stuck-sensor readings (`/proc/quality`).
3. **`smooth-signal`** — applies deterministic rolling/EWMA noise reduction per
   device (`/proc/smooth`).
4. **Parallel downstream monitors** reading `/proc/smooth`:
   - **`rate-of-change`** — detects sudden thermal ramp or pressure drop rates
     (`/proc/roc`).
   - **`heartbeat-watch`** — raises silence/offline alerts when a device misses
     its reporting cadence (`/proc/hb`).
   - **`excursion-budget`** — tracks cumulative HACCP / SLA excursion duration
     and degree-minutes over a rolling compliance window (`/proc/coldchain`).

Start the pipeline with `fx library start` (for library entries) or `fx run`
(for custom/suite `.wasm` components):

```sh
# Stage 1: normalize raw MQTT topic payloads from the mounted stream
fx run ./mqtt-normalize.wasm \
  --in /stream/sensors.raw \
  --as /proc/norm

# Stage 2: drop or tag bad readings
fx run ./sensor-quality.wasm \
  --in /proc/norm \
  --as /proc/quality \
  --set min=-60 --set max=120

# Stage 3: smooth noisy probe jitter
fx run ./smooth-signal.wasm \
  --in /proc/quality \
  --as /proc/smooth \
  --set alpha=0.3

# Stage 4a: rate-of-change detector
fx run ./rate-of-change.wasm \
  --in /proc/smooth \
  --as /proc/roc \
  --set max-delta-per-min=2.0

# Stage 4b: device silence / heartbeat monitor
fx run ./heartbeat-watch.wasm \
  --in /proc/smooth \
  --as /proc/hb \
  --set max-silence=5m

# Stage 4c: HACCP / SLA excursion budget (shipped in the built-in library)
fx library start getfelix/excursion-budget \
  --as coldchain \
  --in in=/proc/smooth \
  --set value=/value \
  --set key=/device \
  --set above=-15 \
  --set window=24h \
  --set budget=30m \
  --set max-degree-minutes=10
```

You can also chain the shipped **Sensors** library entries directly onto
`/stream/sensors.raw` without writing any code:

- `getfelix/calibrate-scale` — linear calibration, unit conversion presets
  (`c-to-f`, `bar-to-psi`, `w-to-kw`), clamping, and rounding.
- `getfelix/counter-totalizer` — monotonic counter rollover handling and
  consumption totals.
- `getfelix/machine-state` — deterministic OEE / equipment state tracking
  (`running`, `idle`, `fault`) from sensor thresholds.
- `getfelix/sensor-correlate` — multi-sensor correlation and drift detection.
- `getfelix/excursion-budget` — rolling-window HACCP / SLA excursion duration
  and degree-minute budgets.

For example, starting a calibration-to-excursion chain from the built-in
library:

```sh
fx library start getfelix/calibrate-scale \
  --as cal-temp \
  --in in=sensors.raw \
  --set preset=none \
  --set offset=-0.3 \
  --set decimals=2

fx library start getfelix/excursion-budget \
  --as coldchain \
  --in in=/proc/cal-temp-calibrate \
  --set above=-15 \
  --set window=24h \
  --set budget=30m
```

---

## 4. Wire and inspect pipelines in Mission Control Connections

In **Mission Control**:

1. Open **Library**, filter by **Sensors**, and start any sensor workload on a
   new or existing stream. The start form highlights the exact
   `fx stream mount <stream> <prefix>/` command so you can attach live MQTT
   devices immediately.
2. Open **Connections** to see records flowing left-to-right from
   `sensors.raw` through each durable Wasm stage.
3. Click **`+`** on any running stage (for example `smooth` or
   `cal-temp-calibrate`) to fan its output out into another library program
   (such as `Excursion budget` or `Machine state`) — Mission Control peeks at
   the newest upstream record so you can pick JSON fields directly.
4. Click any stream-backed stage in **Connections** to check lag, newest
   record fields, provenance links, and the stream's `fx stream mount` hint.

---

## 5. Audit decisions and test threshold changes with `fx why` and `fx what-if`

Because every MQTT reading is stored durably on `/stream/sensors.raw` and
every Wasm stage is deterministic, you can trace any alert back to the exact
MQTT message that triggered it and replay alternative thresholds without
touching production state.

### Trace an alert back to its originating MQTT publish (`fx why`)

```sh
fx why /proc/coldchain-excursion@42
```

`fx why` walks upstream from the excursion breach at offset `42`, through
`smooth` → `quality` → `norm`, all the way back to the raw record offset on
`/stream/sensors.raw` (the exact MQTT publish that crossed the budget).

### Inspect state at a past timestamp (`fx at`)

```sh
fx at 2026-12-25T14:05:00Z /proc/coldchain-excursion inspect
```

### Simulate tighter thresholds on historical MQTT data (`fx what-if`)

Before changing a compliance threshold in production, replay the recorded
input stream with a candidate setting — `fx what-if` is read-only and emits
zero side effects:

```sh
fx what-if /proc/coldchain-excursion \
  --set above=-16 \
  --set budget=15m \
  --from 2026-12-25T00:00:00Z
```

`fx what-if` reports every offset where the stricter `-16 °C` / `15m` budget
would have fired an alert differently from what actually ran.

---

## 6. Unmount and troubleshoot

### Remove an MQTT mount

To stop routing MQTT topics into a stream (the stream and its historical
records remain intact):

```sh
fx stream unmount sensors.raw
```

Verify with `fx stream ls` that `MOUNT` is now `-`.

### Common issues

| Symptom | Cause & fix |
|---|---|
| `mount conflict (409)` from `fx stream mount` | Another stream in the namespace already holds an overlapping prefix (e.g. `sensors/` vs `sensors/line1/`). Run `fx stream ls` to inspect active mounts and pick a disjoint prefix or unmount the conflicting stream first. |
| Prefix rejected locally by `fx stream mount` | Check that the prefix is non-empty, `<= 1024` bytes, does not start with `$`, and contains no `+`, `#`, or control characters. |
| MQTT client cannot connect to `:8883` | Confirm you are connecting to a **storage** broker (not a core broker — core brokers run `FELIX_NODE_ROLE=internal` with MQTT off per T72) and that `FELIX_MQTT_LISTEN=0.0.0.0:8883` and `tcp/8883` are enabled on the storage broker. |
| MQTT `PUBLISH` authorized error / dropped | Grant the device principal `stream.publish` on `stream:<tenant>/<namespace>/<stream>`. |
| Messages land on sibling stream unexpectedly | Mount prefixes match literally: `"sensors"` also matches `"sensors2/temp"`. Always terminate subtree prefixes with `/` (e.g. `"sensors/"`). |
