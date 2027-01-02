# sensor-quality

The program of the library entry [Sensor quality](../../entries/getfelix/sensor-quality.toml): validates sensor readings against physical bounds (`min`, `max`), single-step EMI spike limits (`max-step`), and stuck/frozen probe rules (`stuck-count`, `stuck-for`). Clean readings emit on `out` with `"quality": "ok"`; bad readings emit on `quarantine` with `"quality"` and `"reason"` (and optionally tagged on `out` when `pass-bad = "tag"`).
