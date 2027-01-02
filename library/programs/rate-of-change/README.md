# rate-of-change

The program of the library entry [Rate of change](../../entries/getfelix/rate-of-change.toml): tracks each sensor's slope per minute (`slope_per_min`) and rolling Welford z-score (`drift_sigma`), emitting enriched records on `out` and plain-English alerts on `alert` when `max-rise`, `max-fall`, or `drift-sigma` is exceeded.
