# heartbeat-watch

The program of the library entry [Heartbeat watch](../../entries/getfelix/heartbeat-watch.toml): tracks each sensor's last-seen timestamp, detects MQTT LWT / Sparkplug `NDEATH` offline markers immediately, and raises `offline` and `recovered` alerts on `out` and `alert` when devices go silent past `timeout`.
