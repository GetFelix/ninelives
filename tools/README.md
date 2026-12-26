# tools

The [`fx`](fx/) command ([design](../docs/components/fx.md)), the crates it shares with mission control ([`reader`](reader/) and [`start`](start/)), flashing, and the image wrappers: `image.sh` builds the qemu image
(`NL_ARCH=aarch64` for aarch64, on an arm64 host), `boot.sh` boots it in qemu and checks the console, or with `--console` puts the console on your terminal (the development image's shell).
