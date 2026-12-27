#!/usr/bin/env bash
# A small NineLives cluster on this computer, in VMs of the real machine
# images, for development and for trying it out: scripts/dev_cluster.py.
# macOS's own python3 is enough.
exec /usr/bin/env python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/scripts/dev_cluster.py" "$@"
