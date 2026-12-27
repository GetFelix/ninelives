#!/usr/bin/env python3
"""Write NAME.inventory.json: everything the image was made from (docs/components/image.md, "Outputs")."""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import image_common as ic  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", type=pathlib.Path, required=True)
    ap.add_argument("--store", type=pathlib.Path, required=True)
    ap.add_argument("--kernel-dir", type=pathlib.Path, required=True)
    ap.add_argument("--init", type=pathlib.Path, required=True)
    ap.add_argument("--issuer", type=pathlib.Path, help="the issuer variant's nl-issuer, with nl-people beside it")
    ap.add_argument("--join", type=pathlib.Path, required=True, help="the directory with the join's programs")
    ap.add_argument("--variant", choices=ic.VARIANTS, default="production", help="which programs of its own it has")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    args = ap.parse_args()
    stage = json.loads((args.meta / "stage.json").read_text())
    kernel = ic.load_toml(ic.ROOT / "kernel" / "VERSION")
    tools = ic.load_toml(ic.IMAGES / "tools.toml")
    rust = ic.arch_section(tools["rust"], ic.target_arch())
    profile = ic.target_profile()
    programs = ic.variant_programs(args.variant, profile)
    inv = {
        "commit": args.commit,
        "source_date_epoch": args.source_date_epoch,
        "snapshot": stage["snapshot"],
        "packages": stage["installed"],
        "components": stage["components"],
        "kernel": {
            "version": kernel["version"],
            "tarball_sha256": kernel["sha256"],
            "url": kernel["url"],
            "image_sha256": ic.sha256_file(args.kernel_dir / ic.load_toml(ic.target_path())["kernel_file"]),
            "config_sha256": ic.sha256_file(args.kernel_dir / ".config"),
            # The kernel profile it was built with (kernel/profiles/), if any.
            **({"profile": profile["kernel"]} if profile["kernel"] is not None else {}),
        },
        # The deployment profile (images/profiles/); the base image has none.
        **({"profile": profile["profile"]} if profile["profile"] != "base" else {}),
        "init": {"sha256": ic.sha256_file(args.init)},
        **({"issuer": {"sha256": ic.sha256_file(args.issuer)},
            "people": {"sha256": ic.sha256_file(args.issuer.parent / ic.PEOPLE_FILE)}} if args.issuer is not None else {}),
        "join": {name: {"sha256": ic.sha256_file(args.join / name)} for name in ic.JOIN_BINS},
        "network": {name: {"sha256": ic.sha256_file(args.join / name)} for name in ic.NETWORK_BINS},
        # The variant's own programs and the profile's, from the same commit.
        **({"programs": {name: {"sha256": ic.sha256_file(args.join / name), "crate": ic.PROGRAMS[name]}
                         for name in programs}} if programs else {}),
        # NineLives' own programs are built with this toolchain (images/tools.toml, [rust]).
        "toolchain": {"rust": rust["version"], "pinned_by_hash": True,
                      "archives": {c["name"]: c["sha256"] for c in rust["component"]}},
        "mkosi": {"version": tools["mkosi"]["version"], "sha256": tools["mkosi"]["sha256"]},
        "bootstrap_image": tools["bootstrap"]["image"],
    }
    args.output.write_text(json.dumps(inv, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
