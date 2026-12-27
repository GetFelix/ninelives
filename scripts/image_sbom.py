#!/usr/bin/env python3
"""Write NAME.spdx.json, the image's SPDX 2.3 SBOM (docs/components/image.md, "Outputs").

  image_sbom.py --inventory NAME.inventory.json --image NAME.raw --name NAME --output NAME.spdx.json

Built only from the inventory and the disk image, so two builds that agree on
those write the same bytes: the creation time is SOURCE_DATE_EPOCH from the
inventory and the namespace is derived from the image's SHA-256. The SBOM lists
what the image holds: the Debian packages it keeps, the components, the kernel
and the init. Packages installed only to build it are in the inventory, not
here.

A package's licenseDeclared is the SPDX form of the License fields of its
Debian copyright file when every one of them has an SPDX identifier below, and
NOASSERTION otherwise. Either way licenseComments gives the Debian names, so
nothing is guessed.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import sys
import urllib.parse

REPO = "https://github.com/GetFelix/ninelives"
CREATOR = "Tool: ninelives-image_sbom"
KERNEL_LICENSE = "GPL-2.0-only WITH Linux-syscall-note"
INIT_LICENSE = "MIT"

# Debian's short names (https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/#license-short-name)
# to SPDX identifiers. A trailing + means "or any later version".
GNU = {"gpl-1": "GPL-1.0", "gpl-2": "GPL-2.0", "gpl-3": "GPL-3.0", "lgpl-2": "LGPL-2.0", "lgpl-2.1": "LGPL-2.1",
       "lgpl-3": "LGPL-3.0", "agpl-3": "AGPL-3.0", "gfdl-1.2": "GFDL-1.2", "gfdl-1.3": "GFDL-1.3"}
PLAIN = {"apache-2.0": "Apache-2.0", "artistic": "Artistic-1.0-Perl", "artistic-2.0": "Artistic-2.0",
         "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause", "bsd-4-clause": "BSD-4-Clause",
         "expat": "MIT", "mit": "MIT", "isc": "ISC", "zlib": "Zlib", "mpl-1.1": "MPL-1.1", "mpl-2.0": "MPL-2.0",
         "cc0-1.0": "CC0-1.0", "x11": "X11", "curl": "curl", "openssl": "OpenSSL", "bsl-1.0": "BSL-1.0",
         "0bsd": "0BSD", "unicode-dfs-2016": "Unicode-DFS-2016"}
OPERATORS = {"or": "OR", "and": "AND"}
SPDX_ID = re.compile(r"[A-Za-z0-9.-]+")


def license_id(name: str) -> str | None:
    """One Debian short name as an SPDX identifier, or None if there is none here."""
    later = name.endswith("+")
    base = name.lower().removesuffix("+")
    gnu = GNU.get(base) or GNU.get(base.removesuffix(".0"))
    if gnu:
        return gnu + ("-or-later" if later else "-only")
    if base in PLAIN and not later:
        return PLAIN[base]
    return None


def spdx_expression(dep5: str) -> str | None:
    """A Debian License expression ("GPL-2+ or Artistic") in SPDX form, or None.

    Only names joined by "or" and "and" are taken; "with" an exception, or a
    name with no SPDX identifier, gives None.
    """
    tokens = dep5.replace(",", " ").split()
    if not tokens or len(tokens) % 2 == 0:
        return None
    out = []
    for i, t in enumerate(tokens):
        if i % 2:
            op = OPERATORS.get(t.lower())
            if op is None:
                return None
            out.append(op)
        else:
            lid = license_id(t)
            if lid is None:
                return None
            out.append(lid)
    return " ".join(out)


def declared(licenses: list[str]) -> str:
    exprs = [spdx_expression(x) for x in licenses]
    if not exprs or None in exprs:
        return "NOASSERTION"
    unique = sorted(set(exprs))
    if len(unique) == 1:
        return unique[0]
    return " AND ".join(f"({e})" if " OR " in e else e for e in unique)


def purl_deb(name: str, version: str, arch: str) -> str:
    return f"pkg:deb/debian/{name}@{urllib.parse.quote(version, safe='')}?arch={arch}"


def spdx_ref(kind: str, name: str) -> str:
    return f"SPDXRef-{kind}-" + "-".join(SPDX_ID.findall(name))


def package(ref: str, name: str, version: str, sha256: str, license_declared: str, **extra) -> dict:
    return {"SPDXID": ref, "name": name, "versionInfo": version, "downloadLocation": extra.pop("download", "NOASSERTION"),
            "filesAnalyzed": False, "checksums": [{"algorithm": "SHA256", "checksumValue": sha256}],
            "licenseConcluded": "NOASSERTION", "licenseDeclared": license_declared, "copyrightText": "NOASSERTION", **extra}


def sbom(inv: dict, name: str, image_sha256: str) -> dict:
    created = datetime.datetime.fromtimestamp(inv["source_date_epoch"], datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    image = package("SPDXRef-Image", name, inv["commit"], image_sha256, "NOASSERTION",
                    download=f"git+{REPO}@{inv['commit']}", primaryPackagePurpose="OPERATING-SYSTEM",
                    comment=f"Built from Debian snapshot {inv['snapshot']}.")
    parts = []
    for p in inv["packages"]:
        if not p["kept"]:
            continue
        lic = p.get("licenses", [])
        parts.append(package(
            spdx_ref("deb", p["name"]), p["name"], p["version"], p["sha256"], declared(lic),
            supplier="Organization: Debian", sourceInfo=f"built from Debian source package {p['source']}",
            licenseComments=("Debian copyright file: " + "; ".join(lic)) if lic else "No machine-readable Debian copyright file.",
            externalRefs=[{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": purl_deb(p["name"], p["version"], p["architecture"])}]))
    for c in inv["components"]:
        parts.append(package(spdx_ref("component", c["name"]), c["name"], c["version"], c["sha256"], c["license"],
                             download=c["source"], comment="Release archive pinned in images/components.toml."))
    k = inv["kernel"]
    parts.append(package("SPDXRef-kernel", "linux", k["version"], k["image_sha256"], KERNEL_LICENSE,
                         download=k["url"], sourceInfo=f"tarball SHA-256 {k['tarball_sha256']}, config SHA-256 {k['config_sha256']}"))
    parts.append(package("SPDXRef-init", "ninelives-init", inv["commit"], inv["init"]["sha256"], INIT_LICENSE,
                         download=f"git+{REPO}@{inv['commit']}"))
    if "issuer" in inv:
        # The issuer image's nl-issuer, built from the same commit (issuer/Cargo.toml).
        parts.append(package("SPDXRef-issuer", "ninelives-issuer", inv["commit"], inv["issuer"]["sha256"], INIT_LICENSE,
                             download=f"git+{REPO}@{inv['commit']}"))
    if "people" in inv:
        # nl-people, the People CA beside the issuer, from the same crate.
        parts.append(package("SPDXRef-people", "nl-people", inv["commit"], inv["people"]["sha256"], INIT_LICENSE,
                             download=f"git+{REPO}@{inv['commit']}", comment="Built from issuer/ (ninelives-issuer)."))
    for name, item in sorted(inv.get("join", {}).items()):
        # The join's programs, built from the same commit (join/Cargo.toml).
        parts.append(package(spdx_ref("join", name), name, inv["commit"], item["sha256"], INIT_LICENSE,
                             download=f"git+{REPO}@{inv['commit']}", comment="Built from join/ (ninelives-join)."))
    for name, item in sorted(inv.get("network", {}).items()):
        # The network service's program, built from the same commit (network/Cargo.toml).
        parts.append(package(spdx_ref("network", name), name, inv["commit"], item["sha256"], INIT_LICENSE,
                             download=f"git+{REPO}@{inv['commit']}", comment="Built from network/ (nl-network)."))
    for name, item in sorted(inv.get("programs", {}).items()):
        # The variant's own programs and the profile's, built from the same commit (image_common.PROGRAMS).
        parts.append(package(spdx_ref("program", name), name, inv["commit"], item["sha256"], INIT_LICENSE,
                             download=f"git+{REPO}@{inv['commit']}", comment=f"Built from {item['crate']}/ ({name})."))
    refs = [x["SPDXID"] for x in parts]
    if len(set(refs)) != len(refs):
        raise SystemExit("two packages have the same SPDX identifier")
    parts.sort(key=lambda x: x["SPDXID"])
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Image"}]
    rels += [{"spdxElementId": "SPDXRef-Image", "relationshipType": "CONTAINS", "relatedSpdxElement": r} for r in sorted(refs)]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": f"{REPO}/spdx/{name}-{image_sha256}",
        "creationInfo": {"created": created, "creators": [CREATOR]},
        "packages": [image] + parts,
        "relationships": rels,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", type=pathlib.Path, required=True)
    ap.add_argument("--image", type=pathlib.Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    args = ap.parse_args()
    inv = json.loads(args.inventory.read_text(encoding="utf-8"))
    h = hashlib.sha256()
    with args.image.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    doc = sbom(inv, args.name, h.hexdigest())
    args.output.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"sbom: {len(doc['packages'])} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
