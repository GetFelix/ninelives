# Releases

Status: built ([#620](https://github.com/GetFelix/ninelives/issues/620), S12).
Nothing has been released yet. What one waits for is in
[Before the first preview](#before-the-first-preview).

Two kinds of release come out of one path, both as GitHub pre-releases:

| | Preview | Nightly |
|---|---|---|
| For | Trying NineLives; what the website points to | People who want `main` as it is |
| Made by | Pushing a tag `v1.2.3-preview.4` | [`nightly.yml`](../../.github/workflows/nightly.yml), daily, while the repository variable `NL_NIGHTLY` is `on` |
| From | The commit the tag is on | `main`'s newest commit whose CI run passed in the last 36 hours |
| Tag | The version | `nightly-<date>-<commit>`, made with the release |
| Stays | For good, never changed | The newest three |
| Its notes | `docs/releases/<version>.md`, reviewed before the tag | [`docs/releases/nightly.md`](../releases/nightly.md) |

Merging publishes nothing. Neither kind is ever GitHub's "latest".

## What a release holds

`scripts/release.py` has the list (`files`), and `check` refuses a release with
a file missing, changed or extra. `V` is the version.

| File | From |
|---|---|
| `ninelives-V-<variant>-<arch>.raw.xz`: the disk images `production` and `issuer` for x86_64 and aarch64, and `compute` for x86_64 | The CI run |
| `ninelives-V-<variant>-<arch>.spdx.json` | The CI run: each image's SBOM |
| `ninelives-V-records.tar.xz` | The CI run: each image's inventory, file list, origins, root hash and `SHA256SUMS` |
| `ninelives-V.source.tar` | The CI run: [the source archive](image.md#the-source-archive), held again to the commit's pins |
| `ninelives-V-programs.tar.gz` | The CI run: admission and the controllers that `fx cluster init --programs` starts |
| `fx-V-<target>.tar.gz` | The CI run for x86_64 Linux; built here for aarch64 Linux and Apple silicon |
| `mission-control-V-macos-aarch64.dmg`, `mission-control-V-amd64.deb` | Built, installed and started here, by [`mission-control-packages.yml`](../../.github/workflows/mission-control-packages.yml) |
| `ninelives-dev-kit-macos-aarch64.tar.gz`, `ninelives-dev-kit-linux-x86_64.tar.gz` | Made here by [`dev-kit.yml`](../../.github/workflows/dev-kit.yml) from the CI run's images: everything `tools/cluster.sh up --release V` starts a cluster in VMs with. No version in the name, so the command finds it at any tag, without a GitHub account |
| `ninelives-V-licenses.txt` | Made here ([Licences](#licences)) |
| `release.json` | Which commit, which runs, each image's unpacked size and SHA-256, and the runner image of every job that built something |
| `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `provenance.sigstore.json` | Over and about everything above |

An image's root, hash tree and kernel image are inside its `.raw`. They are
published apart once an updater writes them into a slot (M4,
[#8](https://github.com/GetFelix/ninelives/issues/8)).

The files are the bytes that CI tested, not a second build of the same commit.
The run compared each base image with a second build, booted it, formed
clusters from it and lost a machine from one. So an image calls itself
`dev-<commit>`, the name that run gave it, and `release.json` ties it to the
version.

## How one is made

```
release.yml (v* tag)         nightly.yml (main, switched on)     release-dry-run.yml (by hand, PRs)
        \                              |                               /
         plan: the commit, and the CI run on main that passed for it
                                       |
              release-files.yml: collect, build the rest, assemble,
              download it again and check, unpack, start and boot it
                        |                                        \
              release-publish.yml: sign, verify,                  the dry run ends here
              upload a draft, download and check it, make it public
```

1. **`plan`** finds the run. A tag has to be on `main`, on a commit for which a
   CI run on `main` passed and still has its artifacts, which GitHub keeps for
   90 days. A newer push to `main` cancels a run that is still waiting, so not
   every commit has one: the failure names the newest commit that does.
2. **`release-files.yml`** takes that run's artifacts and builds what CI
   doesn't. No job of it can write to the repository or sign.
3. **Four jobs try the result** with only what somebody who downloads it has:
   every hash, every archive read, each image unpacked and compared with the
   file CI built, `fx` started on all three systems, the app's disk image
   opened, the x86_64 machine and issuer images booted, and a cluster formed in
   VMs from the Linux kit.
4. **`sign`** in `release-publish.yml` is the only job with a signing identity.
   It checks that the release is whole, signs `SHA256SUMS` with cosign and
   attests build provenance for every file in it, both keyless: a short-lived
   certificate names the workflow and the tag, and the signature is in the
   public Rekor log. There is no key to keep or lose.
5. **`publish`** verifies both as a stranger would, uploads a draft, downloads
   the draft and checks it all again, and only then makes it public. A draft
   that fails is deleted. A version that is out is never replaced.

What the provenance says: this repository's release workflow, at that tag,
published these bytes. The images were built by the CI run that `release.json`
names, which the certificate does not vouch for. That is weaker than building
in the signing workflow, which [image.md](image.md#how-ci-gets-a-uki-signature)
asks for once an image key exists (M4). On a nightly the certificate names
`main`, and `release.json` the commit.

`scripts/check_workflows.py` holds the path to this shape: a job that can sign
or publish runs on a `v*` tag, or in a scheduled workflow with exactly
`github.ref == 'refs/heads/main' && vars.NL_NIGHTLY == 'on'`, or is only
called by such a job.

A nightly can fail for one reason that isn't its content: GitHub lets no
workflow's token make a tag on a commit that changed a workflow file, unless a
branch or tag already points at it. The draft is deleted, and the next night's
commit goes out.

## Licences

A release passes on other people's programs, so it carries what their licences
ask for:

- **The source** of every GPL, LGPL and AGPL program in the images: the kernel
  with its configs, every Debian source package, and Felix. They are in the
  source archive on the same page, and the scripts that build from them are in
  this repository at the commit its `README` names. Felix is in the images
  unmodified, as its own release.
- **Debian's copyright files** are in those source packages. The images leave
  out `/usr/share/doc`, so the records and the SBOM say each package's
  licences and the archive has the texts.
- **Rust crates** are linked into every program, and most licences ask that
  their text goes along. `scripts/third_party_licenses.py` resolves each
  program's `Cargo.lock`, Felix's and felixd's too, and writes every text once
  with the crates it covers, and fails on a crate that names no licence.
- **Mission control's font**, Inter, is under the SIL Open Font License, which
  is in the same file.

## Trying it without publishing

[`release-dry-run.yml`](../../.github/workflows/release-dry-run.yml) runs
steps 1 to 3 from `main`'s newest green run, by hand (Actions, Release dry
run, Run workflow) and on every pull request that changes this path. Its files
stay on the run as artifacts for a week. Signing and publishing need a tag or
the nightly, so the first nightly is their rehearsal.

## Making a preview

1. Write `docs/releases/<version>.md` and merge it. The release fails without it.
2. Wait for a CI run on `main` that passes, and run the dry run: its `plan`
   job prints the commit to tag.
3. Tag that commit as a maintainer, and push the tag:

   ```sh
   git fetch origin && git tag v0.1.0-preview.1 COMMIT && git push origin v0.1.0-preview.1
   ```

4. The `Release` workflow does the rest. If it fails, nothing is public: fix
   it on `main` and tag the next version.

## Settings

Three settings are the repository's, not a file's. Only a maintainer can make
them.

**Release tags** ([#490](https://github.com/GetFelix/ninelives/issues/490)), before the first
preview. Settings, Rules, Rulesets, New ruleset, **New tag ruleset**, twice,
each with enforcement *Active* and the target *Include by pattern* `v*`:

| Name | Rules to tick | Bypass list |
|---|---|---|
| `Release tags: who makes them` | Restrict creations | Repository admin, *Always allow* |
| `Release tags: never moved` | Restrict updates, Restrict deletions, Block force pushes | Nobody |

They are two because a bypass covers a whole ruleset: in one, whoever may make
a tag could move it too. `.github/rulesets/` gets both once they exist, since
the daily check compares the time of the last change as well.

**Immutable releases.** Settings, General, Releases, **Enable release
immutability**. GitHub then refuses to change a published release's files or
tag, for everyone. The workflow already uploads to a draft first, which this
needs, and deleting old nightlies still works.

**The nightly.** Settings, Secrets and variables, Actions, Variables, New
repository variable: `NL_NIGHTLY`, value `on`. Then Actions, Nightly, Run
workflow for the first one, or wait for the evening. Deleting the variable
turns it off.

## Before the first preview

- A running cluster has to outlive its first certificates, which last 24
  hours: brokers don't load a renewed one without a restart
  ([#63](https://github.com/GetFelix/ninelives/issues/63)).
- The two tag rulesets above.
- aarch64 images that hold Felix and take a host's clock, from a CI run that
  passed after both were merged. Without them no cluster forms on a Mac.
- The steps of the quick start, tried on a Mac with the kit of a dry run.

`nl-ceremony`, which makes a real cluster's keys, isn't written
([issuer.md](issuer.md)). Until it is, the kit's throwaway keys are the only way
to form a cluster from a release, so a preview's clusters are for trying.
