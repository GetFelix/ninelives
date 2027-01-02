# Cloud images

NineLives builds reproducible GPT raw disk images (`.raw`) that boot directly
from a Unified Kernel Image (UKI) over UEFI with dm-verity and no initrd
([image design](../components/image.md)).
[`scripts/build_cloud_image.py`](../../scripts/build_cloud_image.py) packages a
built `.raw` image into deterministic, provider-ready artifacts and import
descriptors for AWS EC2, Google Compute Engine, Microsoft Azure, and
Hetzner/DigitalOcean/KVM hosts—using only Python 3.12's standard library.

- [Security boundary and provisioning model](#security-boundary-and-provisioning-model)
- [Packaging and verifying SHA-256 checksums](#packaging-and-verifying-sha-256-checksums)
- [AWS EC2](#aws-ec2)
- [Google Compute Engine (GCP)](#google-compute-engine-gcp)
- [Microsoft Azure](#microsoft-azure)
- [Hetzner Cloud, DigitalOcean, and generic KVM](#hetzner-cloud-digitalocean-and-generic-kvm)
- [Serial console, UEFI, and vTPM 2.0 notes](#serial-console-uefi-and-vtpm-20-notes)

## Security boundary and provisioning model

NineLives cloud images keep the same trust boundary as bare-metal and QEMU
images ([requirements](../requirements.md), [join design](../components/join.md),
[firewall design](../components/firewall.md)):

- **No `cloud-init`, no SSH daemon, no root shell.** Nothing in the image parses
  arbitrary shell scripts or cloud-init YAML at boot.
- **Guests and workloads never reach cloud metadata.** Under requirements S7
  and S18, the boot-time nftables ruleset drops traffic to cloud metadata
  endpoints (`169.254.169.254` and `fd00:ec2::254`) for every workload, guest
  VM, and non-join service before any network interface comes up.
- **Signed join config only.** On first boot, PID 1 opens the 1 MiB
  `ninelives-config` GPT partition (type GUID
  `9b0f2a6e-5d3c-4c0e-8d6a-7a1e5f4c2b90`) on fd 3 exclusively for `nl-join`,
  which verifies the signed join config and zeros the partition once the join
  succeeds. On cloud targets configured for metadata join, only `nl-join`'s
  dedicated uid is permitted to read the provider metadata endpoint during
  first boot, and its uid never runs again after `nl-join` exits.
- **Reproducible packaging.** `scripts/build_cloud_image.py` pins timestamps
  (`--source-date-epoch`, default `0`), tar ownership (`0:0`), gzip headers,
  VHD UUIDv5 derivation, and QCOW2 cluster layout so two packaging runs over the
  same `.raw` image produce byte-for-byte identical artifacts and checksums.

## Packaging and verifying SHA-256 checksums

Start from a NineLives `.raw` image built with `tools/image.sh` (see
[`images/README.md`](../../images/README.md)). Package one or more cloud
formats into an output directory:

```sh
RAW=out/ninelives-production-x86_64.raw
NAME=ninelives-v0-1-0-x86-64

python3 scripts/build_cloud_image.py --input "$RAW" --provider aws         --arch x86_64 --name "$NAME" --out out/cloud
python3 scripts/build_cloud_image.py --input "$RAW" --provider gcp         --arch x86_64 --name "$NAME" --out out/cloud
python3 scripts/build_cloud_image.py --input "$RAW" --provider azure       --arch x86_64 --name "$NAME" --out out/cloud
python3 scripts/build_cloud_image.py --input "$RAW" --provider generic-raw --arch x86_64 --name "$NAME" --out out/cloud
python3 scripts/build_cloud_image.py --input "$RAW" --provider qcow2       --arch x86_64 --name "$NAME" --out out/cloud
```

For ARM64 builds, pass `--arch arm64` (or `--arch aarch64`, which normalizes to
`arm64`).

Every provider invocation writes three files into `--out`:

1. The cloud disk artifact (`.raw`, `.tar.gz`, `.vhd`, `.raw.gz`, or `.qcow2`).
2. A provider descriptor JSON (`<name>.<provider>.json`) containing the
   provider import/registration payload, source and artifact SHA-256 hashes,
   and security boundary metadata.
3. A `sha256sum -c` manifest (`<name>.<provider>.sha256`).

Verify every artifact before uploading:

```sh
(cd out/cloud && sha256sum -c "${NAME}.aws.sha256")
(cd out/cloud && sha256sum -c "${NAME}.gcp.sha256")
(cd out/cloud && sha256sum -c "${NAME}.azure.sha256")
```

## AWS EC2

`--provider aws` emits `<name>.raw` and `<name>.aws.json` with EC2
`import-image` and `register-image` payloads configured for:

- **Hardware virtualization (`hvm`)** and **ENA networking (`EnaSupport: true`)**
- **IMDSv2 required (`ImdsSupport: "v2.0"`)** so IMDSv1 is disabled at the
  hypervisor layer in addition to NineLives's S7/S18 nftables rules
- **UEFI boot (`BootMode: "uefi"`, or `--boot-mode uefi-preferred`)**
- **vTPM 2.0 (`TpmSupport: "v2.0"`)** on `x86_64` Nitro instances
- **`x86_64` and `arm64` (Graviton)** architectures

Upload the raw image to S3, import it as an EBS snapshot, and register the AMI:

```sh
aws s3 cp "out/cloud/${NAME}.raw" "s3://${S3_BUCKET}/${NAME}.raw"

# Import snapshot from S3
TASK_ID=$(aws ec2 import-snapshot \
  --description "NineLives ${NAME}" \
  --disk-container "Description=NineLives,Format=raw,UserBucket={S3Bucket=${S3_BUCKET},S3Key=${NAME}.raw}" \
  --query ImportTaskId --output text)

# Wait for completion and capture the resulting SnapshotId, then register the AMI:
# Replace <SNAPSHOT_ID> in out/cloud/${NAME}.aws.json's register_image object, or pass flags directly:
aws ec2 register-image \
  --name "${NAME}" \
  --architecture x86_64 \
  --virtualization-type hvm \
  --root-device-name /dev/xvda \
  --ena-support \
  --imds-support v2.0 \
  --boot-mode uefi \
  --tpm-support v2.0 \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=${SNAPSHOT_ID},VolumeType=gp3,DeleteOnTermination=true}"
```

For `arm64` (Graviton), pass `--architecture arm64` and omit `--tpm-support`
unless the target Nitro generation supports vTPM on ARM64.

## Google Compute Engine (GCP)

`--provider gcp` pads the raw disk to an exact **1 GiB boundary** (required by
GCE custom image import) and packs it as the single root entry `disk.raw` in a
deterministic GNU oldgnu `.tar.gz` (`mtime=0`, `uid=0`, `gid=0`, empty gzip
filename/mtime). `<name>.gcp.json` contains the GCE image manifest with guest
OS features:

- `x86_64`: `UEFI_COMPATIBLE`, `GVNIC`, `SEV_CAPABLE`
- `arm64`: `UEFI_COMPATIBLE`, `GVNIC`

Upload to Cloud Storage and create the GCE image:

```sh
gcloud storage cp "out/cloud/${NAME}.tar.gz" "gs://${GCS_BUCKET}/${NAME}.tar.gz"

gcloud compute images create "${NAME}" \
  --source-uri="gs://${GCS_BUCKET}/${NAME}.tar.gz" \
  --architecture=X86_64 \
  --guest-os-features=UEFI_COMPATIBLE,GVNIC,SEV_CAPABLE
```

Launch instances with Shielded VM vTPM enabled and serial console access:

```sh
gcloud compute instances create ninelives-node-1 \
  --image="${NAME}" \
  --machine-type=n2-standard-4 \
  --network-interface=nic-type=GVNIC \
  --shielded-vtpm \
  --shielded-integrity-monitoring \
  --metadata=serial-port-enable=TRUE
```

For `arm64` (e.g., Tau T2A / C4A), set `--architecture=ARM64` and
`--guest-os-features=UEFI_COMPATIBLE,GVNIC`.

## Microsoft Azure

`--provider azure` pads the raw disk to an exact **1 MiB boundary** (Azure's
fixed VHD requirement) and appends a big-endian 512-byte Microsoft VHD v1.0
fixed-disk footer (`conectix` magic, CHS geometry, deterministic UUIDv5, and
verified one's-complement checksum). `<name>.azure.json` describes an Azure
Compute Gallery Gen2 (`V2`) image definition with Trusted Launch and
Accelerated Networking.

Upload the `.vhd` as a **page blob** and create a Compute Gallery image
version:

```sh
az storage blob upload \
  --account-name "${STORAGE_ACCOUNT}" \
  --container-name "${CONTAINER}" \
  --name "${NAME}.vhd" \
  --file "out/cloud/${NAME}.vhd" \
  --type page

az sig image-definition create \
  --resource-group "${RG}" \
  --gallery-name "${GALLERY}" \
  --gallery-image-definition ninelives \
  --publisher GetFelix \
  --offer NineLives \
  --sku production-x64 \
  --os-type Linux \
  --os-state Generalized \
  --hyper-v-generation V2 \
  --architecture x64 \
  --features SecurityType=TrustedLaunchSupported IsAcceleratedNetworkSupported=true

az sig image-version create \
  --resource-group "${RG}" \
  --gallery-name "${GALLERY}" \
  --gallery-image-definition ninelives \
  --gallery-image-version 0.1.0 \
  --os-vhd-uri "https://${STORAGE_ACCOUNT}.blob.core.windows.net/${CONTAINER}/${NAME}.vhd" \
  --os-vhd-storage-account "${STORAGE_ACCOUNT}"
```

For ARM64 VMs, set `--architecture Arm64` and `--sku production-arm64`.

## Hetzner Cloud, DigitalOcean, and generic KVM

Use `--provider generic-raw` (deterministic `.raw.gz`) or `--provider qcow2`
(deterministic sparse QCOW2 v3, 64 KiB clusters, zero external tools required):

- **DigitalOcean Custom Images**: upload `<name>.raw.gz` or `<name>.qcow2`
  via the DigitalOcean Custom Images API or control panel (select Linux /
  Unknown distribution) and boot droplets with UEFI enabled.
- **Hetzner Cloud / Bare Metal / Rescue**: stream `<name>.raw.gz` directly onto
  a server's target block device in Rescue mode (`gzip -dc "${NAME}.raw.gz" > /dev/sda`
  followed by `sync`), or snapshot a prepared volume into a reusable Hetzner
  image.
- **Proxmox / libvirt / generic KVM**: import `<name>.qcow2` with OVMF (`x86_64`)
  or AAVMF (`arm64`) UEFI firmware, virtio-blk/virtio-scsi storage, and a
  virtual TPM 2.0 (`swtpm`) device.

To pre-provision a machine without cloud metadata, write the signed join config
blob directly into the 1 MiB `ninelives-config` partition (type GUID
`9b0f2a6e-5d3c-4c0e-8d6a-7a1e5f4c2b90`) before first boot.

## Serial console, UEFI, and vTPM 2.0 notes

- **Serial console**: NineLives UKIs configure `console=ttyS0,115200` on
  `x86_64` and `console=ttyAMA0,115200` on `arm64`. Because there is no SSH
  daemon or login shell, use the cloud provider's serial console (EC2 Serial
  Console, GCE `get-serial-port-output`, Azure Serial Console, or KVM serial)
  to inspect boot milestones and join status.
- **UEFI firmware**: NineLives boots via a Unified Kernel Image at
  `/EFI/BOOT/BOOTX64.EFI` (`x86_64`) or `/EFI/BOOT/BOOTAA64.EFI` (`arm64`).
  Legacy BIOS boot is not supported; always select UEFI (AWS `uefi`, GCE
  `UEFI_COMPATIBLE`, Azure Hyper-V `V2`, OVMF/AAVMF on KVM).
- **TPM 2.0 / vTPM**: NineLives seals cluster identity and S16 data-partition
  encryption keys to the TPM 2.0 when available. Enable vTPM where the provider
  supports it (AWS Nitro `TpmSupport=v2.0`, GCP Shielded VM `--shielded-vtpm`,
  Azure Trusted Launch `SecurityType=TrustedLaunchSupported`).
- **Root device names on clouds**: The QEMU targets in
  [`images/qemu-x86_64/target.toml`](../../images/qemu-x86_64/target.toml) and
  [`images/qemu-aarch64/target.toml`](../../images/qemu-aarch64/target.toml)
  reference `/dev/vda2` and `/dev/vda3` for `dm-verity`. Cloud hypervisors that
  expose the boot disk over NVMe (`/dev/nvme0n1p2`) or SCSI (`/dev/sda2`)
  require a matching target `.toml` when assembling the `.raw` image prior to
  packaging.
