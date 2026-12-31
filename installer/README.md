# Nex Core installer

This directory builds the Nex Core installation ISOs for amd64. The ISO boots Debian's installer environment (the
Debian 13.6.0 netinst image, with its signed boot files), runs the Nex setup screens and writes the read-only Nex Core
system image to the selected disks. The Debian environment is not installed on the host.

There are two forms:

- The full ISO carries everything and installs without a network.
- The network ISO downloads the system image, the Controller image and the Windows driver ISO during installation.

Nex source is AGPL-3.0-only. Read [licensing](../docs/LICENSING.md) before you distribute an image.

## Build

You need an amd64 Linux machine with Docker, Go, Python 3.11 or newer and network access. Some build containers run privileged.
Run these from the repository root, in this order. Core records the SHA-256 of the Controller image, so do not rebuild
the Controller after Core.

```sh
version=$(python3 scripts/release-version.py --current)

# Controller image, and the source archive the other steps use
python3 appliance/build.py --version "$version" --output dist/appliance

# Nex packages for the host image
python3 packaging/core-local/build.py --source dist/nex-source.tar.gz --version "$version" --output dist/core-local
scripts/build-release-packages.sh dist/packages

# Host image
NEX_DEV_KEY=1 NEX_LABEL="$version" \
  NEX_PACKAGE_DIRS="$PWD/dist/core-local:$PWD/dist/packages/libvirt:$PWD/dist/packages/edk2" \
  NEX_CONTROLLER_IMAGE="$PWD/dist/appliance/controller-system.img" \
  image/build.sh all

# ISO
NEX_VERSION="$version" NEX_IMAGE_DIR=image/out/release NEX_HOSTIMAGE_BIN=image/out/nex-hostimage \
  installer/build.sh
```

`NEX_DEV_KEY=1` signs the OpenZFS modules with a throwaway key. Set `NEX_MODULE_KEY` and `NEX_MODULE_CERT` to use your
own. An image built without `NEX_UPDATE_TRUST` cannot verify or install updates. See the comments at the top of
`image/build.sh` for other image settings.

| Installer setting | Meaning |
|---|---|
| `NEX_IMAGE_DIR` | Release directory written by `image/build.sh`, relative to the repository. Required. |
| `NEX_HOSTIMAGE_BIN` | Static `nex-hostimage` binary, relative to the repository. Required. |
| `NEX_VERSION` | Version in the file names. Defaults to the newest version in `CHANGELOG.md`. |
| `NEX_NETINST_BASE_URL` | Also build the network ISO, with this HTTPS address for its downloads. |

The build checks the Debian ISO against a pinned SHA-256 and Debian's signed checksum list, verifies the system image
with `nex-hostimage verify`, and stops if the Controller image does not match the checksum recorded in Core.

### Output

Everything goes to `dist/`:

- `nex-core-<version>-amd64.iso` and its SHA-256 file
- `nex-core-<version>-source.tar.gz`, the third-party source bundle
- `nex-core-<version>-compliance-manifest.json` and its SHA-256 file
- `BUILD.txt`, the build record

Downloads and extracted media stay in `.cache/nex-iso/`. Builds are repeatable but not bit-for-bit reproducible, because
timestamps change.

### Network ISO

```sh
NEX_NETINST_BASE_URL=https://downloads.example.org/releases/1.0 \
  NEX_IMAGE_DIR=image/out/release NEX_HOSTIMAGE_BIN=image/out/nex-hostimage installer/build.sh
```

This also writes `nex-core-<version>-amd64-netinst.iso`, its own compliance manifest, and `dist/netinst/`. Publish the
files in `dist/netinst/` directly under the address you set. The installer cannot work without them, so keep them
online for as long as the ISO is in use.

The ISO lists every download with its SHA-256 in `nex/payloads.tsv`. `netinst-fetch.sh` accepts only HTTPS addresses,
tries each download up to three times and keeps only files whose checksum matches. The Windows driver ISO comes directly
from Fedora. Before changing any disk, the installer checks that it can reach each Nex file and one file from Fedora.

## Boot menu

The ISO boots on BIOS and UEFI with the same four entries, and waits for a choice.

| Entry | What it starts |
|---|---|
| GUI install - Nex Core | Graphical setup |
| Minimal install - Nex Core (text) | The same setup as text, without a graphical display |
| Install Nex Core (serial console ttyS0) | Text setup on `ttyS0` at 115200 baud |
| Debian rescue mode | Debian's own rescue environment, without the Nex setup |

## What setup does

Setup asks for the hostname, keyboard, timezone, root password, network adapters and disks, and shows a review before it
writes anything. The graphical and text screens hand the same settings file to `nex-config`, which validates it.

### Network

Each adapter can be disabled, use DHCP or have a static IPv4 address, with one optional VLAN. The management adapter
becomes the port of bridge `br0`, which holds the management address, default route and DNS after the first boot.
Adapters are named `nex0`, `nex1` and so on, tied to their MAC address. Setup does not configure bonds, trunks, extra
bridges, IPv6 or a firewall.

### Disks

Setup offers writable, non-removable SATA, SAS, NVMe, virtio, Xen and eMMC disks of at least 24 GiB. It erases every
disk you select, after a confirmation that names them and defaults to no.

One disk gives a single data volume. Two or more disks mirror the data volume with RAID1, which adds copies and not
capacity. Every disk has to be within 10% of the smallest one. Each disk gets the same layout:

| Partition | Size |
|---|---|
| `nex-bios` | 1 MiB |
| EFI system partition | 1 GiB |
| Two system slots, each with a root and an integrity partition | 4 GiB + 64 MiB each |
| `nex-data` | The rest of the disk |

There is no swap partition. Boot files are written to every selected disk, for the firmware (BIOS or UEFI) that started
the installer.

Repair image rewrites the partition table, system slots and boot partitions of a host and keeps `nex-data`. It needs
every disk of a mirror and refuses any other selection.

### Installation

`nex-image-install.sh` does the work instead of Debian's partitioning, base-system and boot loader steps:

1. Verify the system image and the files on the ISO. Nothing on a disk has changed at this point.
2. Stop the software RAID arrays that hold a selected disk.
3. Run `nex-hostimage install`, which lays out the disks and writes the image.
4. Copy or download the Controller image and the Windows driver ISO to `nex-data` and check their SHA-256.

When the image directory contains `manifest.sig`, the installer also stores the signed release manifest on `nex-data`.
Core needs it to prove that the installed fallback slot is compatible.

The installed host has no ordinary user account. Sign in as root at the console, over SSH, or at
`https://YOUR-HOST:9443`, where you can deploy Nex Controller. The installer does not start a Controller.

## Try it in a virtual machine

Give the VM at least 2 virtual CPUs, 4 GB of RAM and a blank 24 GiB disk. Use two disks of the same size to try the
mirror. Turn on nested virtualization if you want to run guests inside it.

After installation, check the host as root:

```sh
virt-host-validate qemu
virsh -c qemu:///system list --all
systemctl --no-pager status libvirtd ssh nex-core-local
chronyc tracking
```

`/dev/kvm` has to exist for guests to run with hardware acceleration.

## Checks

`bash installer/check.sh` checks the scripts, boot menus and setup contract from the source tree. It needs no root access
or network, and it does not run an installation.

## Limits

- amd64 only.
- Secure Boot and BIOS boot depend on the machine's firmware. Building the ISO does not prove that a given machine boots.
- If no NVMe disk appears on a machine with Intel VMD or RST, set the storage controller to AHCI or NVMe in firmware
  setup.
- If the graphical screen does not start, use the text entry.
- The open redistribution questions are listed in [licensing](../docs/LICENSING.md#open-questions).

## References

- [Debian image verification](https://www.debian.org/CD/verify)
- [Preseeding from installation media](https://www.debian.org/releases/trixie/amd64/apbs02.en.html)
- [Advanced preseed options](https://www.debian.org/releases/trixie/amd64/apbs05.en.html)
