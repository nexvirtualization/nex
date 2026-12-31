# Nex licensing

This document lists the licenses of Nex and of the third-party components it ships, and what anyone who
redistributes a Nex image, installer or package has to keep with it. It does not certify a release and does not
replace the license of any component. See [Open questions](#open-questions) for unresolved redistribution issues.

## Nex code

Original Nex source code, build scripts and configuration are licensed under the GNU Affero General Public
License, version 3 only (AGPL-3.0-only). The complete, unmodified text is in [LICENSE](../LICENSE), taken from
[GNU](https://www.gnu.org/licenses/agpl-3.0.txt). A file that carries another license keeps that license, and
nothing here relicenses third-party material. New source files use
`SPDX-License-Identifier: AGPL-3.0-only` where the format supports comments.

A modified Nex network service has to offer its users the corresponding source, as the AGPL requires. Nex
Controller and the Nex Core host page link to the public source repository,
<https://github.com/nexvirtualization/nex>. Anyone running a modified Nex has to point that link at their own source.

## Nex names and artwork

The Nex names, logos and standalone artwork are outside the code license. Original artwork listed in
[ARTWORK-LICENSE.md](../ARTWORK-LICENSE.md) is licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). That includes the icons in `web/src/icons.tsx`, with one
exception described under [Docker logo](#docker-logo). Include `ARTWORK-LICENSE.md` with anything that carries the
artwork.

The Nex, Nex Core and Nex Controller names, logos and related brand identifiers remain reserved by the Nex
project. CC BY 4.0 does not grant trademark rights. This reservation adds no restriction to AGPL-covered code.

Do not add third-party icons, fonts or artwork without keeping their actual licenses and checking that the
intended distribution is permitted.

## Combining Nex with other software

Nex runs Debian programs such as QEMU, libvirt and Docker as separate processes. Shipping them on the same medium
is aggregation under section 5 of the [LICENSE](../LICENSE) (see
[GNU's guidance](https://www.gnu.org/licenses/gpl-faq.en.html#MereAggregation)). It does not make the whole ISO
AGPL, and it does not change the license of any part.

Copying code, linking a library or adding a plugin is different and needs a license check first:

- GPL-2.0-only code cannot ordinarily be combined into an AGPL-3.0-only program without additional permission.
- Section 13 permits combination with GPLv3 code. Each part keeps its license.
- LGPL libraries have their own notice, source and replacement or relinking requirements.
- Changes to a Debian component follow that component's license, not Nex's.

See also [GNU's compatibility list](https://www.gnu.org/licenses/license-list.en.html#AGPLv3) and
[Debian's guidance for distributors](https://www.debian.org/CD/vendors/legal).

## What a redistributor has to keep

Anyone who hands a Nex binary, image or ISO to another party has to provide:

- A manifest of every embedded package and component with its version, architecture, origin, checksum and
  corresponding source version. It covers the base Debian ISO and the installer environment as well as the
  packages Nex adds.
- The corresponding source of the third-party components at those exact versions: the Debian `.dsc`, upstream tarballs and Debian patches, Nex's
  modifications, and the scripts and configuration needed to build and install the software. A Nex-only source
  archive does not cover Debian binaries.
- The notices and license texts of every component. Nex's `LICENSE` does not replace them.
- A source delivery path that has been tested. Hosting the source bundle beside each ISO is preferred. A link to a
  Debian mirror is not enough, because mirrors change.
- A license review of firmware and other separately licensed binaries.

Packages that an installation downloads from elsewhere are recorded separately from packages redistributed on the
medium. If Nex later mirrors or embeds them, they join the source and notice process.

### Nex source

Nex's own source is public in one place, <https://github.com/nexvirtualization/nex>. No release file, image, package or
service carries a copy. Releases are published on the Nex website, not there.

### What the build produces

- `installer/build.sh` writes `nex-core-<version>-source.tar.gz`, the third-party source, and a compliance manifest
  that names the finished ISO and the source bundle by file name and SHA-256.
- `scripts/build-source-bundle.py` accounts for the `.deb` and `.udeb` files on the medium, the installed Core and
  Controller images, and the `nex-cluster` layer when it is built. It records each package's Debian `Source`,
  `Built-Using` and `Static-Built-Using` identity and stops when image accounting is missing, a checksum differs or
  an exact source version is unavailable.
- `scripts/update-publish.py` refuses to sign a release without a source bundle and a compliance manifest. It does
  not judge whether the licenses permit the distribution.
- The ISO carries `LICENSE`, `NOTICE`, `ARTWORK-LICENSE.md` and this document in `/nex/docs/`. No Nex
  source is on the ISO. The `nex-core-local` package installs the same four files in
  `/usr/share/doc/nex-core-local/`.
- Debian packages in the images keep their own `/usr/share/doc/<package>/copyright` files.

The build removes these firmware packages from the installation medium because their terms have not been reviewed:
`dahdi-firmware-nonfree`, `atmel-firmware`, `bluez-firmware`, `firmware-sof-signed`, `firmware-b43-installer` and
`firmware-b43legacy-installer`. Their removal says nothing about the terms of the firmware that remains.

## Host image components

The Core image is composed of unmodified Debian 13 packages from the snapshot in `image/snapshot`, except where
this section says otherwise. The packages are listed in `image/base.packages` and pinned in `image/packages.lock`.
Each has its own license in its Debian copyright file. The versions below are the ones whose copyright files were
read; when the pinned version changes, read the new file.

### Host programs run by Nex

These are separate programs. No code from them is copied into or linked with Nex.

| Package | License recorded |
|---|---|
| `libnfs-utils` 5.0.2-1+b2 (source `libnfs`) | LGPL-2.1-or-later for its primary sources, with BSD and GPL notices |
| `smbclient` 2:4.22.10+dfsg-0+deb13u2 (source `samba`) | GPL-3.0-or-later, with third-party notices |
| `dmidecode` | GPL-2.0-or-later |
| `pciutils` | GPL-2.0-or-later. It also ships the `pci.ids` database under its own terms, which must be kept too. |
| `bridge-utils` | GPL version 2 |
| `ifupdown` 0.8.44+deb13u1 | GPL-2-or-later |
| `dhcpcd-base` 10.1.0-11+deb13u3 | BSD-2-Clause upstream, with compatibility files under BSD-2-Clause-NetBSD, BSD-3-Clause, ISC, Expat and the public domain. The Debian packaging is GPL-3-or-later. |

`nfs-common`, `cifs-utils`, `open-iscsi` and the other packages in `image/base.packages` are covered by the same
rule: keep each exact package's copyright notice and corresponding source.

### Docker Engine

The image contains Debian's packages unmodified:

| Package | License recorded |
|---|---|
| `docker.io`, `docker-cli` 26.1.5+dfsg1-9+deb13u1 | Apache-2.0 for Moby and the CLI, with Expat, BSD-3-Clause, GPL-2 and other notices for vendored and packaging files |
| `containerd` 1.7.24~ds1-6+deb13u1 | Apache-2.0 |
| `runc` 1.1.15+ds1-2+b4 | Apache-2.0, with GPL-3+ notices for packaging files |
| `tini` 0.19.0-3+b8 | Expat |

Core runs `dockerd` and `docker` as separate programs. Nex adds only configuration, under AGPL-3.0-only. These
summaries come from the Debian copyright files. The vendored Go modules in the packages were not reviewed one by
one.

### Guest firmware (`ovmf`)

The image's `ovmf` package is Debian's `edk2` 2025.02-8+deb13u1 rebuilt as `2025.02-8+deb13u1+nex1` by
`packaging/edk2/build-branded-ovmf.sh`. The only change is the boot logo: `debian/Logo.bmp`, declared in
`debian/source/include-binaries`, replaces `MdeModulePkg/Logo/Logo.bmp` through one line in `debian/rules`. The
firmware still identifies itself as Debian's distribution of EDK II.

- The firmware keeps the licenses in Debian's `debian/copyright`: mainly BSD-2-Clause-Patent, plus BSD-3-Clause, the
  OpenSSL license and others for embedded components.
- The logo is Nex artwork under CC BY 4.0. The build recipe and its regression check are AGPL-3.0-only.
- QEMU runs the firmware for guests. It is not linked into Nex.

Keep with every redistributed `ovmf` binary: the untouched Debian source (`.dsc`, `.orig.tar.xz`,
`.debian.tar.xz`), the rebuilt source package (`edk2_2025.02-8+deb13u1+nex1.dsc` and its `.debian.tar.xz`), the
Debian copyright notice, the build inputs and the checksums. The recipe writes all of them to its output directory.

### libvirt

The image uses Debian's libvirt 11.3.0-3+deb13u3 rebuilt as `11.3.0-3+deb13u3+nex5` by
`packaging/libvirt/build-matched-libvirt.sh`, with six patches from `packaging/libvirt/`:

| Patch | Purpose | Origin |
|---|---|---|
| `readonly-disk-apparmor.patch` | Lets a separately granted AppArmor write rule take effect | Upstream commit `7b889af2d235d3fadfc172f371f02df0b74e40f2`, attribution kept |
| `unique-revert-overlay.patch` | Unique overlay names during external snapshot revert | Nex |
| `partial-backing-chain.patch` | Completes partial backing-chain metadata | Nex |
| `qmp-json-depth.patch` | Bounds QMP reply parsing to the supported chain depth | Nex |
| `preserve-readonly-revert-media.patch` | Leaves read-only media out of revert overlays | Nex |
| `nodedev-shutdown-join.patch` | Fixes a deadlock at libvirtd shutdown, with a regression test | Nex |

The modified files are LGPL-2.1-or-later, and so are the patches and the new test. libvirt stays a separate
program and is not linked into Nex. The Nex build recipe is AGPL-3.0-only.

Keep with every redistributed binary: the untouched Debian source inputs, the complete patched source package, the
copyright notices, the build inputs and the checksums.

### OpenZFS

The image contains Debian's `zfsutils-linux` and `zfs-zed`, and `nex-zfs-modules`, which holds prebuilt, signed
`zfs.ko` and `spl.ko` modules. All come from Debian source `zfs-linux` 2.3.9-0+deb13u1. The Debian copyright file
records CDDL-1.0, with separately licensed BSD-2-Clause portions.

`scripts/build-zfs-modules.sh` builds the modules from Debian's `zfs-dkms` against the unmodified Debian kernel
headers in a builder container. The compiler, headers and DKMS never enter the image. Nex adds no code to OpenZFS
and links nothing of its own into it.

Keep: the exact `zfs-linux` source package, the build recipe (`scripts/build-zfs-modules.sh`,
`image/zfs-builder/Dockerfile` and `image/zfs-signer/Dockerfile`, with the snapshot timestamp), the kernel source,
the CDDL-1.0 text and the Debian copyright notices.

This summary does not decide whether prebuilt CDDL-1.0 modules may be distributed with the GPL-2.0 Linux kernel. That
question is [open](#open-questions).

### `nex-gpu-reset` layer

This optional layer contains one kernel module, `vendor-reset`, which resets AMD GPUs that cannot reset after a
guest stops. It is the only kernel module Nex ships that does not come from Debian. Its license is GPL-2.0
(`MODULE_LICENSE("GPL v2")`). The source is <https://github.com/gnif/vendor-reset> at the commit pinned in
`image/mkosi.images/nex-gpu-reset/vendor-reset.pin`.

`scripts/build-vendor-reset-module.sh` compiles that exact commit, unmodified, against the Debian kernel headers and
signs it. The module contains no Nex code. The base image and the other layers contain no `vendor-reset` code.

Keep: the exact upstream source (`image/out/vendor-reset-module.source.tar`), the build recipe with its builder
Dockerfile, snapshot timestamp and pin, the kernel source, the GPL-2.0 text, and the copyright file in
`/usr/share/doc/nex-vendor-reset-modules/`.

### `nex-cluster` layer

This optional layer contains Debian packages for disk leases, shared LVM and multipath, and the libvirt lock plugin
from the rebuilt libvirt above. All are separate programs and libraries, and no code from them is copied into Nex.

| Package | License recorded |
|---|---|
| `sanlock`, `python3-sanlock` 3.9.5-1 | GPL-2-or-later, with selected library and API files under LGPL-2.1-or-later ([copyright](https://metadata.ftp-master.debian.org/changelogs/main/s/sanlock/sanlock_3.9.5-1_copyright)) |
| `libvirt-daemon-plugin-sanlock` | LGPL-2.1-or-later for libvirt's main source ([copyright](https://sources.debian.org/src/libvirt/11.3.0-3%2Bdeb13u3/debian/copyright)) |
| `multipath-tools`, `kpartx` 0.11.1-2 | GPL-2.0, with libsysfs under LGPL-2.1-or-later and libdevmapper under LGPL-2.0 |
| `sg3-utils`, `sg3-utils-udev`, `libsgutils2-1.48` 1.48-3~deb13u1 | GPL, with many parts under BSD-3-Clause |
| `liburcu8t64` 0.15.2-2 | LGPL-2.1-or-later, with a few files under MIT (Expat) |

Every layer keeps its package list in `/usr/share/nex/layers/<name>.packages` and the Debian copyright files in
`/usr/share/doc/`.

### Device firmware and CPU microcode

The image installs `firmware-linux-free` from Debian main and these packages from Debian's `non-free-firmware`
component: `firmware-misc-nonfree`, `firmware-bnx2`, `firmware-bnx2x`, `firmware-qlogic`, `firmware-realtek`,
`firmware-intel-misc`, `firmware-myricom`, `firmware-cavium`, `firmware-netxen`, `intel-microcode` and
`amd64-microcode`.

The `non-free-firmware` packages are redistributable proprietary binaries with their own licenses. They are not free
software. Nex does not modify them. `image/release.py` joins the two vendors' microcode files into an archive that
loads early in boot. See [Open questions](#open-questions) for what is not yet confirmed about them.

Graphics, wireless, audio and Bluetooth firmware are left out. The installer environment carries no device firmware.

## Libraries linked into Nex helpers

| Helper | Library | License recorded |
|---|---|---|
| `nex-root-auth` | Linux-PAM (`libpam0g` 1.7.0-5; `pam_unix` from `libpam-modules`) | libpam: BSD-3-Clause or GPL. `pam_unix` includes GPL-2-or-later, permissive and public-domain parts. |
| `nex-iscsi-inspect` | `libiscsi7` 1.20.0-4 | LGPL-2.1-or-later for the library and headers ([copyright](https://metadata.ftp-master.debian.org/changelogs/main/libi/libiscsi/libiscsi_1.20.0-4_copyright)). The package's GPL-2.0-or-later example programs are not used. |
| `nex-iscsi-inspect` | `libblkid1` 2.41.5-0+deb13u1 | LGPL-2.1-or-later ([license](https://github.com/util-linux/util-linux/blob/v2.41.5/libblkid/COPYING)) |

The helpers are original AGPL-3.0-only code and link these libraries dynamically. Keep the notices and the matching
library source, and keep the LGPL libraries replaceable. `nex-core-local` installs the three Debian copyright files
beside its own notices.

## Go toolchain and modules

The binaries are built with the upstream Go 1.27.5 toolchain, checked against a pinned SHA-256. Its
[license](https://go.dev/LICENSE) is BSD-style, with notice-retention and non-endorsement conditions. It is installed
as `go-LICENSE` in `/usr/share/doc/nex-core-local/` on the host and `/usr/local/share/nex/` in the Controller image.

| Modules | Used by | License |
|---|---|---|
| `github.com/aws/aws-sdk-go-v2` 1.47.1; `aws/protocol/eventstream` 1.7.20; `feature/s3/manager` 1.23.10; `internal/configsources` 1.5.4; `internal/endpoints/v2` 2.8.4; `internal/v4a` 1.5.4; `service/internal/accept-encoding` 1.13.19; `service/internal/checksum` 1.11.5; `service/internal/presigned-url` 1.14.4; `service/internal/s3shared` 1.20.4; `service/s3` 1.113.4 | Core | Apache-2.0, `LICENSE.txt` in each module. The root module also has `NOTICE.txt`. |
| `github.com/aws/smithy-go` 1.28.1 | Core | Apache-2.0, `LICENSE` and `NOTICE` |
| `github.com/pkg/sftp` 1.13.10 | Core | BSD-2-Clause |
| `github.com/kr/fs` 0.1.0; `golang.org/x/crypto` 0.57.0 | Core | BSD-3-Clause |
| `github.com/klauspost/compress` 1.20.2 | Core, `nex`, Controller | BSD-3-Clause, with Apache-2.0 and MIT portions |
| `golang.org/x/sys` 0.48.0 | All | BSD-3-Clause |
| `github.com/andybalholm/brotli` 1.3.0 | Controller | MIT |
| `github.com/mattn/go-sqlite3` 1.14.32, with its bundled SQLite | Controller | MIT for the wrapper; SQLite is in the public domain |
| `github.com/rivo/tview` 0.42.1-0.20260811193840-c15b79fa47f2; `github.com/rivo/uniseg` 0.4.7; `github.com/lucasb-eyer/go-colorful` 1.3.0 | `nex` | MIT |
| `github.com/gdamore/tcell/v2` 2.13.10; `github.com/gdamore/encoding` 1.0.1 | `nex` | Apache-2.0 |
| `golang.org/x/term` 0.46.0; `golang.org/x/text` 0.42.0 | `nex` | BSD-3-Clause |

The AWS SDK and Smithy `internal/sync/singleflight` packages each carry a further BSD-3-Clause `LICENSE` for
incorporated Go code.

These licenses permit combination with AGPL-3.0-only code as long as the license texts, copyright statements and
AWS/Smithy notices stay with the binaries. Apache-2.0 is compatible with the GPLv3 family and not with GPL-2.0-only.

- `nex-core-local` copies the module notices to `/usr/share/doc/nex-core-local/go-dependencies/`, with
  `klauspost-compress-LICENSE` and `go-sqlite3-LICENSE` beside `go-LICENSE`. A missing file fails the build.
- `image/build.sh` copies the root `LICENSE*`, `NOTICE*` and `COPYING*` files of every module linked into `nex` and
  `nex-hostimage` to `/usr/share/doc/nex/go-dependencies/`. A module without such a file fails the build.

## Installer

### Debian base

The ISO is built from the Debian 13.6.0 netinst image. Its kernel, installer packages, boot loaders and notices keep
their own terms, and the original Debian notices stay on the medium.

### Graphical and text setup

Nex's setup screens are original AGPL-3.0-only code built into cdebconf 0.280 (BSD-2-Clause,
[source](https://deb.debian.org/debian/pool/main/c/cdebconf/cdebconf_0.280.tar.xz)). The cdebconf notice has to be
kept. The ISO carries it as `/nex/docs/cdebconf-copyright`. The release source bundle carries the exact upstream
package. Nex's screens are in `installer/gui/` of the public repository.

The setup programs dynamically link libraries under their own terms:

| Library | License recorded |
|---|---|
| GTK 2, GLib, Pango, Cairo | Each library's own terms |
| libdebian-installer 0.125 (headers) | GPL-2-or-later |
| libnewt 0.52.25 | LGPL-2, with some GPL-2+ files |
| libslang2 2.3.3 | GPL-2+ |
| libtextwrap 0.1 | BSD-3-Clause |
| libcrypt1 1:4.4.38-1 (libxcrypt) | LGPL-2.1-or-later overall, with BSD and public-domain parts and separately identified build and test files |

GPL-2-or-later permits use under GPLv3, which is compatible with AGPL-3.0-only. The timezone list comes from
`zone.tab` in tzdata 2026b-0+deb13u1, a file whose header places it in the public domain. That does not cover the rest
of tzdata.

### Windows guest drivers (virtio-win)

The full ISO carries Fedora's virtio-win 0.1.302 ISO unmodified, compressed for transport. The network installer
downloads the same file from Fedora and checks its SHA-256. This is Fedora's public build, attestation or test-signed,
not Red Hat's WHQL-signed one.

- ISO: `virtio-win-0.1.302-1`, 877373440 bytes, SHA-256
  `303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d`
- Source: `virtio-win-0.1.302-1.src.rpm`, SHA-256
  `25561bba120e67bfae842429d5e25764c38e74b92f78d9ef90c20ec41d2ad75d`

| Content | License and source |
|---|---|
| Windows VirtIO drivers and utilities (Balloon, NetKVM, viostor, vioscsi, vioserial, viorng, vioinput, viofs, viosock and others) | BSD-3-Clause: `virtio-win_license.txt` and `debug/LICENSE` on the ISO. Source: `virtio-win-prewhql-0.1-302-sources.zip`. |
| `guest-agent/qemu-ga-i386.msi`, `guest-agent/qemu-ga-x86_64.msi` (110.2.3) | QEMU guest agent, GPL-2.0-or-later, with GLib, libintl and iconv (LGPL), and PCRE2 and MinGW runtime DLLs under their own terms. Source: `mingw-qemu-ga-win-110.2.3-2.el10.src.rpm`. |
| `virtio-win-guest-tools.exe` | Installer bundle with the driver, guest agent, SPICE agent and SPICE QXL driver MSIs. Sources: `spice-vdagent-win-0.10.0-5-sources.zip`, `spice-qxl-wddm-dod-0.21-2-sources.zip`, `qxl-win-unsigned-0.1-24-sources.zip`, `virtio-win-guest-tools-installer-0.1.302.tar.gz`; the WinFSP runtime (MS-RL) is in `winfsp-master-sources.zip`. |
| `virtio-win-gt-x64.msi`, `virtio-win-gt-x86.msi` | Driver installer MSIs |

Keep the notice and the source with every redistributed copy. The full ISO carries both in
`/nex/third-party/virtio-win/`. The network ISO carries the notice. The release source bundle carries the source RPM and
its extracted contents, and `scripts/build-source-bundle.py` refuses to finish without them.

## Nex Controller

### Controller image

The Controller VM image combines Debian packages, including cloud-init and qemu-guest-agent, with Nex services and the
web UI. The Debian programs run separately, and the image does not relicense them. The Debian packages are listed in
`image/controller/controller.packages`. The build writes `components.tsv` with every installed package and source
version. That list is an input to the source process, not a complete source archive.

### Controller bundle

`nex-controller-<version>-linux-amd64.tar.gz` installs the Controller on another Linux machine. The binary is linked
statically against musl libc and includes the Go standard library, the modules above and SQLite.

The bundle carries `LICENSE`, `NOTICE` and `ARTWORK-LICENSE.md`, and in `share/`: `go-LICENSE`, the Go modules'
license and notice files (`go-modules/`), Debian's `musl-dev` copyright file (`musl-copyright`) and the exact musl package and source
version (`musl-package.txt`). The build fails when the musl notice or identity is missing. The installer compiles
nothing and installs `whiptail` from the distribution only after the operator agrees.

### Web packages

The exact versions are pinned in `web/package.json` and `web/package-lock.json`, and the packages are bundled
unmodified.

| Package | License | Copyright and source |
|---|---|---|
| `@novnc/novnc` 1.7.0 | MPL-2.0; `vendor/pako` is MIT and `core/des.js` carries BSD-style notices | <https://github.com/novnc/noVNC> |
| `@xterm/xterm` 6.0.0, `@xterm/addon-fit` 0.11.0 | MIT | The xterm.js authors, SourceLair Private Company, Christopher Jeffrey |
| `@mantine/core`, `@mantine/hooks`, `@mantine/charts` 8.3.18 | MIT | Copyright (c) 2021 Vitaly Rtishchev, <https://github.com/mantinedev/mantine> |
| `recharts` 2.15.4 | MIT | Copyright (c) 2015-present recharts, <https://github.com/recharts/recharts> |
| `react-is` 19.2.8 | MIT | Copyright (c) Meta Platforms, Inc., <https://github.com/facebook/react> |
| `@ui-sdk/core`, `@ui-sdk/react` 0.1.0-beta.17 | Apache-2.0 | Copyright 2026 Vercel, Inc., <https://github.com/vercel-labs/ui> |
| `get-nonce` 1.0.1 | MIT | Copyright (c) 2020 Anton Korzunov, <https://github.com/theKashey/get-nonce> |
| `yaml` 2.9.1 | ISC | Copyright Eemeli Aro, <https://github.com/eemeli/yaml> |

React and React DOM 19.2.8 are bundled as well. Their terms are in the notices file.

Only noVNC's JavaScript core is used, not its HTML, CSS, fonts or images. MPL-2.0 section 3.3 permits combining it
with AGPL-3.0-only code as a Larger Work. noVNC's files stay under MPL-2.0, and noVNC is not marked "Incompatible With
Secondary Licenses". If a noVNC file is ever changed, its source has to stay available under MPL-2.0.

The dependencies of the MIT packages use only `MIT`, `ISC`, `BSD-3-Clause`, `0BSD`, `MIT OR CC0-1.0` and `MIT AND ISC`.

The license texts of the packages above are in `web/public/third-party-notices.txt`, which is served with the UI.
esbuild writes license comments to `.LEGAL.txt` files beside the bundles. The host page does not include xterm.js, Mantine or Recharts.

### Fonts

The Nex Core host page ships two fonts under the SIL Open Font License 1.1. The Controller ships none. Each font
directory holds the unmodified upstream `OFL.txt`, and the notices are also in `web/public/third-party-notices.txt`.

| Font | Upstream | Commit (version) | Shipped file |
|---|---|---|---|
| Nunito | <https://github.com/googlefonts/nunito> | `8c6a9bb9732545b9ed53f29ec5e1ab0ff53c4e6f` (3.602) | `web/public/fonts/nunito/Nunito-latin.woff2` |
| Atkinson Hyperlegible Mono | <https://github.com/googlefonts/atkinson-hyperlegible-next-mono> | `154d50362016cc3e873eb21d242cd0772384c8f9` (2.001) | `web/public/fonts/atkinson-hyperlegible-mono/AtkinsonHyperlegibleMono-latin.woff2` |

Neither `OFL.txt` declares a Reserved Font Name, so the subsets may keep their upstream names. A modified version has to
stay under the OFL, keep the notice, not be sold on its own and not use the authors' names as endorsement.

| File | SHA-256 |
|---|---|
| `fonts/variable/Nunito[wght].ttf` (original, 276932 bytes) | `bb55a5ca5c2042335b3991af27c4d0705d0ef41cac6164ac737fd8f2a1e85207` |
| `OFL.txt` (Nunito) | `580df76c95a1ec5ab878ceb25bb3d85c6a076804e9c970c8c6972aea775fdf65` |
| `fonts/variable/AtkinsonHyperlegibleMono[wght].ttf` (original, 53960 bytes) | `5ce8b1698d1ded7dff2178c1a3ad159470085a58ea239e8b2cb88f4fb4a6f646` |
| `OFL.txt` (Atkinson Hyperlegible Mono) | `1ebb31cf7393164f20d10c1d48406cddb5314feff8465531cf1e4ba37e9dd740` |
| `Nunito-latin.woff2` (shipped, 29792 bytes) | `971d8451026801b820880ca393c5015f1ae14dbe3ebee7d246cdd5ad2b68231a` |
| `AtkinsonHyperlegibleMono-latin.woff2` (shipped, 14308 bytes) | `491043d483d5b8c4ba647dbec98353d4c8a8d090795c8e812aae7bda3c30a610` |

To rebuild the subsets, use fontTools 4.67.0 and brotli 1.2.0 on the originals:

```sh
U="U+0020-007E,U+00A0-00FF,U+2013,U+2014,U+2018,U+2019,U+201C,U+201D,U+2022,U+2026,U+00B7,U+00D7,U+2190-2193,U+2212"
python -m fontTools.varLib.instancer "Nunito[wght].ttf" wght=400:800 -o nunito-lim.ttf
python -m fontTools.varLib.instancer "AtkinsonHyperlegibleMono[wght].ttf" wght=400:600 -o mono-lim.ttf
python -m fontTools.subset nunito-lim.ttf --unicodes="$U" --flavor=woff2 --layout-features=kern,liga,calt,ccmp,locl,mark,mkmk,tnum,zero,case --no-hinting --desubroutinize --output-file=Nunito-latin.woff2
python -m fontTools.subset mono-lim.ttf --unicodes="$U" --flavor=woff2 --layout-features=kern,liga,calt,ccmp,locl,mark,mkmk,tnum,zero,case --no-hinting --desubroutinize --output-file=AtkinsonHyperlegibleMono-latin.woff2
```

## Third-party logos

Third-party logos are not covered by the AGPL or by Nex's artwork license, and showing them does not suggest
endorsement.

### Docker logo

The `workloads` icon in `web/src/icons.tsx` contains Docker's whale logo with its shape unaltered. It is a trademark of
Docker, Inc., is not Nex artwork and is not covered by CC BY 4.0. Docker's
[trademark guidelines](https://www.docker.com/legal/trademark-guidelines/) require its approval for logo use and do not
allow composite marks.

### Google logos

`web/public/google/` holds the Google Drive icon, unchanged, and the G of the **Sign in with Google** button, drawn as
a PNG from Google's own SVG with its shape and colors unchanged. They are Google's trademarks and artwork, and Nex
Controller uses them only to name Google's service. Sources and rules are in the
[Google icons README](../web/public/google/README.md).

### Guest operating system logos

`web/public/guest-os/` holds logos that identify the operating system of a guest. Each has its own copyright and
trademark terms, listed with its source in the [guest OS icons README](../web/public/guest-os/README.md).

## Open questions

These points are not settled. Nothing in this document clears them for redistribution.

### Rights to distribute

- OpenZFS: it is an open legal question whether prebuilt CDDL-1.0 kernel modules may be distributed in the same image
  as the GPL-2.0 Linux kernel. Building the modules into the image was a technical decision, not clearance for
  external redistribution.
- `nex-gpu-reset`: this layer is not cleared for external redistribution. The obligations in its section have to be met
  first.
- Device firmware and microcode: it is not confirmed that the terms of every included file permit shipping it in a
  signed, read-only image. Each package's exact version and license files still have to be recorded in the component
  manifest, and the source and notice delivery path has to be tested for `non-free-firmware`. Published development
  builds already contain these packages, so the same points are open for those builds.
- Docker logo: Docker's approval is needed, or the icon has to be replaced, before external distribution.
- Google logos: the terms for this artwork have to be reviewed before an external release. An official public download
  does not permit redistribution.
- Guest operating system logos: many have unresolved copyright or trademark terms, and some restrict redistribution.
  The guest OS README names each one.

### Source and notices

- Whole ISO: the complete component manifest, the firmware and notice review and a tested source delivery path have to
  be checked for each release. This includes the base Debian installer and the combined GTK setup binary.
- Patched libvirt and `ovmf`: delivery of the corresponding source to recipients is outstanding.
- Controller image: the complete corresponding source, notices and delivery path for its Debian packages have to be
  checked before the image is shared.
- Controller bundle: the matching Debian musl source is not in the bundle, only the package identity and notice.
- Controller bundle and image: the Go module license files are in `go-modules/` and the npm licenses in
  `third-party-notices.txt`. The module list of a built bundle binary has not been inspected.
- `nex` console modules: only license files at module roots are copied. Licenses of incorporated code in subdirectories
  and file headers, such as the data tables in `tview`, `tcell` and `x/text`, have not been checked. The copied notices
  have not been verified in a finished image.
- Docker packages: the vendored Go modules have not been reviewed one by one.
- npm dependencies: `third-party-notices.txt` does not list the npm dependencies of the web packages.

### Licenses not recorded here

- `vlan` (host image): its Debian copyright file has not been inspected.
- `lvm2` and `lvm2-lockd` (`nex-cluster` layer): not reviewed in this document.
- `go.yaml.in/yaml/v3` 3.0.5 (linked into Core): not reviewed in this document, and its license file is not among the
  notices that `nex-core-local` installs.
