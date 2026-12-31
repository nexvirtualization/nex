# Nex Controller image

This directory builds the virtual machine image that Nex Core deploys as Nex Controller. The image has a read-only
system disk, built from Debian 13 packages plus the Controller, its web UI, API reference and matching source. All
Controller data lives on a separate data disk.

`build-controller-bundle.sh` in the same directory builds the other form of the Controller, a tarball that installs on an
existing Linux machine. `scripts/build-controller-bundle.py` runs it.

Read [licensing](../docs/LICENSING.md) before you distribute an image.

## Build

You need Docker and Python 3.11 or newer. The output directory must be empty.

```sh
python3 appliance/build.py --version VERSION --sequence N --output dist/controller-image
```

`--sequence` is the release sequence number stamped into the image and defaults to 0. `--docker` names a different
Docker command, for example a wrapper script that uses `sudo`. The default output is `dist/appliance`, which is where
the ISO build expects it. See the [installer README](../installer/README.md) for the full build order.

The build regenerates `dist/nex-source.tar.gz`, compiles the Controller and UI in a pinned container, and runs
`image/build.sh controller`. It writes:

| File | Content |
|---|---|
| `controller-system.img` | The system disk |
| `vm-image.json` | SHA-256, root hash, size and the matching `update-publish.py --payload` argument |
| `components.tsv`, `controller-sources/` | Installed packages, their versions and source accounting |
| `nex-source.tar.gz`, `LICENSE`, `NOTICE`, `ARTWORK-LICENSE.md` | Source and license files |

To publish the image as an update, pass it to
`scripts/update-publish.py publish --payload vm-image:controller=FILE`. Its SHA-256 in the signed release manifest is
the only integrity check. The image has no signature of its own.

## The virtual machine

| Disk | Content |
|---|---|
| `system-<sha256>.img` | Read-only system disk: a boot partition, an erofs root and its dm-verity data |
| `controller-data.qcow2` | Mounted at `/var`. Holds `/var/lib/nex-controller` and `/etc/nex-controller`. |

The VM boots with UEFI and with Secure Boot off, because the image is unsigned. The defaults, which are also the minimum,
are 2 virtual CPUs, 4096 MiB of RAM and a 32 GiB data disk. The guest never runs `apt`. Nex Core replaces the whole system
disk to update it.

Nex Core reads the Controller image's SHA-256 from `/usr/share/nex/core-local/controller-image.sha256`.
The installer puts the image at `/var/lib/nex/payload/<sha256>/controller-system.img`. To use another image,
get its SHA-256 from trusted release metadata, place it in the directory named for that hash and run as root on the host:

```sh
/usr/lib/nex/core-local-setup configure --address ADDRESS --storage DIRECTORY --bridge BRIDGE \
  --controller-image-sha256 SHA256
systemctl restart nex-core-local
```

### First boot

Nex Core gives the VM a cloud-init NoCloud seed with its network settings and `/etc/nex-controller/bootstrap.json`, which
holds the administrator password and a TLS certificate and key made for this deployment. `firstboot.py` then:

1. Installs the TLS files and sets the guest's `root` password to the administrator password.
2. Starts the Controller on HTTPS port 8443 and checks that it answers with the expected certificate.
3. Deletes the plaintext password, the bootstrap file and the cloud-init cache and logs, and disables cloud-init.

The Controller stores only a hash of the password. If a step fails, the bootstrap files stay in place, readable by root
only, so you can find the cause. The image contains no default password.

### Updates

Nex Core updates the Controller by swapping the system disk:

1. Check that the VM is the one Nex Core deployed and that the data disk copy will fit.
2. Shut the guest down through its guest agent, and copy the data disk.
3. Start the VM with the new system disk and wait up to 10 minutes for the UI to answer.
4. Keep the previous system disk and the data copy until the next update.

If the new image does not become ready, Nex Core restores the data copy and the previous image. It forces a guest off only
in that case, and only the failed new image. If the previous image does not come back either, the VM stays stopped and the
update reports `needs_attention`. Repeating an interrupted request continues it.

The data copy uses reflinks where the filesystem supports them. On ext4 it is a full copy, and a restore copies it again,
so twice the used size of the data disk has to be free. The update refuses to start without that space.

`nex-controller` in the guest starts the same update from its console: `nex-controller check`, `nex-controller update` and
`nex-controller status`.

## Back up and restore the Controller

`/usr/lib/nex/host-recovery` on the Nex Core host exports and restores the Controller's data. It works through libvirt and
the guest agent, so the VM has to be running.

### Export

```sh
sudo /usr/lib/nex/host-recovery export --vm CONTROLLER_UUID \
  --archive /secure/controller-state.tar.gz \
  --state-dir /var/lib/nex/core-local/vmhost --storage-dir /selected/vm/storage
```

`--storage-dir` is the VM storage directory the Controller was deployed to. The Controller service is stopped during the
export and stays stopped. Start it again when you are ready.

The archive contains private keys, password hashes and sessions. Encrypt it and move it off the host. An archive from an
export that failed is not a backup.

### Restore

The replacement VM must run the same Nex source version as the original, and must be empty: no sites, clusters, hosts or
other management data. To prepare one on a clean host that has no Nex identity yet, write a deployment request to a JSON
file with mode 0600 and run, with `nex-core-local` stopped:

```sh
sudo /usr/lib/nex/core-local-setup prepare-recovery --request-file /root/recovery.json
```

The request uses the fields of `DeployRequest` in `internal/localcore/service.go`, without `site_name`.

Stop the original Controller first and make sure it cannot start again. It may still be running even if it does
not respond. Two Controllers must never run with the same identity.

```sh
sudo /usr/lib/nex/host-recovery restore --vm REPLACEMENT_UUID \
  --original-vm ORIGINAL_UUID --original-stopped-and-excluded --original-external \
  --replace-empty-controller --archive /secure/controller-state.tar.gz \
  --state-dir /var/lib/nex/core-local/vmhost --storage-dir /selected/vm/storage
```

| Flag | Meaning |
|---|---|
| `--original-stopped-and-excluded` | You confirm that the original is stopped and cannot come back. Required. |
| `--original-external` | The original was on another host. Without it, the tool checks that the original is shut off on this host and turns off its autostart. |
| `--replace-empty-controller` | Allows overwriting a replacement that has been started but holds no management data. |

The restore checks the archive's paths, required files, checksums and source version before it overwrites anything. The
Controller stays stopped afterwards. Network settings are not in the archive, so give the replacement the original's
address or DNS name before you start it.

Inside the guest, `/usr/local/lib/nex/controller-recovery` runs the same export and restore directly.

## Checks

```sh
python3 -m unittest discover -s tests -p test_appliance_build.py
python3 -m unittest discover -s tests -p test_host_recovery.py
```

These cover bootstrap input, archive safety and the recovery commands against stand-ins. They do not boot the image or
test a restore on a real hypervisor.
