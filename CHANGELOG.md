# Changelog

Notable changes to Nex, newest first. Versions follow [Semantic Versioning](https://semver.org/).
`0.11.0-pre1` is the first supported release.

## [Unreleased]

## [0.11.10-pre1] - 2027-01-02

### Minor Feature

- **Storage.** The Storage page is now one list you can sort, filter and group. Open a repository in the list to see its VMs, host access and source details, and use the buttons on each row for common actions. The ISO list can be sorted and filtered by repository, and you can drop an ISO file on it to start an upload. Storage also has a new icon.
- **Nested virtualization.** Let a VM run its own VMs with Host passthrough. Update every host first so all hosts can read the VM's shared-storage recovery record.
- **Google Drive backups.** Core streams VM disks directly from the snapshot, so the host no longer needs space for a copy of the largest disk.

### Bug Fixes

- **VM creation recovery.** Creating a VM on shared storage with network adapters now clears its **Needs attention** state automatically once the host confirms the change with the cluster master.

## [0.11.9-pre1] - 2027-01-02

### Minor Feature

- **Backups.** Stop a running VM or application backup from **Activity & settings** without interrupting other backups or changing the schedule.
- **Backups.** Core reads VM disks in parallel. Google Drive uploads adapt to connection speed and run alongside verification. Live tasks and backup runs show how long each step takes.

### Bug Fixes

- **Google Drive.** Concurrent first backups share the cluster folder in a new repository. Nex still lists backups across existing folders with the same name.
- **Backups.** When several backups start together, Core retries snapshot confirmation if another task updates the cluster record, avoiding a premature **Needs attention** alert.

## [0.11.8-pre2] - 2027-01-01

### Minor Feature

- **Shared networks.** Give an untagged LAN one name across the cluster. Under **Networks** → **Register network**, choose **Shared Network** and select an existing bridge on each host. Search by host, bridge or NIC. Nex checks connectivity without changing your bridges. Update Nex Controller and every host before creating the first shared network.

### Bug Fixes

- **VM copies.** Selecting **No network** leaves that adapter out of the copy. Nex checks the chosen bridge again before connecting a copy. Older snapshots keep their saved network choices when the VM’s settings have changed.
- **VM moves.** Moving a VM no longer triggers a false missing-VM alert on the original host or hides other VMs during a status check.
- **Recovery.** After an HA restart, Workloads shows the VM’s power state on its new host while the original host finishes cleanup.
- **Network readiness.** Networks shows **Checking** during a test and **Unknown** when your permissions hide bridge details. Expired reports no longer count as proof of connectivity. A disabled bridge is unavailable even when its cable is connected.
- **Placement and restores.** Nex checks every shared adapter during a move and prevents imports onto removed networks. A restore leaves out a new adapter if its link fails during the copy and explains why in the run details.
- **Cluster changes.** Removed networks stay removed when the master changes. Ejecting a host releases its restore reservations and removes its bridge assignments. If it rejoins, select its bridges again.
- **Application addresses.** On a shared management LAN, Nex checks for conflicts with host addresses and existing application addresses, including DHCP leases the application keeps during an edit.
- **VM console.** The last line and cursor stay clear of the focus border, including in full screen.
- **VM hardware.** Saves now confirm when Core applies the changes. If a VM has no reported IP address, Workloads shows the VM or guest agent status.
- **Network details.** The rename form opens in front of the details panel. Nex checks multiple hosts at once so a slow host no longer holds up every bridge check.
- **Uplink detection.** Automatic detection for an untagged cluster network (VLAN ID `0`) ignores NICs that reach the master only through a tagged VLAN.

## [0.11.7-pre1] - 2027-01-01

### Bug Fixes

- **Secure Boot can be switched on or off on any storage.** This now works for VMs on shared iSCSI, and for VMs created with Secure Boot off. Shut the VM down first.

## [0.11.6-pre1] - 2027-01-01

### Bug Fixes

- **VM changes show why they failed.** The task shows the host's reason and identifies any earlier task holding the VM. You can edit the VM again as soon as Core confirms the rollback.
- **Safer disk and device changes.** A failed edit leaves a disk offered to a running guest attached. Core checks the guest's network adapters and CD drives before reporting a rollback and removes only unused files and volumes it created.
- **Secure Boot recovery.** Core now refuses unsupported Secure Boot changes on shared iSCSI before editing the VM. It releases earlier refusals when it can confirm the VM stayed unchanged and resumes interrupted firmware changes on local storage.
- **Safer retries.** Retrying an edit preserves existing TPM and firmware data when Core cannot confirm who created it.

## [0.11.5-pre1] - 2026-12-31

### Miscellaneous

- **Get Nex Controller from the website.** The download section now has a Nex Controller card with the current version and a command you can copy to install it on a Linux VM you already have.
- **Pre-release warning on the website.** The download section now says that Nex is a pre-release and should not be used in production.
- **No packaged source code.** Nex Core, Nex Controller, the public demo, the installer ISOs and the source download of each release no longer carry a copy of Nex’s source. The source download now holds third-party source only. **Source code** now opens the public repository on GitHub.

## [0.11.4-pre1] - 2026-12-31

### Bug Fixes

- **Changing a disk to SATA.** A VirtIO disk can move to SATA on a VM with CD drives. Before, the host refused the change because the disk and a CD drive took the same slot. Delete the VM's snapshots before you move a VirtIO disk to SATA.
- **Backups and snapshots after disk changes.** A backup or snapshot of a VM whose disk was added later or moved to another bus now restores every disk to its place. Before, the restore could be refused or put two disks' contents in each other's place.
- **Changes the host refuses.** The task fails right away and says the VM keeps its previous settings, and the VM can start. The Core log has the host's reason. **Start** now says when it is waiting for an unfinished change.

## [0.11.3-pre1] - 2026-12-31

### Bug Fixes

- **Clearer notices.** Pop-up notices are shorter and link to the task when there is one. A VM that is still shutting down no longer raises an error; Nex tells you only if the guest does not shut down.

## [0.11.2-pre1] - 2026-12-31

### Minor Feature

- **Automatic iSCSI space reclamation.** Thin or sparse LUNs that support UNMAP can reclaim space when a guest runs TRIM or Nex removes a disk or snapshot volume. Shared LVM disks keep their full space reservation in Nex.

## [0.11.1-pre1] - 2026-12-30

### Minor Feature

- **Faster restores from Google Drive.** Nex downloads large backup files over eight connections at once, because Google can limit the speed of each one.

## [0.11.0-pre2] - 2026-12-30

### Minor Feature

- **Hosts & cluster** shows cluster totals and each host’s resource use, apps and VMs in one panel. Select a row to inspect a host. Open **Updates** to manage releases or **Cluster settings** to manage members and high availability, rename the cluster, move it or remove it.

### Bug Fixes

- **Updates** asks before changing a host’s release channel and preserves its custom update server. If the source changes or stops reporting, choose again after the next report.
- Host totals exclude expired disk readings and count each ZFS pool once per host. Missing app reports and unchecked releases show as **Unknown**.
- Filtering hosts in large clusters is faster.
- Long **⋮** menus stay within the window. Closing a confirmation returns keyboard focus to the previous control, and Escape closes one panel at a time.

## [0.11.0-pre1] - 2026-12-30

### Major Feature

- **Back up to Google Drive.** Update Nex Controller and every host, then choose **Google Drive** in **Backups** → **Repositories** → **Add repository**. For each VM backing up at once, leave room on its host for the largest disk image.
- A Google Drive policy schedules at most two runs a day, and each VM gets a new full backup about once a month.
- If Google Drive is full, or Google's daily upload limit is reached, new backups stop with a clear message. Restores still work.

### Minor Feature

- **ZFS scrub results in the storage drawer.** The storage drawer shows when each pool was last scrubbed and what was found.
- **An application stopped for a backup starts again sooner.** It starts once its folders are copied, before the upload, on every kind of repository.

### Bug Fixes

- A VM created with **+ VM** or **Create VM here** on a host now gets the recommended CPU. It got **Host passthrough**, which can stop it moving live to other hosts.
- The create VM wizard warns again when a host was offline and left out of the recommended CPU, and updates the CPU when that host comes back.
- **Keep this CPU when hosts change** is back in a stopped VM's **Hardware** tab, below **CPU model**.
- The create VM wizard now says correctly what happens to a VM's CPU when you add hosts.
- Nex Core hosts never ran the monthly ZFS scrub or TRIM. Updated hosts now run both, one pool at a time.
- A ZFS pool with disk errors or damaged data now shows **Needs attention** in **Storage** and on **Cluster overview**, on every host.
- **Replace disk** stays available while a pool is being scrubbed.
- **Operational health** no longer warns about storage when a healthy ZFS pool is only on a host other than the master.
- The VM delete dialog warns that all snapshots will be deleted, even when keeping disks. If the response is lost, confirming again in the same dialog retries the original request.
- Activity keeps the percentage in place and shows transfer speeds consistently when the host clock is slightly ahead.
- Select **Back** while waiting for Google approval to choose a different app file.
- Cancelling Google Drive setup keeps keyboard focus in **Repositories**.
- Google Drive keeps earlier backups when a newer backup's manifest is unavailable. Nex also checks for changed disks before publishing, cleans up failed uploads and opens restore previews faster.
- Google Drive registrations show the account and folder reported by Google. Retrying a rejected backup schedule now shows why it failed.
- Google Drive backups stay protected after a change of master. Nex checks uploaded filenames before finishing a backup, clears late uploads after cancellation and scans Drive less often when removing expired backups.
- Google Drive sign-ins work only for the selected account and folder. Nex releases unused sign-ins when a registration finishes or a repository is forgotten.
- Forgetting a backup repository now also removes its password or key from a host that never finished connecting to it.

### Miscellaneous

- From this version on, updates keep existing hosts and Controllers working without a reinstall. An older install may have to be reinstalled.
