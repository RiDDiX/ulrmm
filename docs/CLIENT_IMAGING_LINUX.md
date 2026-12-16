# Linux system images

The Linux agent detects the system disk and reports the source disk identifier, firmware mode, sector size, capacity, and recovery requirements to ULRMM. It uses one of two methods:

- **Live backup** (`linux-files-v1`): the running system is backed up on schedule, without a reboot. This is the default when the device meets the requirements below.
- **Offline disk image** (`linux-offline-disk-v1`): a whole-disk image taken in a maintenance window. The device tab shows "Live backup unavailable:" and the reason when only this method fits. Start the same ULRMM agent binary from trusted recovery media after the installed OS has shut down. It takes an exclusive read-only handle to the authorized disk and runs the offline filesystem and boot-layout checks before it streams any image bytes.

## Live backup

Requirements: x86-64 or arm64 Linux with only ext4, FAT and swap on the system disk, and one of these boot setups:

- **UEFI**: GPT system disk, FAT EFI system partition and a valid DMI product UUID.
- **BIOS** (x86-64): GPT or MBR system disk with a valid DMI product UUID. MBR disks may use primary partitions only. GRUB in the gap after the MBR or in a BIOS boot partition is supported.
- **Device-tree firmware** (arm64 boards with u-boot, such as the Radxa ROCK 5B+): a serial number in `/proc/device-tree/serial-number`. Boards have no DMI, so the device UUID is derived from that serial number. The system disk must be NVMe, SATA or USB; boards whose system disk is an SD card or eMMC are not supported yet.

Outside UEFI the backup also holds the disk area before the first partition, where the boot code lives, and every system disk partition without a file system, such as a BIOS boot partition. Together they may hold at most 64 MiB. A GPT system disk needs the standard table: entries at LBA 2, at most 16 KiB of them. LVM, Btrfs, XFS and LUKS system disks have no supported backup yet, with either method. Restoring needs x86-64 recovery media: UEFI arm64 backups are stored and verified, and arm64 recovery media follows in a later release; BIOS and device-tree board backups restore with the x86-64 media.

The device tab lists every volume:

| Kind | Backup |
| --- | --- |
| System, always included | Every local file system on the disk that holds `/`, `/boot` and the EFI partition. An `x-systemd.automount` entry such as `/boot/efi` or `/config` is mounted for the backup. |
| Extra volume | Other local disks, for example `/media/frigate`. Tick them in **Back up** to include them. Each backup reads every ticked volume in full, so a multi-terabyte recordings disk means a full read every day. |
| Not mounted | A local fstab entry that is not mounted right now. It can be ticked; a backup then fails until it is mounted. |
| Network storage, not backed up | CIFS, NFS and other network shares. Back them up on the server that holds them. |
| Not supported | The reason is shown next to the volume. |

The backup reads files while the system runs. A file that changes while it is read is read again; if it still changes, it is stored as read and counted under "Changed while read" on the point. Files that change together, such as a database and its journal, can come from different moments. Stop such services or dump their data with a scheduled script shortly before the backup window, for example the SQLite backup API into a second file. Snapshots that give one point in time for all files follow in a later release.

If a volume ticked on the device is missing or not mounted at backup time, the backup fails with the reason, for example "Selected volume ... is not mounted." Older backups stay and are not removed by retention. A volume named by a backup policy that a device does not have is skipped on that device and shown on the point. While offline capture is paired, the device's own schedule uses the offline method, and a backup with ticked volumes fails until you unpair or untick them.

The stream is cut into the server's 2 MiB blocks. Unchanged files reuse their blocks, so a daily backup stores only what changed. New profiles use gzip level 1, which also compresses the alignment padding.

## Hooks, readiness and power

Hooks run as root. Before-the-snapshot hooks run right before the agent starts its file reader. A live backup has no snapshot, so after-the-snapshot hooks run once the reader has started, before the data is uploaded, and files can already be read while they run. Stop services and dump databases in a before-the-snapshot hook, and start them again in an after-the-backup hook, which always runs. See [Hooks](CLIENT_IMAGING.md#hooks) for the rules.

| Check | Passes when |
| --- | --- |
| `method.linux-files-v1` or `method.linux-offline-disk-v1` | The method is ready. Otherwise the detail gives the reason, for example an unsupported layout. |
| `linux.tools.base` | `lsblk` and `blkid`, and `dumpe2fs` when the device has an ext4 volume, are found through `PATH`. A missing tool is a manual step with the install command of the package manager found: `apt-get install -y util-linux e2fsprogs`, `dnf install -y util-linux e2fsprogs`, `zypper --non-interactive install util-linux e2fsprogs` or `pacman -S --noconfirm util-linux e2fsprogs`. Automatic setup installs no packages. |
| `smart.source` | No disk reports a health or SMART warning. It blocks backups only when the SMART check is set to abort. |

The file reader always uses the idle I/O class, and with priority **Background** it also runs at nice 10. A power supply of type `Battery` whose scope is not `Device` counts as a battery; a mains or USB supply that is online counts as AC, and a device without a battery counts as on AC.

## Reference configuration

| Component | Linux offline capture |
| --- | --- |
| System | x86-64 Linux, UEFI, GPT, one directly partitioned ext4 root. |
| Boot | FAT EFI System Partition with the bootloader, plus any same-disk ext4 `/boot`. The whole-disk image preserves the bootloader files, initramfs, partition UUIDs, filesystem UUIDs and persistent mount references. |
| Disk identity | Valid DMI product UUID and a stable whole-disk `/dev/disk/by-id` identifier. |
| Filesystem and application consistency | Shut down the installed OS and applications cleanly. Leave the source partitions unmounted and swap inactive in the recovery environment. Linux rejects an ext4 partition that needs journal recovery. |
| Restore | Use a fresh disk with equal byte capacity and logical sector size. Boot in the original UEFI mode. If the firmware lost its boot entry, use the restored EFI loader through firmware setup. The QEMU fixture uses the standard `EFI/BOOT/BOOTX64.EFI` path and disposable OVMF variables. |

| Layout | Support |
| --- | --- |
| ext4 | Offline with the above layout. Same-disk ext4 data partitions are included. |
| FAT EFI partition | Included with the offline disk. |
| LVM and LUKS | No supported capture. |
| XFS and Btrfs | No supported capture. |
| RAID and multiple disks | RAID across disks has no supported coordinated capture. Only the system disk is imaged: mounts on other local disks, network shares and swap on other disks are left out and listed as "Not included" in the device's backup scope. `/`, a separate `/boot` and the EFI partition must be on the system disk. The check resolves `UUID=`, `PARTUUID=`, `LABEL=` and `PARTLABEL=` sources and their `/dev/disk/by-*` links, accepts swap files, skips bind mounts and `noauto` entries without `x-systemd.automount`, such as the installer's optical drive. A label that several partitions share is refused. Data on the left-out disks needs its own backup. On other hardware, attach those disks or mark their fstab entries `nofail` from the recovery media before the first boot; without `nofail` the system stops in emergency mode, and `x-systemd.device-timeout=10s` shortens the 90-second wait for each missing disk. |
| BIOS, Secure Boot and physical hardware | The offline method needs UEFI; live backup also covers BIOS machines and device-tree boards. Secure Boot and physical hardware need acceptance on the actual configuration. |

A disk image includes unallocated blocks and may expose remnants of deleted data. Network transport uses HTTPS. Verify the encryption configuration at the backup destination before enabling the policy. A clean offline reboot gives a filesystem-consistent disk, with application consistency depending on each application's shutdown behavior.

## Prepare the recovery media

Use a trusted x86-64 Linux rescue image with Python 3.11 or later, util-linux, e2fsprogs and udev. For an internal-network-only policy, provide iproute2, the WireGuard kernel driver and the required VPN configuration. The normal agent build publishes `ulrmm-agent-v<version>-linux-recovery-amd64.tar.gz` with the Linux agent and [ULRMM recovery helper](../riddix/scripts/ulrmm_image_recovery.py) together. Obtain the bundle from your ULRMM server's build output. Unpack it into a temporary directory, run `sha256sum -c SHA256SUMS` there and install the two verified files as root-owned regular files under `usr/bin` and `usr/lib/ulrmm` in the media's root. Replace both files when rebuilding the media for an update. Obtain supporting packages and security updates from the rescue distribution. The installer ISO performs unattended installation. A recovery image requires a separate live boot with no automatic source mounting or swap activation. Rebuild the recovery media from the bundle of each new agent version; an older helper may refuse a system that the current agent accepts.

For the source and target, boot rescue mode with the kernel argument `ulrmm.recovery=1`. At the rescue console, confirm the selected disk.

```sh
python3 /usr/lib/ulrmm/ulrmm_image_recovery.py --identify capture --disk-id "$disk_id"
```

## Restore a live backup

1. Prepare a blank target disk. It must be at least the size shown in the restore dialog and use the source's logical sector size. The original disk carries the same file system IDs, so keep it detached while the restored disk boots.
2. Choose **Restore → Authorize offline restore…** (**Restore…** for users who are not superusers) on the point and use **Check all blocks** first. A live restore starts writing before the whole point has been read, and this check finds damage before anything is written.
3. Boot the target into the recovery media with `ulrmm.recovery=1`. The media needs Python 3.11 or later, util-linux (`sfdisk`, `lsblk`, `wipefs`, `blkid`, `blockdev`, `mount`), e2fsprogs, dosfstools, udev, the kernel driver of the target disk (for example NVMe) and, for the boot entry, `efibootmgr`. Run `--identify restore --disk-id "$target_disk_id"` and enter the reported size and sector size in **Restore**, together with the target device, its DMI UUID and disk ID. Complete the two-factor prompt.
4. Run the recovery command from [Linux whole-disk restore](CLIENT_IMAGING.md#linux-whole-disk-restore) without `--staging-dir`. It checks that the target is blank and that the recovery media can create the recorded file systems, then asks for the phrase `RESTORE <transfer> <disk>`. It recreates the partitions and file systems with their original IDs, writes the files, checks the block digest, runs read-only `e2fsck` and `fsck.vfat`, creates the EFI boot entry and, when the source had none, copies the boot loader to the fallback path `EFI/BOOT`. fstab entries of volumes that were not restored, such as extra disks and network shares, get `nofail`, so the system boots without them.
5. Boot the restored disk. Extra volumes are kept in the backup but are not written by a disk restore; restoring files and folders from a point follows in a later release.

The helper refuses a target that is not blank and never wipes a disk itself. If a restore stops part-way, the target already holds partitions with the source's IDs: clear only that target with `wipefs -a /dev/disk/by-id/<target disk id>` before you start again.

### BIOS machines

Follow the steps above; the recovery media may boot in BIOS or UEFI mode. After it recreates the partitions, the helper writes the recorded boot area: the disk area before the first partition, except the new partition table, and the partitions without a file system. It reads both back and compares them, then restores the files. It runs no `grub-install` and creates no firmware boot entry, because the disk boots through its own boot loader.

After a BIOS restore on Debian or Ubuntu, `grub-pc/install_devices` in debconf still names the old disk, so a later `grub-pc` upgrade may not reinstall the boot code. Run `dpkg-reconfigure grub-pc` once on the restored system and select the new disk.

### Device-tree boards

A board restore runs on an x86-64 machine with the board's disk attached; no arm64 recovery media is needed.

1. Power off the board and take out its disk. Restore onto a blank disk of at least the size shown in the restore dialog with the same logical sector size, for example the board's own disk once it is cleared with `wipefs -a`.
2. Attach the disk to an x86-64 machine, in an M.2 slot or a USB adapter, and boot that machine from the recovery media with `ulrmm.recovery=1`. Attach only this one disk with the board's IDs. A USB adapter that reports 4096-byte sectors for a 512-byte source is refused.
3. Choose **Restore → Authorize offline restore…** (**Restore…** for users who are not superusers) on the board's point. Select the x86-64 machine as the target device, with that machine's DMI UUID and the disk ID. Complete the two-factor prompt.
4. Run the recovery command as above. The helper writes the recorded disk head, including the boot loader copy some boards keep there, and restores the files.
5. Put the disk back into the same board and power it on.

The boot loader in the board's SPI flash is firmware; it is not part of the backup and stays on the board. Boards installed from the same image carry the same disk and file system IDs: a restored disk also boots in a twin board and brings the other board's host name and agent identity with it, so always put it back into the same board.

Recovery media older than this release stops before it writes anything, with "Boot the recovery media in UEFI mode." or "The point layout has an unsupported format." Rebuild the media from the current bundle to restore BIOS and board points.

## Capture and restore with the offline method

1. Open the device's **Backups** tab. Review the capability report, choose compression and the transfer network, and request a backup or give the device a schedule. A scheduled point waits for the recovery boot.
2. After a clean shutdown, boot the recovery media and verify the disk identity displayed by preflight. Choose **Details → Capture access…** on the waiting point. Use the direction-specific URL and token displayed there.
3. Run the following on the recovery system. Provide the token on standard input through a file owned and readable only by root. For internal-only transfers change to `--network-mode internal --interface wg0`. For a private CA add `--ca /path/to/ca.pem`.

```sh
ulrmm-agent imaging-capture --url "$transfer_url" --image "$image_id" \
  --target "$agent_id" --disk "$disk_id" --network-mode internet < "$token_file"
```

4. Check **Verified** on the selected image. If a transfer fails, keep the source disk unchanged and offline before retrying an interrupted transfer.
5. Follow the [restore access, staging and readback procedure](CLIENT_IMAGING.md#linux-whole-disk-restore). Restore runs from trusted recovery media even when the old agent and disk are unavailable. Keep the original machine disconnected when restoring its identity. After boot, verify the user login, file data and ownership, and the existing agent's secure check-in. If the server no longer accepts the saved credentials, use the normal ULRMM agent enrollment procedure.

For unattended recovery-window capture, the [paired offline poll command](CLIENT_IMAGING.md#unattended-offline-capture) passes native jobs and their scoped credentials to `/usr/bin/ulrmm-agent`. Native restore needs a separate staging filesystem with free space for one complete raw disk. The recovery helper validates all retrieved blocks and the assembled raw image, rechecks the live grant and disk, then compares the disk readback hash before reporting completion. It retries each request up to five times after a network error or an HTTP 502, 503 or 504 reply.

## Reference acceptance

The disposable QEMU 10.0.13 x86-64 fixture used OVMF, a Debian 13 kernel (`6.12.117+deb13-amd64`) and a minimal userspace. It had one unencrypted 256 MiB virtio disk with 512-byte logical sectors, GPT, a FAT ESP with the fallback loader and an ext4 root. The installed agent reported its layout over authenticated HTTPS. The capture ran the Linux agent from recovery and used gzip and the native block formats. Both raw image SHA-256 digests matched their respective source disks.

| Check | First point | Follow-up point |
| --- | --- | --- |
| New compressed bytes stored | 182,006,332 | 4,205,626 |
| Raw SHA-256 | `b55a5670a734f692ada5e9b8d1e12288b76a7f1df1fa5b47beba110a46a8bc42` | `6bfe1d6c5fc7d850dda11a6b324cfa1142375f7c1980fbfdbfc7650320d306ce` |
| Restore and boot | Whole-disk readback matched and UEFI boot succeeded from a blank replacement disk | Whole-disk readback matched and UEFI boot succeeded from another blank replacement disk |
| File states | Original content verified, old file present, new file absent | Changed content and new file verified, old file absent |
| User and modes | Account session ran as UID/GID 1000 and read the file at mode 0640 | Account session ran as UID/GID 1000, changed file at mode 0640 and new file at mode 0600 |
| TTY login | Wrong password rejected, temporary test password accepted | Wrong password rejected, temporary test password accepted |
| Agent reattachment | ULRMM accepted the HTTPS agent inventory from the replacement disk | ULRMM accepted the HTTPS agent inventory from the replacement disk |
| Fresh secure enrollment | Existing-record HTTPS verification | Signed deployment enrolled a new device, TLS NATS accepted its NKey, and sealed RPC returned `pong` |

The original fixture had a locked password field. In the supplementary password test, the restored root filesystems were booted with a separate QA initramfs and a QEMU snapshot. A salted temporary password hash was bind-mounted over `/etc/shadow` from tmpfs. BusyBox `getty` and `login` authenticated the restored account on the serial TTY, where both file checks passed again. Both raw disk hashes stayed unchanged. The test covered the restored user account and shell access with a QA password. The fixture does not use PAM or store a usable password hash in either backup.

The server rejected the restored agent token with HTTP 401 after revocation, then accepted the replacement disk's inventory after a fresh ULRMM REST credential was issued. This exercised the TLS agent inventory endpoint on the existing device record.

The separate secure enrollment test started the actual Linux agent on a QEMU snapshot of the follow-up disk. The lab signed an expiring one-use deployment and used the normal `-m install -enroll` and `-m svc` entry points. ULRMM registered an active Sec2 identity, issued a token family and rendered the broker configuration with the new NKey. The isolated broker authenticated that NKey over TLS 1.3. A real Sec2 request from the server received the agent's sealed `pong` response. The minimal fixture launched the service entry point directly and used a new device record. Distribution-specific systemd supervision and mTLS client certificates require separate acceptance.

To repeat the test, use a disposable UEFI VM with the reference layout and make two files readable by a dedicated test user. Record the user ID, group ID, modes and SHA-256 checksums. Capture the first point. Boot the test VM, modify one file, delete the other and create a new file. Record the new values, shut down cleanly and capture the follow-up point. Keep the original VM offline during restore. For each point, restore to a separate blank disk with fresh OVMF variables, boot that disk alone, log in as the test user, and compare `id`, `stat`, `sha256sum` and the expected deletion state with the external record. Verify that the server registers a fresh agent inventory from the replacement disk.

To exercise failure paths, interrupt an upload after the server records an offset and retry the point with the source unchanged. Use a disposable backup store to test full storage and damage a required block before restoring. The recovery helper must stop before it opens the target disk for writing when a block is missing or corrupt. Try restore access from a user without the Restore permission and confirm that no grant is issued. On the internal-only path, remove the WireGuard peer while a direct route exists and confirm the receiver observes no internal-only payload on that route.

In the reference lab the native upload recovered from an interruption at 2,097,152 bytes and both older points remained verified. The native collector refused the source while its root partition was mounted and matched the whole-disk hash after unmounting it. The TLS receiver in the WireGuard test received the initial tunnel payload and the explicitly internet-enabled retry. It received zero internal-mode payloads after the direct route became the fallback.

A separate QA point with a damaged required block failed during staging, and the blank target's SHA-256 remained unchanged. The Linux API returned HTTP 507 for a full, isolated 1 MiB filesystem, retained the previous verified point, and verified the retried point after space was freed. An authenticated dashboard user without Restore permission received HTTP 403 when requesting a restore grant.

## Technical references

- UrBackup Linux client 2.5.31 offers kernel/device-mapper snapshot workflows, and its server supports incremental image chains. The Linux installer detects LVM and Btrfs and offers the applicable snapshot methods. A volume snapshot leaves GPT, the ESP and boot-critical partitions outside that volume to a separate capture mechanism. [UrBackup Linux 2.5.31 release](https://github.com/uroni/urbackup_backend/releases/tag/2.5.31client) · [Installer snapshot selection](https://github.com/uroni/urbackup_backend/blob/9e6b1c3e4baa4dca05262a1c0940ccd9a36a41dd/install_client_linux.sh#L499-L575) · [Server administration manual](https://www.urbackup.org/administration_manual.html)
- Clonezilla Live 3.3.3-37 uses Partclone 0.3.50 and saves used filesystem blocks while the source is unmounted. ULRMM uses that offline consistency model and preserves the whole disk for the supported layout. The larger read is traded for preserving on-disk boot layout and allowing byte-for-byte readback. ULRMM does not distribute Clonezilla or Partclone. [Clonezilla release notes](https://clonezilla.org/downloads/stable/release-notes.php) · [Clonezilla limitations](https://clonezilla.org/)
