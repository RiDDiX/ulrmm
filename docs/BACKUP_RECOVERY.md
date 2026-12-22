# Encrypted backups and recovery

This guide covers encrypted storage, the extra capture modes, restoring files, disk export and recovery media. The backup setup itself is in [Client system images](CLIENT_IMAGING.md).

The functions need server, dashboard and agent `1.16.12.2026` or later. They are limited to superusers, and changes and recovery actions need HTTPS and the two-factor code.

> **Not tested on real systems yet:** disk capture and restore on Windows and macOS hardware, and ZFS. Run a full test restore on spare hardware before you rely on them.

## Encrypted storage

Open a saved backup policy, or a target in the targets table, and choose **Storage protection**. **Enable encrypted storage** applies to future backups. Existing points stay as they are and remain readable. If both the policy and its target are set, the policy decides. The target can only make it stricter: its longer or `compliance` lock and its narrower deduplication scope apply, and a zero-knowledge target refuses a policy with central escrow.

| Encryption key | Who can open the backups | Use it when |
| --- | --- | --- |
| **Central escrow** | The server keeps the key and opens points by itself | Scheduled checks and restores must work without a person |
| **Zero knowledge** | Only someone with the passphrase or key file | The server must not be able to read the backups on its own |

With **Zero knowledge**, the passphrase has at least 16 characters, or you choose a key file. **A lost passphrase or key file cannot be recovered, and neither can the backups made with it.** Keep a copy away from the server. Choose **Unlock** under **Storage protection** of the policy or target, or under **Details → Backup key** on a point. The server can use the key for up to 900 seconds; **Extend unlock** starts that time again without a gap, **Lock now** ends it earlier. **A backup waits until the key is unlocked**, also one from a schedule, so use central escrow for backups that must run unattended.

The server also needs the key to check a new point, which reads all of it. A check that is not done when the key locks waits and goes on at the same place after the next unlock. A large point can need several unlocks before it is verified. The hourly integrity check reads the blocks of a locked key only while it is unlocked; until then it checks that the files are there and complete.

Each 2 MiB block is encrypted on the device with AES-256-GCM. The other settings:

- **Deduplication scope** decides which devices share identical blocks: `device`, `site`, `tenant` (one client) or `global`. `global` can reveal that two clients store the same content. Use it only for clients that trust each other.
- **Durability**: `Checkpoint batch` syncs blocks to disk in groups and is faster. `Per chunk` syncs each block.
- **Rotate the key for future backups** starts a new key. Older points keep theirs, so keep the old passphrase as long as those points exist.

An older server version cannot read encrypted points. Before an update, back up the database, the image store and `local_settings.py`, which holds the keys that protect the escrow key.

### Retention lock

| Lock | Before the period ends |
| --- | --- |
| `governance` | A superuser can release the lock of a point with a reason, which goes to the audit log |
| `compliance` | Nobody can shorten the period in the dashboard or the API |

Neither lock protects against someone with direct access to the database or the disk. Keep a separate copy of important backups.

To lock the files on storage that supports it as well, name your own Python function in `local_settings.py`: `ULRMM_IMAGING_WORM_BACKEND = "package.module.function"`. It is called with `image`, `until` and `mode` when a point is locked. If it raises an error, the point is not accepted.

## Capture modes

**Storage protection → Snapshot and capture** selects what a policy saves. Every mode except the existing native method needs encrypted storage.

| Capture mode | Source | Example |
| --- | --- | --- |
| **Existing native method** | As described in the platform guides | |
| **Bare-metal disk** | A whole disk | `/dev/sda`, `/dev/disk2` |
| **Partition or volume** | One partition or logical volume | `/dev/vg/data`, `C:\` |
| **Files and folders** | One folder or file | `/srv/data`, `C:\Data` |

- File rules are relative to the source, one per line, for example `docs/**` or `*.tmp`.
- **BitLocker / LUKS**: `Unlocked logical volume` saves the readable content. `Raw encrypted blocks` saves the locked form, so a restore needs the original BitLocker or LUKS key.
- **Degraded writer** (Windows VSS) stops the backup by default when an application writer reports a problem.
- **Encrypted streaming cache** limits the disk space used on the device, 512 MiB by default.

Put commands for databases and other applications into the policy's hooks, see [Hooks](CLIENT_IMAGING.md#hooks).

## Restore files

1. Open the device's **Backups** tab and choose **Browse files** on a verified point. For a zero-knowledge point, unlock the key first under **Details → Backup key**.
2. In **File browser**, choose the partition and open the folder, or search in it.
3. Select entries. **Download file** or **Download tar.gz** saves them to your computer. **Restore to agent** sends them to a device of the same client.

For a restore to a device, choose what happens with existing files: `skip`, `rename`, `overwrite` or `custom_target_dir`. An empty destination uses a private folder in the agent's temporary directory.

A worker prepares each download, one at a time. Find it under **Verification & export**.

- Links, device files and similar special entries are not offered.
- A large file that changed while a running Linux system was saved is stored twice. The later copy is offered.
- Names that are not UTF-8 are shown with a replacement character. Download the folder that holds them. Such a folder cannot be sent to a device.
- File points list up to 5 million entries. In a disk image, one folder selection or search covers up to 250,000 entries.
- ext2, ext3 and ext4 are read directly. XFS, Btrfs, NTFS and FAT need `qemu-img` and the libguestfs Python binding in the server's Python environment. The standard installation and the Docker images do not include them.

## Check and export a disk

Choose **Restore → Verify / export P2V** on a verified point. **Verification & export** offers three actions:

| Action | Result | Needs on the server |
| --- | --- | --- |
| **Scrub blocks** | Reads all blocks of the point and checks them | |
| **Verify boot** | Starts the image in a virtual machine without network and keeps a screenshot | `qemu-system-x86_64`, and OVMF for UEFI images |
| **Export disk** | Writes the disk as `raw`, `qcow2`, `vhdx` or `vmdk` | `qemu-img` for all formats except `raw` |

**Verify boot** proves that the system starts. It does not prove that its applications work. With a locked key, a scrub can check only the structure.

**Exports and downloads are decrypted files on the server.** They are removed after 24 hours, or at once with **Delete export**. Set another lifetime in seconds in `ulrmm/local_settings.py`:

```python
RECOVERY_EXPORT_TTL_SECONDS = 14400
```

A download that is already running does not stop when the key is locked or the file expires.

## Restore a whole disk

A restore from recovery media **overwrites the target disk**. Check the device name on the machine itself before you start.

### Prepare the media files once

The server needs the Linux base image and the Windows client in `recovery-media` next to its ISO folder, on a standard installation `/rmm/api/ulrmm/ulrmm/private/recovery-media`. `RECOVERY_MEDIA_DIR` selects another folder. The release does not include these files.

Build the client in the agent repository:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o recovery ./cmd/ulrmm-recovery
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o recovery.exe ./cmd/ulrmm-recovery
```

Then build the media in the server repository, on a Linux machine with the kernel you want to use:

```sh
bash riddix/scripts/build-recovery-linux.sh "$(uname -r)" recovery recovery.exe recovery-media
```

The script needs a static `busybox`, ISOLINUX, SYSLINUX, `grub-mkimage` with the x86-64 EFI modules, `xorriso`, mtools, dosfstools, `cpio` and libfaketime. Copy the four files `recovery.iso`, `vmlinuz`, `initrd` and `recovery.exe` to the server and make them readable for the service user. The media starts on x86-64 only and is not signed for Secure Boot.

### Create and use a profile

1. Choose **Restore → Delta / full restore** on a verified point to open the **Recovery Center**. Enter the target disk as the recovery system sees it, for example `/dev/vda` or `\\.\PhysicalDrive0`.
2. Keep **Rapid delta restore** to write only blocks that differ. A new or larger disk also needs **Allow full write on a new or larger target**. A smaller disk or one with another sector size is refused.
3. For different hardware, turn on **Repair the restored OS for different hardware** and enter the partition numbers, or the Windows drive and driver packages.
4. Enter the SHA-256 fingerprint of the API's TLS certificate, a lifetime and the number of uses. The media accepts only this certificate, so a renewed certificate needs a new profile.
5. Choose **Create profile**, then download the **Linux live ISO**, the **WinPE ADK bundle** or the **iPXE script**. The bundle's `build.cmd` needs a Windows machine with the Windows ADK and its WinPE add-on.
6. Start the target from the media. It asks you to type `RESTORE` and the device name before it writes. Test the restored system before you use it.

This command shows the fingerprint for step 4; replace the host name:

```sh
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

**Unattended restore overwrites the disk without asking on the machine.** It must be bound to a MAC address or a device group. Media files contain an access token: keep them private and choose **Revoke** in **Recovery profiles** when the work is done.

## If something does not work

| Message | What to do |
| --- | --- |
| `Unlock this backup key first.` | Open **Details → Backup key** on the point and unlock it |
| `The API service is not in the nginx group www-data.` | Run `update.sh`, or update the API image in Docker |
| `This filesystem requires the isolated libguestfs appliance.` | Add the libguestfs Python binding and `qemu-img`, or export the disk |
| `Install qemu-img.` | Install the QEMU tools, or export as `raw` |
| `Linux recovery base not built on this server.` | Build the media files as described above |
