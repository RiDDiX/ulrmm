# Encrypted backups and recovery

This guide covers encrypted storage, the extra capture modes, restoring files, disk export and recovery media. The backup setup itself is in [Client system images](CLIENT_IMAGING.md).

The functions need server, dashboard and agent `1.16.12.2026` or later. They are limited to superusers, and changes and recovery actions need HTTPS and the two-factor code.

> **Not tested on real systems yet:** disk capture and restore on Windows and macOS hardware, and ZFS. Run a full test restore on spare hardware before you rely on them.

## From the first backup to a tested restore

1. Open the device's **Backups** tab, choose **Policy & schedule**, pick the target and a schedule, and save. [Client system images](CLIENT_IMAGING.md) explains the settings.
2. Choose **Backup now** and wait until the point is **Verified**. The server has then read the whole point back and compared it.
3. Restore one file to another folder with **Browse files** and open it.
4. Restore a whole point to a spare disk or a virtual machine and start it. Only this shows that the system comes back.
5. Turn on the alerts for failed, missing and unverified backups, and repeat steps 3 and 4 after larger changes.

**A backup on the same server or disk as its source is not enough.** Keep a second copy of the image folder together with the database backup in another place. `backup.sh` does not include the images.

## Encrypted storage

Open a saved backup policy, or a target in the targets table, and choose **Storage protection**. **Enable encrypted storage** applies to future backups. Existing points stay as they are and remain readable. If both the policy and its target are set, the policy decides. The target can only make it stricter: its longer or `compliance` lock and its narrower deduplication scope apply, and a zero-knowledge target refuses a policy with central escrow.

| Encryption key | Who can open the backups | Use it when |
| --- | --- | --- |
| **Central escrow** | The server keeps the key and opens points by itself | Scheduled checks and restores must work without a person |
| **Zero knowledge** | Only someone with the passphrase or key file | The server must not be able to read the backups on its own |

With **Zero knowledge**, the passphrase has at least 16 characters, or you choose a key file. **A lost passphrase or key file cannot be recovered, and neither can the backups made with it.** Keep a copy away from the server. Choose **Unlock** under **Storage protection** of the policy or target, or under **Details → Backup key** on a point. The server can use the key for up to 900 seconds; **Extend unlock** starts that time again without a gap, **Lock now** ends it earlier. Closing the recovery window locks a key that was unlocked there, unless a job of this point still reads with it; the time limit then ends the session. **A backup waits until the key is unlocked**, also one from a schedule, so use central escrow for backups that must run unattended.

The server also needs the key to check a new point, which reads all of it. A check that is not done when the key locks waits and goes on at the same place after the next unlock. A large point can need several unlocks before it is verified. The hourly integrity check reads the blocks of a locked key only while it is unlocked; until then it checks that the files are there and complete.

Each 2 MiB block is encrypted on the device with AES-256-GCM. The other settings:

- **Deduplication scope** decides which devices share identical blocks: `device`, `site`, `tenant` (one client) or `global`. `global` can reveal that two clients store the same content. Use it only for clients that trust each other.
- **Durability**: `Checkpoint batch` syncs blocks to disk in groups and is faster. `Per chunk` syncs each block.
- **Rotate the key for future backups** starts a new key. Older points keep theirs, so keep the old passphrase as long as those points exist. Changing the encryption between central escrow and zero knowledge does the same. The next backup of each device then uploads all data again, because points of different keys share no blocks: check the free space on the target first.

An older server version cannot read encrypted points. Before an update, back up the database, the image store and `local_settings.py`, which holds the keys that protect the escrow key.

### Retention lock

| Lock | Before the period ends |
| --- | --- |
| `governance` | A superuser can release the lock of a point with a reason, which goes to the audit log |
| `compliance` | Nobody can shorten the period in the dashboard or the API |

A superuser is also needed to lower the protection of future points: turning encryption off, leaving zero knowledge, or a shorter or weaker lock in a policy or on a device. A change of tags, groups or sites that would do this is held until a superuser confirms it.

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

- File rules are relative to the source, one per line, for example `docs/**` or `*.tmp`. They never apply to the source itself. A backup whose rules leave nothing fails.
- **Files and folders** stays on the file system of the source. Add another mount as a source of its own. Links and Windows junctions are saved as links and not followed. Files that exist only in the cloud, such as OneDrive placeholders, are left out.
- **Bare-metal disk** without a snapshot needs a disk that is not in use: unmounted, with no active swap.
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

- Links, device files and similar special entries are not offered. Owners, permissions and times are kept; the setuid and setgid bits are removed. A restore of the whole disk keeps all of it.
- From a disk image of a Windows device, files come back without their Windows owner, permissions and attributes such as hidden or read-only. They take the permissions of the target folder. Choose a folder that only the right people can open. File points of Windows devices keep owner and permissions.
- Extended attributes that the target file system cannot hold are left out. The job shows how many.
- A large file that changed while a running Linux system was saved is stored twice. The later copy is offered.
- Names that are not UTF-8 are shown with a replacement character. Download the folder that holds them. Only Linux devices accept such a folder.
- File points list up to 5 million entries. In a disk image, one folder selection or search covers up to 250,000 entries.
- ext2, ext3 and ext4 are read directly. XFS, Btrfs, NTFS and FAT need `qemu-img` and the libguestfs Python binding in the server's Python environment. The standard installation and the Docker images do not include them.

## Check and export a disk

Choose **Restore → Verify / export P2V** on a verified point. **Verification & export** offers three actions:

| Action | Result | Needs on the server |
| --- | --- | --- |
| **Scrub blocks** | Reads all blocks of the point and checks them | |
| **Verify boot** | Starts the point in a virtual machine without network and keeps a screenshot | the packages under [Restore test](#restore-test) |
| **Export disk** | Writes the disk as `raw`, `qcow2`, `vhdx` or `vmdk` | `qemu-img` for all formats except `raw` |

**Verify boot** proves that the system starts. It does not prove that its applications work. With a locked key, a scrub can check only the structure, and its result shows after the next unlock. **A scrub that finds damaged or missing blocks marks the point as failed**, so it is no longer offered for a restore; other points that use the same block are marked too.

**Exports and downloads are decrypted files on the server.** They are removed 24 hours after they are ready, or at once with **Delete export**. A job that does not finish ends after 7 days. While a job reads a point, the point cannot be deleted, and retention keeps it. Set another lifetime in seconds in `ulrmm/local_settings.py`:

```python
RECOVERY_EXPORT_TTL_SECONDS = 14400
```

A download that is already running does not stop when the key is locked or the file expires.

## Restore test

A restore test starts the newest verified point of a device in a virtual machine, on a schedule and without a click. Turn it on with **Restore test** in a backup policy or on one device: the number of days between two tests, from 1 to 90. `0` is off, and off is the default.

1. Install the packages. The Docker image has them already; on a standard installation run:

   ```bash
   sudo apt install --no-install-recommends qemu-system-x86 ovmf mtools dosfstools e2fsprogs fdisk fakeroot
   ```

   For Windows devices also set up [KVM](#windows-needs-kvm).

2. Set **Restore test** in the policy, for example to 7 days.
3. The first test starts within a minute when no backup of the device is running. Read the result in the **Backups** tab of the device under **Performance & Diagnostics**, or in the **Restore test** column of the **Backups** page.

| Result | Meaning | Alert |
| --- | --- | --- |
| **Passed** | Linux allowed logins, or Windows answered the power button | Ends an open alert |
| **Failed** | The point could not be restored, the restored Linux system did not start, Windows stopped with a stop code, or its recovery environment started instead of it | **Restore test failed** |
| **Inconclusive** | No clear answer, for example no sign of life from Windows or a raw disk image, or an error on the server | No |
| **Not possible** | The point cannot be started here; the text says why | No |

A passed test shows that the system starts. **It does not show that its applications work.** Restore a system by hand from time to time as well.

What can be tested:

- Live backups of Linux devices. The server builds a disk from the backup and starts it. This copy differs from the backup in a few points: it has one more systemd unit that reports the start, mounts that are not on the disk are optional, and swap files, two newer ext4 features and extended attributes over about 1 KiB are left out.
- Disk images of Linux systems that show a login prompt on the serial console. Without one the result is **Inconclusive**.
- Live backups of Windows devices, with [KVM](#windows-needs-kvm). The server starts the system disk as it is in the backup and changes nothing in it; other disks are left out. It presses the power button about once a minute. When Windows then shuts down or goes to sleep, it runs and the test is **Passed**. The screenshot shows the last picture before that. Pictures need QEMU 7.1 or newer: Ubuntu 22.04 has an older one, so its tests end without a picture.
- Not at all: Windows Server Backup, macOS, single volumes, ARM devices, disk images with LUKS or BitLocker, and Windows devices with Linux on the same system disk.
- Points with a zero-knowledge key are never tested on a schedule, because the server does not hold the key. Use **Verify boot** while the key is unlocked, and extend the unlock until the job has ended: the server first builds the disk of a live backup.

What it costs:

- One test runs at a time. The server needs 3 GiB of free memory, for Windows 5 GiB. On top of the imaging reserve it needs free disk space: for a live backup of Linux twice the data of the point plus 1 GiB, for Windows and disk images 4 GiB.
- **During a test decrypted data lies on the server** in `private/recovery`: the whole disk of a live backup of Linux, else what the system wrote while it ran. It is readable by the service user only. It is deleted at the end of the test, and after a crash by the next cleanup within a minute.
- With `/dev/kvm` a start is quick. Without it the processor is emulated: a small Debian took from two minutes to twenty on a busy host. Windows never starts without KVM. It sets up the devices of the virtual machine first and gets up to one hour.

### Windows needs KVM

Without a usable `/dev/kvm` the result is **Not possible**, and the test is tried again after an hour. The server needs an x86-64 processor; on ARM the answer is always **Not possible**. `ls -l /dev/kvm` shows whether the server has it. If it is missing, turn on virtualization (Intel VT-x or AMD-V) in the firmware; when the server is a virtual machine itself, turn on nested virtualization on its host.

On a standard installation give the service user access and restart the worker:

```bash
sudo usermod -aG kvm "$(systemctl show -P User celery)"
sudo systemctl restart celery
```

With Docker, add `compose.kvm.yml`:

```bash
echo "KVM_GID=$(stat -c %g /dev/kvm)" >> .env
docker compose -f compose.yml -f compose.kvm.yml up -d
```

Every later `docker compose` command needs both files, or `COMPOSE_FILE=compose.yml:compose.kvm.yml` in `.env`. Add your `compose.override.yml` or `compose.ip.yml` to that list when you use one: Compose no longer loads it by itself.

What a Windows result means:

- `Windows did not answer the power button`: look at the screenshot. A sign-in screen means that Windows runs but ignores the button. Windows Server does so while nobody is signed in, unless the policy **Shutdown: Allow system to be shut down without having to log on** is on. A power plan that sets the button to **Do nothing** has the same effect.
- `Windows stopped with code 0x7B on every storage controller`: Windows starts only the storage driver it used before. The server tries virtio, SATA and NVMe. A system behind Intel RST or VMD needs its own driver, so the server cannot test it. This is no fault of the backup.
- `Windows stopped with code 0x…`: any other stop code fails the test and raises the alert.
- `Windows did not start; its recovery environment did`: the boot manager could not load Windows, for example because boot files are damaged. This fails the test and raises the alert. One healthy setup ends the same way: virtualization-based security in **Mandatory** mode refuses a machine without a hypervisor of its own, and the test machine has none. Leave **Restore test** off for such devices.
- `The boot manager started a small system from memory`: a feature update waits for a restart, or the recovery environment lies on the Windows volume. No alert. Restart the device, back it up and test again.
- `The system switched itself off, and not because of the power button`: most often the boot manager found neither Windows nor a recovery environment. The screenshot shows its message.

### Repetition and evidence

A failed test is repeated as soon as the device has a newer verified point. Missing packages, no KVM, too little memory or space or too few free inodes, and an unreachable storage are tried again after an hour. A passed **Verify boot** of the newest point counts as a test. Screenshots need the right to restore images and a two-factor code; the newest 5 per device are kept, and the results for 400 days.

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

The script needs a static `busybox`, ISOLINUX, SYSLINUX, `grub-mkimage` with the x86-64 EFI modules, `xorriso`, mtools, dosfstools, `cpio`, `file`, kmod and libfaketime. Copy the four files `recovery.iso`, `vmlinuz`, `initrd` and `recovery.exe` to the server and make them readable for the service user. The media starts on x86-64 only and is not signed for Secure Boot.

### Create and use a profile

1. Choose **Restore → Delta / full restore** on a verified point to open the **Recovery Center**. Enter the target disk as the recovery system sees it, for example `/dev/vda` or `\\.\PhysicalDrive0`.
2. Keep **Rapid delta restore** to write only blocks that differ. A new or larger disk also needs **Allow full write on a new or larger target**. A smaller disk or one with another sector size is refused.
3. For different hardware, turn on **Repair the restored OS for different hardware** and enter the partition numbers, or the Windows drive and driver packages. A separate `/boot` is found through the `/etc/fstab` of the restored system. Driver packages are loaded and checked before anything is written to the disk.
4. Enter the SHA-256 fingerprint of the API's TLS certificate, a lifetime and the number of uses. The media accepts only this certificate, so a renewed certificate needs a new profile.
5. Choose **Create profile**, then download the **Linux live ISO**, the **WinPE ADK bundle** or the **iPXE script**. The bundle's `build.cmd` needs a Windows machine with the Windows ADK and its WinPE add-on.
6. Start the target from the media. It asks you to type `RESTORE` and the device name before it writes. On WinPE it takes all volumes of the target disk offline first and stops when another program holds one. Test the restored system before you use it.

This command shows the fingerprint for step 4; replace the host name:

```sh
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

**Unattended restore overwrites the disk without asking on the machine.** It must be bound to a MAC address or a device group. Media files contain an access token: keep them private and choose **Revoke** in **Recovery profiles** when the work is done.

## If something does not work

| Message | What to do |
| --- | --- |
| `A block of this point is damaged or missing.` | Check the storage of the target, then restore from another point. The next backup stores the data again |
| `A restore or recovery job of this image is in progress` | Wait for the job, or let it expire |
| `The source or target device moved to another client or was removed.` | Start the restore again from the current client |
| `Unlock this backup key first.` | Open **Details → Backup key** on the point and unlock it |
| `The API service is not in the nginx group www-data.` | Run `update.sh`, or update the API image in Docker |
| `This filesystem requires the isolated libguestfs appliance.` | Add the libguestfs Python binding and `qemu-img`, or export the disk |
| `cannot lock … on the target disk` | A program in WinPE uses a volume of the target disk. Close it, for example a console window in that drive, and start again |
| `… is in use by a mount, LVM, RAID, ZFS or a virtual machine` | Stop what uses the disk, or choose a source that has a snapshot |
| `download stalled` | No data came for 2 minutes. The client tries again by itself for 10 minutes; check the network after that |
| `Install these packages on the server: …` | The restore test needs them, see [Restore test](#restore-test) |
| `Waits for a running restore test.` | One start runs at a time. The job begins by itself |
| `Install qemu-img.` | Install the QEMU tools, or export as `raw` |
| `Linux recovery base not built on this server.` | Build the media files as described above |
