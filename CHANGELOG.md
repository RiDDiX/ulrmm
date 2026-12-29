# Server changelog

## 1.29.12.2026 (2026-12-29)

- security: Django 5.2.20 closes an SQL injection (CVE-2026-132092). A user whose role may manage reports could read and change any table of the database through the data query of a report. Reports now also refuse a field name with a percent sign or a double quote. Update soon.
- security: MeshCentral 1.3.3. Up to 1.2.4 it accepted any number of wrong 2FA codes, now it blocks after 10 in 10 minutes. It downloads its agent files from GitHub after the update, about 106 MB; until that is done the install of a new device can fail.
- security: Go 1.27.5, Python 3.12.16, NATS 2.14.11, pip 26.2.2, sqlparse 0.6.1, klauspost/compress 1.20.2, and nginx 1.30 in the Docker image. The first update takes longer because Python, its packages and MeshCentral are installed again.
- security: charts in reports no longer use orjson, which has open holes without a fixed version. A chart that shows raw timestamps as labels shows them with nine decimals now.
- alert mails were not sent when the name of a device, client, site or check held a line break. The same goes for a report mail with such a file name.
- ntfy: a message with a long title with umlauts or other special characters was not sent.
- update.sh installs MeshCentral again when only its pinned packages changed. Before, such a change never reached an existing server. It stops at the start when jq cannot be installed.
- backup.sh leaves out the agent files that MeshCentral downloads itself, about 57 MB per backup.
- Docker: wrong passwords at the MeshCentral login could block the server's own connection to MeshCentral for 30 minutes.
- backup uploads that arrive gzip compressed need about a third of the memory.

## 1.25.12.2026 (2026-12-25)

- import: policies, alert templates and a device's own checks, tasks and patch policy arrive switched off and wait for a review; before, they ran as soon as the first agent enrolled. Devices imported earlier whose agent is not here yet wait as well. **Switch on at once what is switched on over there** keeps the old way. See [What waits for a review](README.md#what-waits-for-a-review)
- import: an alert template that runs a script on the server arrives switched off in any case. The import created it without the two-factor code its own page asks for
- import: onboarding tasks are created disabled. They ran a second time on every device that was already set up
- import: clients, sites, scripts, URL actions, templates, policies and roles whose names repeat or differ only in upper and lower case came as one entry, and rights and assignments of one went to the other. Each one now comes with its number over there behind the name
- import: default value, required and hidden marks of custom fields, hidden scripts, favorites, the block of the dashboard login, the default server and workstation policy, author and date of notes and more than 100 exclusions of a policy or template are taken over
- import: text that is too long is left out and listed, never cut. Environment variables no script gets here, a permission that is two here and another monitoring type are listed too
- import: the preview names what is here already, what gets which policy or template, users disabled over there and users with single sign-on
- import: after a client or site was renamed here, a second import of the devices lost their site or moved them to a new empty copy, and they no longer linked
- import: renaming something here or on the old server no longer makes a second copy with the next import. The import remembers which entry of the old server is which one here, for everything it takes over, and what refers to a renamed one follows. The preview shows both names. An entry whose name is used here by another one of the same source is left out and listed. What an older release imported is matched by name once more, so something renamed before this update comes one more time
- import: the import runs in the background and no longer has to fit into one request. The page shows how far it is and finds it again after a reload. Until it ends nothing else changes the source. After a restart of the server in the middle the source is free again within about 2 minutes, before it took up to 6. `POST /importers/sources/<id>/import/` now answers 202 with the id of the run, `GET /importers/sources/<id>/runs/<run>/` has its progress and report
- import: the last 20 reports of each source are kept, stored encrypted, with every entry that was left out. Before, the page showed the first 200 of a part until it was reloaded. An import that failed or was cut off keeps the report of the parts it finished
- import: a later import held a released device back again. An agent that enrolled during a release or an import could end up without the checks and tasks of its device
- import: the preview promised to complete policies that are switched on here, which the import then left alone, and did not name a policy whose alert template is left out
- import: a device excluded from an alert template over there was also excluded from a template of the same name made here
- import: two requests at the same time could write back an older state of the source, so that later runs no longer knew their own policies
- import: a number, date or checkbox field here takes no values of a field of the same name that has another type over there. A text ended up in a number field, and any text switched a checkbox on. Devices imported earlier follow with the next import
- import: a device excluded from an alert template still used it after it was linked
- import: uploads, refused files, links, releases and the start of an import are in the audit log
- `ulrmm_export.py` takes the hidden scripts along and names what is not in the file. Files of the version before are still read
- old agents that keep calling a reused name cost the server less: 100 of them about a tenth of a processor core, before up to 0.9. nginx keeps the answer for a connection without a client certificate for 10 seconds, so the mTLS mode **required** is in force for new connections of such agents after about 10 seconds
- nginx: agent connections to `/natsws` are no longer in the access log
- API: a worker process that starts again no longer loads all URLs first, which took most of the time of its first request
- docs: moving to ulrmm on the names of the old server, with a check before the switch, the way back and the limits, see [Importing from a file](README.md#importing-from-a-file); renewal of the Let's Encrypt certificate; what changing the names of a Docker installation means for its agents
- **Agent recovery** > **Mesh Agent** and the repair button in remote control wait up to 4 minutes for the answer. On a slow Windows device they reported a timeout after 60 or 90 seconds although the repair went through

## 2.23.12.2026 (2026-12-23)

- Updates: the notice at the top of the dashboard stayed after an update from a signed release, because it compared git commits. It now shows the newest signed release and goes away once that is installed. Commits without a release no longer show there
- Updates: after an update from a signed release, the **Web interface** tab under **What changes** listed the installed version as new
- `update.sh`: when **Update from git** failed after an earlier update from a signed release, the rollback put back older code than the one that ran before. It now restores a copy of the running code in every case

## 1.23.12.2026 (2026-12-23)

- **Restore test**: the newest verified backup of a device starts in a virtual machine on a schedule, with a screenshot, a result per device and an alert when it does not start. Set the days in the backup policy; it is off by default. It works for live backups of Linux and Windows devices and for disk images with a serial console. Standard installations need a few packages, see [Restore test](docs/BACKUP_RECOVERY.md#restore-test)
- **Verify boot** works for live backups of Linux devices too, and tries SATA and NVMe when a system does not start from a virtio disk
- **Restore test** and **Verify boot** start live backups of Windows devices: Windows has to answer the power button. This needs `/dev/kvm` on the server, 5 GiB of free memory, and with Docker the new file `compose.kvm.yml`, see [Windows needs KVM](docs/BACKUP_RECOVERY.md#windows-needs-kvm)
- **Commands and scripts for devices that are off**: they wait on the server and run once when the device is back, or never when they expire first. Agents need no update
- `restore.sh` closes the waiting commands of a backup, because they may have run since. After loading a database dump by hand run `manage.py hold_queued_commands`, see [Restore](README.md#restore) and [Docker Compose](README.md#docker-compose)
- **Evidence report** per client as PDF or HTML: patches, disk encryption, antivirus and firewall, local administrator password, verified backups and restore tests. What is not known is shown as Unknown. After the update patches stay Unknown until the first scan of each device, up to 8 hours
- disk encryption: Macs and Linux devices are read automatically, and every online device once a day at any hour. The encryption widget counts them now, so many Linux servers move from Unknown to Not encrypted
- patches: a security advisory without a severity, common in EPEL, shows the categories `security, severity not rated`. Approval rules treat it as Low, as before
- security check: Defender that never received signatures is named in the text of the check
- backups: the file list of a damaged or manipulated archive could use up the memory of the server
- Linux recovery helper: the fallback loader of openSUSE systems was copied without `grub.efi`
- patches: the time of the last complete scan is stored. A scan whose package index could not be refreshed does not count
- reports: a data query without `only` returned the secret columns of a model, for example the environment variables of a script. They are left out now
- reports: **Run now** by a superuser on the schedule of another user makes the same report as the planned run, with the rights of the owner
- Docker: the API image is about 160 MB larger because of the virtual machine for restore tests
- ISO builder: RHEL family images erased every disk of a machine. Without a disk name the installer now takes the only fixed disk, and asks when there are several. With disk encryption it stops there, because the question would have left the disk unencrypted
- ISO builder: the firewall was off on installed Debian systems, although the settings had it on. `ufw` cannot run inside the Debian installer; its rules are now set at the first start. Check systems installed before with `ufw status`
- ISO builder: RHEL, Rocky, AlmaLinux, Fedora and SUSE systems never enrolled when the first start could not reach the server. `rpm` reports a failed agent install as success, and the enrollment token was deleted. It is tried again now until it works. Build new images; the old ones keep the error
- ISO builder: a base image of another system, or a Windows image that is not 64-bit x86, is refused before the build. A Linux image without a known boot menu is refused too, because the installer would have waited for input
- ISO builder: full Debian images start unattended after 5 seconds. The boot menu started the speech installer before
- ISO builder: the disk space is checked before and during a download and a build. Canceling a build stops it and removes the partial file; an interrupted build is marked and cleaned up
- ISO builder: the build result says whether a plain copy on a USB stick starts. Debian, Rocky Linux and AlmaLinux images do, in BIOS and UEFI mode
- images: a download link whose point release the publisher has replaced goes to the newest one of the same version, with the checksum of the publisher. The links are updated to Debian 13.8, Rocky Linux and AlmaLinux 9.9 and 10.3 and Batocera 44
- images: **Verify** compares a file with its recorded SHA-256 and marks a changed file. Built images record their base image, versions and author, and show when their enrollment has expired
- images: checks, deletions and discarded builds are in the audit log, and roles limited to some clients see only the progress of their own images
- Linux installs: the folder with the enrollment token is readable by root only and is removed after the first start
- backups: another target can be made the default. The request failed with "storage target with this is default already exists". Leaving a default target with encryption needs a superuser and the two-factor code
- backups: **Start a new store** failed when points with a `compliance` lock were stored in the lost folder
- backups: a check waits when the storage is not reachable, instead of marking points as failed
- backups: a point that is being restored, exported or browsed is not deleted by hand or by retention
- backups: a scrub that finds damage marks the point as failed, and the next backup stores the damaged blocks again
- backups: a device whose settings would lose encryption or a lock through a change of tags, groups or sites keeps the old ones until a superuser confirms
- backups: a target with backup encryption was listed as "No application-layer encryption"
- backups: failed uploads no longer count against the quota of a device or a target
- backups: a missed schedule after a time change runs once, and a point uploaded for a deleted target is refused
- recovery: sending a folder from a backup to a device failed every time, because the agent refused the folder entry in the archive. It works with agents in the field too
- recovery: a push shows why it failed on the device, and how many extended attributes the target folder could not hold
- recovery: the file list of a point over 256 MiB is prepared in the background; the first request could take minutes
- recovery: exports and other jobs that stop are ended and their files are removed
- code signing: files up to 512 MiB can be uploaded, 100 MiB was the limit in nginx. A short outage of a cloud provider no longer ends a job. Run `update.sh`; sites with their own nginx file need the block for `/imaging/signing/`
- Linux recovery helper: a restore stopped after partitioning on rescue systems with util-linux before 2.39, for example Debian 12
- Linux recovery helper: a restore checks the free inodes and the file system features before it writes
- docs: new guide for the [ISO builder](docs/ISO_BUILDER.md), and the steps from the first backup to a tested restore in [Encrypted backups and recovery](docs/BACKUP_RECOVERY.md)

## 1.22.12.2026 (2026-12-22)

- backups, zero knowledge: a point that needs more than 15 minutes to read was never verified, because each unlock started the check again. The check now goes on where it stopped, and unlocking again extends the open session without a gap
- backups, Docker: the worker could not use a key that was unlocked in the dashboard, so points with a zero-knowledge key stayed unchecked
- backups: many readers at the same time could get the answer that an unlocked key is locked, and **Lock now** did not end a session that was still opening
- backups: blocks of locked keys used up the hourly integrity check, so other blocks were not read. For locked keys it now checks that the files are there and complete
- backups: a refused upload keeps its reason, such as a quota, the size limit or a full disk. A full disk no longer leaves parts of blocks behind
- recovery: file points of Linux devices with a file that changed while it was saved can be browsed again. The later copy is offered
- recovery: files above 48 KB on ext2 and ext3 can be restored from disk images
- recovery: test boots and storage checks whose worker stopped are marked as failed, waiting ones that got lost are started again, and a push is offered again when its answer did not reach the device
- recovery: reading a point with a key writes one audit entry per hour instead of one per block
- update.sh: an update from git deleted the signed files and the uploaded recovery drivers. They now stay; files already lost have to be signed or uploaded again
- backup.sh and restore.sh: signed files and the uploaded recovery drivers are saved and restored
- docs: the settings `ULRMM_IMAGING_WORM_BACKEND` and `ULRMM_IMAGING_AUDIT_ANCHOR`

### Changes in behaviour

- backups: **Synthetic full** is removed. It made a second entry with the same data, which took the place of a real point in the retention. Existing entries stay
- running key sessions end with the update; unlock the key again

## 3.16.12.2026 (2026-12-16)

- agents update to 2.16.12.2026
- software, Windows: uninstalling a program whose registry command has spaces but no quotes, such as `C:\Program Files\UrBackup\Uninstall.exe`, failed because `cmd.exe` cut the path at the first space. The agent now finds the program in the command and starts it itself
- software, Windows: the software list also holds the quiet uninstall command of a program. Uninstall commands over 8192 characters are stored empty instead of cut off
- software, Windows: the answer to an uninstall says that it was requested and points to the history of the device for the output. The audit log shows it as an uninstall command
- docs: new showcase images and PDFs, with a section on backups

### Changes in behaviour

- uninstalling software on Windows needs agent 2.16.12.2026 or newer. Older agents get an error that asks to update the agent first

## 2.16.12.2026 (2026-12-16)

- docs: new guides for encrypted backups and recovery (`docs/BACKUP_RECOVERY.md`) and for code and driver signing (`docs/CODE_SIGNING.md`)
- docs: the imaging guides, the README and the showcase follow the new device backup tab and the names Remote Control and Remote Tools
- no server code or database change and no new agent; the changes are in the dashboard

## 1.16.12.2026 (2026-12-16)

- agents update to 1.16.12.2026
- backups: encrypted storage. A policy can store new points with AES-256-GCM per block. The server keeps the key (escrow), or only a passphrase opens it and an administrator unlocks it for at most 15 minutes. Deduplication can be limited to a device, site, client or the whole installation. It needs an agent from this release; existing points stay readable and unencrypted
- backups: retention locks in two modes. Governance can be lifted with a reason, compliance cannot be shortened in the application. They do not protect against direct access to the database or the disk
- backups: policies can back up a whole disk, a partition or selected files, with exclusions and a limited local buffer
- recovery: administrators browse and search a verified point, download files or folders, push them to a device of the same client, export a disk as RAW, QCOW2, VHDX or VMDK, test-boot an image without network and create recovery media. Every action needs HTTPS and the two-factor code
- recovery: downloads, exports and push archives are built by a worker, one at a time, and sent by nginx. They are plain text on the server and are removed after 24 hours (`RECOVERY_EXPORT_TTL_SECONDS`) or with **Delete export**. A download that is already running does not stop when the key is locked or the file expires
- recovery: file points get an encrypted index of up to 5 million entries. Names that are not UTF-8 can only be downloaded through their folder
- signing: code and driver signing with an internal PKI, own certificates or an external provider, and a staged driver rollout that pauses on errors
- backups: the block cleanup no longer stops for a whole domain while one device waits for its next backup
- release: the workflow warns when the Gitea mirror is skipped because its token is missing

### Changes in behaviour

- migrations imaging 0013 to 0016. An older server version cannot read the new encrypted points
- `update.sh` writes the API site again, with the internal nginx location `/private/recovery/`
- Docker: the API image must be updated; its user is now in the group `www-data`, so nginx can read finished recovery files
- test boot and some disk formats need qemu and libguestfs on the server; without them the job says what is missing

### Known limits

- not tested on real systems yet: disk capture and restore on Windows and macOS hardware, ZFS, the Windows kernel driver (source only, not signed), Secure Boot enrolment and the external signing providers

## 2.14.12.2026 (2026-12-14)

- update: updating an installation older than 1.14.12.2026 stopped with "building nats-api ... failed. Nothing was changed.": the installed `update.sh` leaves out the new package of the block upload. The package now lives in `natsapi/ingest/`, which every `update.sh` already takes, and `update.sh` replaces itself before the build

## 1.14.12.2026 (2026-12-14)

- agents update to 1.14.12.2026
- backups: native backup blocks are uploaded in parallel. nats-api takes them under `/imaging/ingest/` behind nginx (socket `/rmm/api/ulrmm/ingest.sock`, in Docker `natsapi:9236`) and checks a short-lived token that the API signs for each transfer. The API offers it after `begin`; points in internal network mode, older agents and servers without a running nats-api listener keep the upload through the API one block at a time. `ULRMM_IMAGING_INGEST_STREAMS`, `ULRMM_IMAGING_INGEST_WINDOW` and `ULRMM_IMAGING_INGEST_LOOKUP` (defaults 4, 32, 256) set the parallel uploads, blocks in flight and lookup batch of an agent
- backups: new block files go into two levels of subfolders of their destination, named after the first four hex digits of the block id. Block files stored before stay where they are and are still read there; nothing is moved
- backups: a change of the compression or its level no longer starts the deduplication of a device over. Blocks are found by device, destination and transfer network only; the migration moves existing blocks to the new index where it can
- backups: the device quota and the target quota are checked while blocks are attached, not only when the backup starts. A point that would go over waits with "Waiting for a higher backup quota of this device or its target." and continues once a quota is raised
- backups: part uploads through the API no longer end with a 504 after 60 seconds; the API site gives `/imaging/transfers/` `uwsgi_read_timeout 300s`
- backups: new setting **Hold lock** (0-3650 days). A verified point is locked for that many days from its verification; the lock is set once and a later change of the setting never shortens it. Retention, the failed-point cleanup, the cleanup of deleted devices and a manual delete leave a locked point alone
- backups: deleting a verified point waits for the deletion delay (Global Settings -> **System Images**, 1-720 hours, default 24). Until then the point stays restorable, any user with Manage System Images on the device can cancel the deletion, and protecting the point cancels it too. The request is audited and sends a notification. A failed point is still deleted at once
- backups: two-factor confirmation is now also needed to save a policy or the device settings when the save lets retention keep less (lower keep last, tiers, hold lock or quota), to delete a policy, to confirm a held change that lets retention keep less, to create or delete a backup target or change its quota, to change the deletion delay and to acknowledge an abnormal change
- backups: a membership change that lets retention keep less is always held for confirmation, whoever made it
- backups: abnormal change. A verified native point with more than 3 times the median new data of the device's last five points on that target, and more than 20 % of its plain size, is marked and raises an error alert; retention of that device and target deletes nothing until a user acknowledges the point. `ULRMM_IMAGING_SUSPICIOUS_FACTOR` and `ULRMM_IMAGING_SUSPICIOUS_SHARE` set the two limits
- backups: every imaging audit event is also written to a hash chain. `python manage.py imaging_events_verify` checks the chain against the audit log, prints its head and exits with 1 on a break, an audit row without its event or an event whose audit row is gone
- backups: an hourly scrub reads stored blocks back, the oldest check first, for at most 10 minutes or 20 GiB per run (`ULRMM_IMAGING_SCRUB_SECONDS`, `ULRMM_IMAGING_SCRUB_BYTES`). A damaged block takes the corrupt path, a run stops with an error notification after 20 damaged blocks (`ULRMM_IMAGING_SCRUB_RETIRE_MAX`), and a notification says when the blocks of the kept points cannot be read within 30 days. The verification of a new point counts as a check. The Backups page shows the counts
- backups: unused blocks are removed hourly instead of every minute, the database row first and the file after it. A daily file sweep removes block files without a row that are older than two days, in both folder layouts; it never touches image files, the store marker or files it does not recognise, and counts those
- backups: the `parts/` answer lists the blocks the agent still has to upload (`unknown`), and the run counters keep the stage times, workers and streams of a parallel upload
- new Go dependency of nats-api: github.com/klauspost/compress v1.18.7 (zstd)

### Changes in behaviour

- the `nats-api` service runs with group `www-data`, so nginx can reach `ingest.sock`; `update.sh` writes the unit and the API site again
- Docker: `natsapi` mounts the images volume (`IMAGING_VOLUME`) at `/rmmimages`, read and write. A host folder must belong to uid 1000 as before
- an existing installation with backup devices keeps a hold lock of 0 days: the migration sets it in the Global default policy. A new installation starts with 7 days
- deleting a verified point takes effect after 24 hours by default, not at once
- a protected or locked point cannot be deleted (409); remove the protection first. A protected point of a deleted device is no longer removed after 30 days, and a locked one waits for the end of its lock

## 1.06.12.2026 (2026-12-06)

- agents update to 1.06.12.2026
- old agent removal: the remote-control repair after the removal now also works on Linux and macOS (agents from 1.06.12.2026 on), and a repair that worked is checked once more a few minutes later. A failed repair is still tried again about every hour for up to 7 days; only a missing remote-control agent ends it at once. At most 5 repairs run at a time
- old agent removal: the same-machine check reads the agents once per round instead of once per device
- import: the policy and alert template slots of a client or site, and the default alert template, are only filled with a policy or template the same run created; the result lists each slot it filled. Before, a policy that only had the same name here could be assigned, and a slot emptied here on purpose was filled again by the next run
- import: a check, task or alert template that an import created in a policy and that was deleted or renamed here no longer comes back; a new run adds only what could not be created before. Policies imported by an earlier release are no longer completed by a later run
- import: when a device links, its own policy and its exclusions from policies are applied only with a policy the same source created; otherwise they are listed with the device
- import: linking no longer fails when an agent reports a serial number that is not text, and filler or very short serial numbers no longer pick one of several agents with the same host name
- import: linking and enrollment match host names before they load inventory and device data, so they read less
- import: deleting a source and Link enrolled agents answer busy while the source is being read, imported, linked or its installers are being sent
- exporter `ulrmm_export.py`: a request that answers with a server error (5xx) or times out is sent again, up to 3 times; a script deleted on the other server between the list and its detail is left out. A live read leaves such a script out as well
- README "Importing from another RMM": what a second import run adds, when imported policies take effect, the remote-control repair on Linux and macOS, and the order for a source read from a file (remove the old agent before the ulrmm agent is installed)

## 2.02.12.2026 (2026-12-02)

- same code as 1.02.12.2026: its release build stopped at a network monitoring test that ran out of time on the build runner, so 1.02.12.2026 has no release assets. The test now gets enough time; nothing else changed

## 1.02.12.2026 (2026-12-02)

- network devices: every device has a type (printer, switch, router, firewall, access point, NAS, UPS, other); devices that already had a printer monitor become printers
- network devices: VLANs per site with VLAN ID, name, subnets and the device and agent types allowed in them, typed in or imported from the UniFi and OPNsense integrations. A device in a VLAN its type is not allowed in turns degraded and alerts through its network alert. An agent (server or workstation) in such a VLAN raises a VLAN alert; agents are checked every 15 minutes and notification routes get the source "vlan". For agents only addresses inside the site's VLAN subnets count, so laptops away from the site and container networks raise nothing
- printers: the printer monitor reads colour, type and class of every supply, the printer status and its error states (paper jam, no paper, door open, offline, service requested and others), model, serial number and the page counter (only when the printer counts in pages). Errors that stop printing count as an error, low supplies and warning states as a warning
- printers: one reading per supply and day is kept for 400 days; the supplies view shows the last 90 days, the last cartridge change, pages per day and an estimate of the days left
- printers: a printer that reports its levels only as "some left" no longer raises an error alert
- printers: table columns are read one at a time, so printers that answer only one value per request (seen on an HP OfficeJet Pro 9010) are read completely; before, they showed no supplies
- switches: the up/down port count covers all interfaces up to 512 per device; before, only the first 64 were counted
- installer: the self-signed certificate covers the dashboard, API and Mesh names and is reused only when it covers all of them; a check after the install tests the login path, and the summary names every address whose certificate the browser has to accept
- Docker: the names from `.env` reach `local_settings.py` and the Mesh site without touching other settings; self-signed certificates cover all three names; `HTTPS_PORT` works behind a reverse proxy
- settings: an empty `ALLOWED_HOSTS` or `CORS_ORIGIN_WHITELIST` stops the server with a message that names `local_settings.py`
- backups: an empty store folder created by another user (for example from a root shell) is replaced by a private one; a refused folder answers 409 with the reason instead of a 503, which the dashboard showed as a lost server
- README: accepting the self-signed certificate per name, the limits of `HTTPS_PORT` and a troubleshooting entry for "The server cannot be reached"

### Changes in behaviour

- a printer monitor also reacts to the printer's own error states: a printer that reports "service requested", "no paper" or a paper jam raises an error alert even when its supplies are fine

## 1.28.11.2026 (2026-11-28)

- agents update to 1.28.11.2026
- backups, Windows: new backup method without a staging disk. A Windows 11 or Server 2025 device (build 26100 or newer, GPT and UEFI) is backed up live from a VSS snapshot of its system disk and the selected volumes of other disks; nothing has to be set up on the device. The older method with a staging volume stays for devices that are not ready for the new one. Details and limits are in `docs/CLIENT_IMAGING_WINDOWS.md`
- backups, Windows: a device that becomes ready for the new method switches to it on its next poll; a waiting or uploading point of the older method is replaced by a point of the new one and the switch is audited
- backups, Windows: the server checks every point of the new method: all blocks and the seal, the partition table of each disk against the recorded layout, the boot sectors of the NTFS and FAT32 volumes and 32 files chosen at the start of the run
- backups, Windows: device and policy settings get a Windows group: leave out pagefile.sys, hiberfil.sys and swapfile.sys (on by default) and what happens when a VSS writer fails (warn or fail)
- backups, Windows: readiness checks for the VSS services, the shadow storage, BitLocker and the Windows build; automatic setup `safe` sets the shadow storage when it is missing or too small
- restore, Windows: the recovery helper restores a point of the new method to a blank disk of the same or a larger size, or one volume of another disk as the only partition of a blank disk; the volume is chosen in the restore approval
- backups, Linux: live backup of devices that boot without UEFI: BIOS with MBR or GPT, and boards that boot from firmware such as the ROCK 5B+. The boot area in front of the first partition and raw boot partitions are stored with the point and written back by the recovery helper
- backup store: blocks are compressed with zstd, empty ranges of a volume take no block, and the recovery helper asks for the block list of a point in pages
- a live backup whose agent stopped (crash, power loss) fails on the agent's next poll with "The agent stopped during the backup." and the device is free for the next backup at once; before, the point stayed uploading and held off new backups for up to 45 minutes
- **Cancel run** for a run whose agent no longer holds it ends the run at once or on the agent's next poll; before, it answered and changed nothing
- the recovery helper keeps a restore approval alive while it zeroes long empty ranges and writes the partition table last, so a restore that stops part-way leaves a disk without a table
- restore, Linux: an MBR disk whose last partition ends at the disk end can be restored to a disk of the same size
- new dependency: zstandard 0.25.0

### Changes in behaviour

- a file of your own named pagefile.sys, hiberfil.sys or swapfile.sys in the root of an NTFS volume is stored as zeros by the new Windows method while the setting is on
- volumes protected by BitLocker are refused by the new Windows method
- points of the new Windows method cannot be restored to a machine with a different disk controller type (SATA to NVMe or back) yet

## 1.24.11.2026 (2026-11-24)

- agents update to 1.24.11.2026
- backups: new Backups page with a Devices tab (policies, settings state, readiness, last verified point, next backup, stored size, alerts, current run and held change of every device, with filters) and a Policies tab. Setup, rights and upgrade notes are in `docs/CLIENT_IMAGING.md`
- backup policies: settings are resolved field by field over the Global default, client, site, device group and tag (with priority), assigned policy and device levels; the device tab shows where each value comes from and can reset a device value to the inherited one. Backup target, hooks and automatic setup can be enforced by a policy
- backup policies: a tag, device group or site change that would move a device's backup settings applies at once only for a user with Manage System Images on the device, and Run Script when hooks change; otherwise it is held until a user with those rights confirms or rejects it in the device tab or on the Backups page
- backup targets: Global Settings > System Images lists the backup folders as targets with client or site scope, a quota and a limit of backups at the same time; one global target is the default
- schedules: manual, daily, every N hours after the last verified point, calendar and cron schedules, backups when the agent starts or AC power is connected, a minimum spacing, catch-up once with a delay or skipping missed runs, backup and blackout windows and an optional stop at the window end
- retention: keep last plus hourly, daily, weekly, monthly and yearly tiers, protected points and a retention preview in the device tab; a quota per device and per target makes new backups wait and never deletes a point
- hooks: saved scripts run before and after the backup and the snapshot, with a timeout and abort or warn on failure. The script hash is pinned on save and a changed script suspends the hook until it is confirmed, a later save keeps that pin; saving and confirming hooks needs Run Script and a two-factor unlock. Environment values are never shown again, arguments and output only to users who may run scripts
- readiness checks from the agent and the server, with automatic setup `safe`, `all` or `off` and **Check now**; applied fixes are audited
- backup settings go to the agent as a versioned document that it acknowledges; the device tab shows synced, pending, refused or older agent
- backup runs with step, progress, log, warnings, hook results and **Cancel run**; an interrupted run sends its point back to waiting and the next run reuses the stored blocks
- backup alerts with the notification source Backups: failed runs, failures and interruptions in a row, no recent verified backup by recovery point objective, failed verification, refused settings, readiness lost, quotas, SMART warnings, unreachable targets and suspended hooks
- a client, site, device group or tag that a backup policy or target names cannot be deleted until they are removed
- the upgrade turns every backup folder into a target and keeps the settings of existing profiles and policies; the next scheduled run of each device stays as it was

### Changes in behaviour

- devices that are not ready are no longer dropped from a policy silently; the review list shows them and the user removes them
- assigning a policy no longer replaces the values set on a device: a device value wins over the policy until it is reset to inherited. After the upgrade a device without a policy holds its earlier values as device values; the policy dialog names them for each device
- a policy is deleted in the policy list of the Backups page, not in the device dialog
- a policy started from a device takes the device's own settings, not its whole configuration
- saving device settings keeps the device in its assigned policy; a device leaves an assigned policy only when it is removed from the policy's device list, and saving an assigned policy without devices takes every device off it
- scheduled points run on the authority of the policy or device schedule and need no backup operator; a point fails when its policy no longer reaches the device
- a waiting scheduled point that no agent has claimed is replaced by the next occurrence, so missed runs are coalesced into one; **Request backup** with a point open returns that point
- failed points are removed 7 days after they failed when a newer verified point of the same target exists
- updated agents get backup settings and claims only over their sealed channel; a device without an active agent identity makes no backup until it has one
- a device whose settings hold hooks makes no backup until its agent is updated to 1.24.11.2026
- run logs are cleared 30 days after the run ended, and each point keeps its last 20 ended runs
- after a rollback of the server to an earlier version, updated agents refuse its backup grants for up to 24 hours, or until their service restarts

## 3.23.11.2026 (2026-11-23)

- agents update to 2.23.11.2026
- client imaging, Linux: live backup without a reboot. Devices that meet the requirements in `docs/CLIENT_IMAGING_LINUX.md` back up `/`, a separate `/boot` and the EFI partition file by file while they run; unchanged data reuses stored blocks. Other devices keep the offline method
- client imaging: the device's backup tab lists the volumes the agent reports. System volumes are always included; extra volumes can be ticked per device or set as mount paths in a backup policy. A ticked volume that is missing or not mounted fails the next point with the reason, older points stay
- client imaging: a verified live Linux point can be checked again with "Check all blocks" in its restore dialog
- client imaging: while offline capture is paired, a device backup with ticked extra volumes fails with the reason instead of leaving the volumes out
- client imaging: new live Linux profiles use gzip level 1
- recovery helper: restores a live Linux backup to a blank disk with the recorded partition table, file system IDs and boot entry. Extra volumes are stored but cannot be restored yet; restore needs x86-64 recovery media. Rebuild recovery media from the new agent bundle

## 2.23.11.2026 (2026-11-23)

- agents update to 1.23.11.2026
- client imaging, Linux: mounts on other disks, network shares and swap on other disks no longer stop a device from being backed up; they are left out of the system disk image and listed as "Not included" in the device's backup scope. `/`, a separate `/boot` and the EFI partition must still be on the system disk. The recovery helper applies the same rule; rebuild recovery media from the new agent bundle
- client imaging: the backup policy dialog adds the current device only when it supports native backups, shows the reason for each unsupported device and saves the policy for the supported ones

## 1.23.11.2026 (2026-11-23)

- agents stay on 1.22.11.2026
- client imaging, standalone servers: install.sh and update.sh create the image store /rmmimages (service user, mode 0700) when no folder is set, Docker keeps it in the `images` volume; the public transfer address is taken from the API host when no internal listener is set up, so no local_settings.py change is needed
- client imaging: Global Settings > System Images shows the store folder, its free space and stored points, checks a new folder before saving and names the command that fixes a failed check; saving needs a two-factor confirmation, is audited and needs no restart. Docker installations set another disk with `IMAGING_VOLUME` in `.env`
- client imaging: the store is recognised by its marker and the file system it was saved on; while its disk is not mounted, or another disk is mounted there, backups and checks wait and the dashboard says why, stored points are not failed. A disk back under another device number, or a full copy at the same place, is taken over; an older copy can be chosen while the store is lost; a lost disk can be replaced by a new empty store, which retires the stored points
- client imaging: backups wait while less than 10 GiB would stay free on the store (`ULRMM_IMAGING_RESERVE_BYTES`), so a full store does not take the server down
- client imaging: new profiles and policies use internet upload when the server has no internal listener; internal-only is refused there instead of waiting for ever
- client imaging: a file read error counts as damage only when it repeats; a store that stopped answering makes points wait
- restore.sh sets up the image store folder like install.sh

## 1.22.11.2026 (2026-11-22)

- agents update to 1.22.11.2026
- client imaging (new, off until `ULRMM_IMAGING_ROOT` is set, see docs/CLIENT_IMAGING.md): a device's More → System images shows what it supports natively and why, its points with time, size, new bytes, status and check result, and backs it up now, on an imaging policy schedule in an IANA time zone, restores or deletes a point
- client imaging: points are stored on the server in 2 MiB blocks that later points of the device reuse; an upload becomes a point only after the server checked every block; `keep_last` removes the oldest verified points, never the newest one or one with an unfinished restore
- client imaging: each policy sets its network mode; internal-only transfers go through a separate VPN-only nginx listener and wait with a visible reason while the device cannot reach it; a changed mode ends the capture access issued under the old one
- client imaging: new permissions to view, manage and restore images; a restore needs the restore permission, a two-factor step-up and confirmation of point, device and disk; a Windows restore also needs the target disk size and sector size from the recovery preflight, and a smaller disk or another sector size is refused before anything is written
- client imaging: transfer access renews while data moves, and a stopped capture or restore continues where it stopped
- nginx: install and update render `location ^~ /imaging/transfers/`, which takes 4 MiB request bodies buffered by nginx
- tasks: Automation Manager → Task assignments assigns a task to several devices and to policies in one save; a device's and a policy's Tasks tab show where each assignment comes from, and deleting names the sources
- tasks: a task a device gets directly and through several policies runs once per device and due time; removing the last source stops its runs and removes its Windows scheduled task; a device that joins a policy later gets the policy's tasks on the next sync
- tasks: the migration keeps existing assignments and schedules
- tasks: a task definition shared with policies is changed only with the policy permission as well; a role with task permission alone still creates, edits and deletes a policy's own tasks as before (intended difference)

## 2.20.11.2026 (2026-11-20)

- agents update to 2.20.11.2026
- agent updates: with `SELF_BUILT_AGENTS_URL` set, the checksum handed to agents is the one of the file in the local build folder; the checksum remembered for 30 days is only used when no local file exists. Before, a replaced build of the same version was handed out with the old checksum and agents refused it
- import: of scripts whose name and shell repeat on the other server none is imported while the name repeats; rename them there and read again. 1.20.11.2026 imported the first one, and a later rename could tie checks and tasks to the wrong script. Checks and tasks that an earlier import already tied to a script of a repeated name are not corrected: compare them with the other server by hand
- import: an old agent removal that got a server error is no longer shown as removed when the device is later deleted on the other server by hand
- import: the address of a source cannot be changed once the source has devices; another server needs a new source
- import: key store values, custom field text and notes are no longer cut at 10,000 characters; what is still too long, and notes past the first 100 of a device, are listed as left out
- import: the link run does not link a device to an agent when both report a real serial number and the two differ; the device shows the reason. An agent that enrolls into the device's site still links at once, the serial number is not known at that time
- import: a policy or alert template whose excluded client or site the read itself left out is imported without that exclusion and listed, instead of waiting for ever
- import: a run-once task in the past is listed once, not on every later run
- import: each source has to be read again once after this update before it imports
- app updates: an update that finishes no longer overwrites an exclusion set while it ran; the daily run takes the agents whose last attempt is oldest first, so a device that keeps failing no longer holds a slot
- ISO library: a download or an inspection that a worker restart interrupted is marked as interrupted and can be retried, also for an uploaded image; an image deleted while it is downloaded, verified or inspected leaves no file and does not come back
- check-ins: the NATS writer gives up on a database statement after 15 seconds and on a lock after 5 seconds
- metrics: the mount limit that never applied is removed; the report of an agent still holds at most 32 mounts
- agent build: an identity setting that differs from its cleaned form (a space at the start or end, double spaces, a tab) stops the build with a message; before, agents were built under the cleaned name and the server no longer knew them
- agent build: a publish that was interrupted while it replaced a version is repaired by the next run; an empty published file no longer blocks later runs; staging files left by a stopped run are removed

## 1.20.11.2026 (2026-11-20)

- agents update to 1.20.11.2026
- import: a device row with a site links to an agent outside that site only when both report the same real serial number; before, the only agent with that host name anywhere was taken. Matches inside the site link first. Of several rows with one host name in a site, the row the other server still lists links, or the one with the agent's serial number; otherwise none
- import: clients and sites the import creates keep "block policy inheritance" from the other server; for existing ones it is listed as left out
- import: a run-once task whose start lies more than a day in the past is left out and listed
- import: scripts, URL actions, alert templates and policies whose name repeats on the other server are no longer mixed up: what refers to them is listed as left out, and of two scripts with one name and shell only the first is imported
- import: a new policy or alert template that excludes a client or site not yet here is left out until that client or site exists, instead of arriving without the exclusion
- import: values over the size limits are no longer cut; such tasks and scripts are left out and listed. Task arguments and environment variables may hold 10,000 characters
- import: a multiple-choice custom field keeps options that contain a comma, and a value of another type no longer stops the clients part
- import: a new run no longer adds a policy task again whose name holds double spaces; a source that was deleted and added again no longer adds notes, checks and tasks to its devices a second time
- import: each source has to be read again once after this update before it imports (a source read from a file: upload the file again). Import the devices part afterwards, so stored device rows get the uncut values
- import: secrets of a source take plain ASCII characters only, and unexpected errors are logged by their type, so a key cannot end up in the debug log
- import: an import or upload that was killed frees its source after about five minutes instead of two hours
- old agent removal: one round runs at a time; a server error (5xx) or an unexpected answer of the other server counts as no answer, so a removal that took effect is no longer recorded as not removed; a device whose serial numbers differ on the two servers is not removed
- NinjaOne: an error while reading custom field values ends the read instead of leaving the values empty
- metrics: every reported mount has a series (up to 32, before the 16 largest), so a disk check with mount `*` also sees a small full mount on a host with many mounts
- check results: when queueing mail, SMS or a notification fails (Redis down), the stored result no longer answers with an error and is not sent again by the agent; the failure is written to django_debug.log
- RustDesk client update on Windows: a malformed uninstall entry of another program no longer stops the update
- agent build: the Inno Setup fallback is gone: `ULRMM_WIN_PACKER` is ignored with a note, `riddix/agents/install-innosetup.sh` is removed
- agent build: a changed icon counts as a branding change and publishes the current version again (a version published before this release needs a new agent version or `ULRMM_AGENT_REPLACE=1`); a rebuild whose signed macOS or Windows files differ only in the signature keeps the published files and names them, without the "source changed" warning
- agent build: a run that builds no Windows setup stops when the branding or key changed and Windows setups of that version exist, instead of leaving them beside new files
- agent build: an identity setting (registry key, program directory, exe name, service name) holding one of `" ' { } %` or U+FEFF stops the build with a message; before, agent and installer got different names. U+FEFF in the product or company name is removed
- agent build: a failing goversioninfo stops the build

## 1.18.11.2026 (2026-11-18)

- import: a compatible RMM server can be read from an export file, for moves where the old server is shut down before the import (README: "Importing from a file")
- new exporter `riddix/scripts/ulrmm_export.py` (Python 3.9+, cryptography): reads the old server with a superuser's API key and writes one encrypted file (AES-256-GCM); the file key is shown once
- import: the source option "Read from an export file" takes the file as an upload of up to 64 MB; the file is read with the same checks as a live read, plan, import and device linking work as before
- a source read from a file offers no Send installer and no automatic removal of the old agent; devices link by host name and site when the ulrmm agent enrolls
- migration importers 0006

## 1.15.11.2026 (2026-11-15)

- RustDesk client update on Windows: a client installed from the MSI is no longer refused. The check looked for a registry key the MSI never writes; it now reads the uninstall entries of both registry views. A client installed with the exe installer is still refused

## 4.14.11.2026 (2026-11-14)

- agents update to 3.14.11.2026
- import: an imported user only gets a role that this import created; a role here with the same name is never handed out
- import: a role whose limits or exclusions point at a client or site the other server did not list is left out instead of losing those entries; a policy or alert template with such an exclusion is imported but assigned nowhere
- import: a new run completes policies an earlier run imported: missing checks, tasks and the alert template are added
- import: reading the other server goes site by site, stops after 90 minutes and keeps less in memory
- import: read, import, Send installer and editing a source answer busy while one of them runs for the same source, instead of running in parallel
- import: the audit log entry is written also when a part of the import fails
- import: each source has to be read again once after this update before it imports
- old agent removal: the remote-control repair after a confirmed removal runs on every platform, is tried again every hour for up to 7 days and is shown per device with its reason
- withdrawing a removal reports the removals that are already under way and can no longer be stopped
- the same-machine check before a removal knows more placeholder serial numbers
- roles and policies imported with 3.14.11.2026 are not recorded as created by the import: users imported later get no role from them, and those policies are not completed by a new run
- Take Control > Recover connection shows the agent's reason when the Mesh agent repair failed (agents from 3.14.11.2026 on)

## 3.14.11.2026 (2026-11-14)

- import from a compatible RMM server (Global Settings > Import) now also takes URL actions, alert templates, automation policies with their checks, tasks and patch policy, roles, users and report templates with their HTML templates and data queries; the policies and alert templates of clients and sites and their excluded clients and sites come along where the slot is empty here
- imported users are created inactive, without a password and without a second factor; an administrator activates each one and sets a password. No API keys and no superuser rights are taken; superuser roles are left out
- each imported device keeps its own checks, tasks, policy, patch policy and settings, excluded devices included, and gets them when it links, also when it enrolls later; only what the agent here still has at the default or empty is filled in
- the preview and the import result list per part what is left out and why (a script, URL action, client, site or HTML template that is missing, a superuser role); an alert template whose action runs a script the other server does not list (its built-in library) comes without that action, which is listed as left out
- each import run writes one audit log entry with the parts, how many were added and how many were left out
- Send installer can remove the old agent from the device (off by default). It is sent only when the device is linked and online here, online on the other server and both sides show the same machine; otherwise it is tried again every 5 minutes for up to 7 days, then the device shows "not removed" with the reason. Asking for it needs a current two-factor code, like deleting an agent
- Remove old agent asks for the same removal without sending an installer, for devices whose new agent was installed another way and linked by name (`POST /importers/sources/<id>/remove/`, also with a current two-factor code)
- a removal that was not sent yet can be withdrawn; it is not sent again once the other server confirmed it or no longer lists the device; the request, each removal sent and each withdrawal are in the audit log
- Windows: the old uninstaller also deletes the remote-control agent, so a few minutes after a confirmed removal the server runs the remote-control recovery for the linked agent and shows the outcome with the device
- what was read from the other server and the data kept per imported device are stored encrypted, like the key store values
- not imported: global settings (mail, SMS, Mesh), API keys, sessions, history and audit logs, alerts, pending actions, software inventories and deployments

## 2.14.11.2026 (2026-11-14)

- agents update to 2.14.11.2026
- check results: a result that an agent sends again because the server's answer got lost is stored once, without a second history row, alert or task run (agents from 2.14.11.2026 on send each result with an id); a resend that arrives while the first one is still being stored is answered 503 and the agent sends it again
- a check result, its history row and its alert are stored together; mail, text messages and notifications go out after that; a task linked to a failing check that cannot be sent to the agent is written to the debug log and no longer loses the check result
- usage series on hosts with more than 16 mounts go to the mounts a metric check names first, then to the largest ones, instead of the first 16 the agent reported. On such hosts the mounts that have a series can change with this update
- hardware health: a physical host without smartctl shows "disk health not read: smartctl is not installed" in the check text; virtual machines get no such line
- updates no longer leave the log entry "nats-server config reload did not succeed": a NATS server that is stopped or starting gets no reload signal and reads the new config when it starts

## 1.14.11.2026 (2026-11-14)

- agents update to 1.14.11.2026
- Windows agent installers are built with NSIS (makensis) from build/setup.nsi, on x86_64 and aarch64 hosts and in the `agents` job of the Docker Compose setup; install.sh and update.sh install nsis, and osslsigncode when Windows signing is configured. Wine and Inno Setup are no longer installed by default
- `ULRMM_WIN_PACKER = "inno"` (environment or local_settings.py) keeps the old packer, Inno Setup under Wine, set up by hand with riddix/agents/install-innosetup.sh
- the agent build warns when the NSIS runtime is older than 3.09 and lacks the fix for CVE-2023-37378 (Debian 12's 3.08-3+deb12u1 carries it)
- identity values the NSIS script cannot use (a backtick, a backslash after a "$", or one of \ / : * ? < > | in the program directory or exe name) skip the Windows build with a warning instead of changing the identity of installed agents
- update.sh builds no agents when makensis is missing but Windows agents were published before, so Windows endpoints do not silently stop getting updates
- the PowerShell bootstrap no longer adds a Defender process exclusion for the setup's temporary folder

## 1.13.11.2026 (2026-11-13)

- agents update to 1.13.11.2026
- winget and Chocolatey installs whose result never arrives are closed as failed after two hours ("no result received from the agent") instead of staying pending
- command and terminal sockets check the session again on every command, terminal input at most every 10 seconds: after a logout, a disabled account, a removed permission or a 2FA reset the open socket is closed
- Windows services: start, stop, restart and start type changes are written to the audit log before they are sent, so a failed or timed-out step still leaves an entry
- agent history: `?newest=N` returns the latest rows; a second result for the same history row from an agent retry is refused, so no duplicate note is created; a task result, its history row and its status are written together
- the device list reads the check summaries in one cache call; the periodic status job reads every agent once instead of three times
- automatic update approval: one failing agent no longer stops the rest
- nats-api: a check-in with an empty version or hostname keeps the stored value
- ISO download: a resumed download sends If-Range with the stored ETag or Last-Modified and starts over when the file changed or the server answers with another range; a partial file without that validator is not resumed; adding a URL that is already in the library with another SHA-256 is refused
- a JSON list as request body answers 400 on the URL action and device delete endpoints
- backup.sh no longer writes every file name to the log; the release workflow builds the Gitea release body with jq

## 2.08.11.2026 (2026-11-08)

- agents update to 4.08.11.2026
- app updates: four apps per agent call, each call with its own time budget; apps the agent never started go back to available, apps still installing when the time ran out stay updating until the next scan settles them; a scan during a running upgrade keeps the last result instead of writing an error; 1500 characters of the agent's output are kept
- LAPS: the new local admin password is stored as unconfirmed before the device sets it, a lost answer keeps it and the next run retries with the same value; admins with the step-up can reveal an unconfirmed password
- celery locks of the minute tasks expire after 15 minutes instead of 2 hours after a crash; the clear command covers every lock
- agent requests no longer load the agent's WMI, services and disks JSON for authentication and in the fleet-wide periodic jobs; mesh permission sync computes each user's scope once
- every agent upload is size-capped before the view reads it; enrolments write the NATS config under a lock, so parallel enrolments cannot drop an agent; a Windows check-in uses one NATS connection
- nats-api: an agent cannot keep a stale "rmm" power initiator; dropped hellos on a full queue are counted
- metrics ingest tolerates two pushes at once; server operations state is replaced atomically and log chunks are cut at character boundaries; orphaned check history is removed with a subquery in batches
- import and integration sources are read in capped streams, a huge or compressed body no longer kills the worker; device migration commands use mktemp instead of fixed /tmp names
- notifications: short connect timeouts, a channel that keeps failing is paused and recovery messages are exempt from the hourly cap; rows stuck in queued are requeued; duplicate dispatch is prevented by a unique key
- integration sync keeps the other source's fields when one source fails; the audit log count is capped at 10000; pending actions are paginated and pruned for deleted agents; metrics pruning runs in batches; alert stand-in agents are chosen from the online status, at most three are pinged
- placeholders of list and dict values are quoted like strings; import endpoints answer 400 to list bodies; deployment flags must be booleans and the expiry accepts ISO 8601 with an offset
- backup.sh stages the archive next to it instead of in /tmp, a failed automatic backup raises a security event and the cron output goes to a log; warranty lookups have a request timeout and a run cap; restore.sh states that the checksums detect corruption, not tampering

## 1.08.11.2026 (2026-11-08)

- agents update to 3.08.11.2026 (agent changelog 1.08.11.2026, 2.08.11.2026 and 3.08.11.2026)

## 5.07.11.2026 (2026-11-07)

- qrcode is back in the requirements: the reset_2fa and generate_barcode commands draw the code with its qr tool; 4.07.11.2026 removed it by mistake

## 4.07.11.2026 (2026-11-07)

- deleting a client or site refuses when a role is limited to exactly what goes away; a role without clients and sites sees everything, so the delete would have widened it, and the role cache is dropped after the delete
- resetting the password or two-factor key of another user, editing, deleting or ending the sessions of another user check that the target's role is within the actor's own grant, the same rule as assigning the role
- a failed e-mail or text message (SMTP or Twilio error, nothing configured) hands the notification back, so the next failure pass sends it; before, the alert counted as notified and the message was lost; a recovery message goes out only when the failure message went out
- an open alert keeps its highest severity; a check hugging its threshold no longer sends a new e-mail and text on every move between warning and error
- maintenance schedule runs silence check, task and availability alerts like maintenance mode does; no alert row is created while a device is in maintenance
- snoozes end within a minute instead of at the next full hour
- the resolve pass loads only the agents with an open availability alert, the outage pass no longer loads every check and task result
- vulnerability findings that are fixed or ignored are deleted 90 days after they were last seen; an ignored finding that disappears stays ignored and is not reopened when it returns
- a sleep schedule no longer waits 20 seconds per device whose connection went stale; the shared 5 second ping decides
- task collectors with a client or site field write to the client or site; before, the value landed in a row on the device
- closing a terminal or command tab stops every command of that connection, not only the last one
- rebuilding the merged policy checks runs in one transaction, so a check overridden by a policy is never active for a moment
- a false or zero value in a script argument placeholder reaches the script as $False or 0 instead of the placeholder text
- the device check interval accepts 15 to 86400 seconds; stored values below 15 run at 15; a check overridden by a policy no longer shortens the poll interval
- running a URL action with a key store placeholder needs the key store permission, like the test run
- group membership audit entries and license seat counts show only the devices the user may see
- anonymous requests (login, SSO start, monitoring status, agent token and recovery) are limited to 64 KiB bodies in nginx, on hosts and in the Docker image; large uploads keep 300 MB
- the Docker example sets no release version any more; ULRMM_VERSION must be filled in, and the compose services rotate their logs (5 x 10 MB); with ULRMM_LOG_TO=stdout the Django error log also goes to stdout
- the Django debug logs are rotated with the celery logs
- uwsgi runs at most 20 workers so the connection pools stay under the Postgres default of 100 connections
- the release workflow runs the tests, signs and builds the images before it publishes a release
- the version check also compares the MeshCentral and NATS pins of the Docker files and runs in CI
- removed the beta API (unused, off by default, no object scoping), the qrcode, refurb, django-types and djangorestframework-types packages and a duplicate severity constant

## 3.07.11.2026 (2026-11-07)

- Update Center: starting an update drops the state of the previous run first; before, the dashboard showed the old Done or Failed at once while the new run was still queued
- web 3.07.11.2026: fixes from the web audit, see its changelog

## 2.07.11.2026 (2026-11-07)

- agents update to 1.07.11.2026
- INSTALL_NUSHELL_SHA256 and INSTALL_DENO_SHA256 settings: the sha256 of a custom runtime download; the agent now refuses a runtime without a sum, so a custom INSTALL_NUSHELL_URL or INSTALL_DENO_URL needs it

## 1.07.11.2026 (2026-11-07)

- deleting a client or site with a target site drops the merged policy checks, tasks and baselines of the moved devices at once; before, the old merge could stay for up to ten minutes and reach the device on its next sync
- /etc/letsencrypt stays owned by root; the service user reads live/ and archive/ through its group, and update.sh repairs existing hosts; an own key kept under /etc/letsencrypt outside live/ and archive/ leaves the tree as it is
- restore.sh refuses a backup whose outer archive holds links or special files, moves a non-empty /etc/letsencrypt aside instead of deleting it, checks the restored domains before they reach nginx, and takes --resume to continue after a failed run; the database and user are created only when missing
- install.sh, restore.sh and update.sh check the fingerprint of every apt signing key before trusting it, fetch the nginx repository over https, and no longer upgrade npm to its latest version
- an imported device without a site is marked failed with the reason instead of staying "Not sent" without an error
- report data sources with the client property load the client with the rows instead of one query per row
- Windows deployment credentials, OU and image name refuse control characters, which made the answer file unreadable for Windows Setup
- a command frame that fails to decrypt no longer moves the agent session to its epoch; a broken agent could pin its own session at the limit and block commands until the session expired
- two image uploads with the same name at the same time give one "exists already" error instead of a damaged row and a server error; a built image whose move to the library fails leaves no library row and no leftover file
- image and checksum downloads connect to the address that passed the private-network check, so a name that changes its address between the check and the download is refused; a release check does the same
- removed two unused deployment helpers and three duplicate helpers in vault and encryption; the install library tests run in CI

## 1.04.11.2026 (2026-11-04)

- update.sh installs packages, Python, nats-server, npm and the MeshCentral modules before it stops the services, so a failed download no longer costs a stop and start; a MeshCentral the update stopped is started again when the update fails
- backup.sh lists the ISO images of the image library in MANIFEST and packs them with --with-large-packages; restore.sh names the images it did not get back
- adding, editing or deleting an SSO provider needs a fresh two-factor code and only a role the actor could grant; API keys are refused
- built ISO images are listed, linked and deleted only within the site scope of the deployment they were built for; built images from before this release need superuser rights
- policy checks and tasks are merged per device, so a device excluded from a policy no longer shares the result of its site neighbours; moving a device to another site or policy takes effect at once
- a Windows patch window stays open for the next hour when the install command could not be sent, and the attempt is logged
- a vulnerability whose advisory arrives on a later scan is still notified
- script runs that wait for output, script and server script test runs and raw commands are limited to 290 seconds, the time a request may take; longer runs use the email or background option
- completed pending actions are pruned with the debug log retention
- the scheduled task runner claims each task once per minute, also under worker backlog
- a failed NATS configuration write after a token grant is logged instead of failing the enrolment
- app updates left in "updating" by a worker restart are picked up by the next run
- auto-approval errors and a failed Dell warranty login are logged once instead of repeated per device
- removed unused cache helpers and constants, the pyparsing, six and zipp pins

## 2.03.11.2026 (2026-11-03)

- agents update to 2.03.11.2026: a Mac can stay awake on AC power (Keep awake, Stay awake on power), lid closed included, and sleeps as usual on battery; unplugged with the lid closed it goes to sleep; the setting survives agent restarts
- POST /agents/<id>/keepawake/ takes {"ac": true|false} for that setting, macOS only and agent 2.03.11.2026 or newer, recorded in the audit log
- uninstalling an agent puts back the sleep and lid settings a keep awake hold changed

## 1.03.11.2026 (2026-11-03)

- licenses show which Windows devices use a stored Microsoft key: every night at 04:50 the online Windows devices report their Windows and volume-licensed Office activation (product, channel, last five key characters, status), and a key in a license matches by its last five characters; offline devices keep their last report
- a license lists its matching devices as activated or not activated, and with a seat count also how many seats are free

## 3.02.11.2026 (2026-11-02)

- the import source for servers with the same REST API is now called Compatible RMM server
- documentation site built from README.md and docs/ (riddix/scripts/docs_site.py, workflow Docs site); it deploys to GitHub Pages once the repository is public and Pages uses GitHub Actions as its source

## 2.02.11.2026 (2026-11-02)

- import from another RMM (Global Settings > Import, superusers): clients, sites, devices, custom fields, scripts, snippets and key store from a compatible RMM server or NinjaOne, with a preview before anything is written; existing entries stay, a second run adds nothing
- imported devices link to their agent when it enrolls in the same site (or with Link enrolled agents) and bring description, notes and custom field values along
- Send installer runs the agent installer on the devices through the old RMM: Windows and Linux with a deployment link made for the run (3 days, capped at the number of devices), macOS with a 3-day install token; unused links and tokens are deleted

## 1.02.11.2026 (2026-11-02)

- agents update to 1.02.11.2026, built with Go 1.27.3 (GO-2026-6809, crypto/x509 certificate verification)
- the agent and natsapi build toolchain is Go 1.27.3 (pinned SHA-256)
- Django 5.2, DRF 3.18, django-allauth 65.21 and weasyprint 70; the API keeps its previous validation and error texts

## 5.01.11.2026 (2026-11-01)

- agents update to 2.01.11.2026, which announce orderly shutdowns, restarts and sleep (tested live on Windows 11: restart, RMM restart, sleep, Fast Startup shutdown)

## 4.01.11.2026 (2026-11-01)

- natsapi stores agent-agentinfo check-ins again: 3.01.11.2026 compared boot_time as bigint while the column is double precision, so PostgreSQL rejected every info update (hostname, OS, RAM, boot time, pending reboot, logged-in user)

## 3.01.11.2026 (2026-11-01)

- agents can announce an orderly shutdown, restart or sleep before they go away (check-in mode agent-power); natsapi stores kind, server time and initiator
- an agent silent after such an announcement stays offline, never overdue, and raises no outage or tamper alert until it is back
- reboot, shutdown and sleep sent from the dashboard, bulk sleep, patch reboots and sleep or maintenance schedules record the same event with the user or schedule, also for older agents
- the event ends with a check-in after a new boot, a hello one minute after a sleep, or a cancel from the agent
- agent table, agent detail and the remote control pop-outs return power_event, power_event_at, power_event_by and planned_offline
- the Linux agent unit stops before the network and gets a 15 s stop timeout
- a failed patch counts at least one attempt in the patch records

## 2.01.11.2026 (2026-11-01)

- failed patch options apply: schedules and maintenance windows retry a failed update only with reprocessing on, up to the set number of times; Install now still sends every approved update
- failed installs are counted per update (fail_count), a success resets the count, the patch records mirror it as attempts
- a policy with email on failure sends one mail per device and run listing the failed updates
- pacman updates skipped because not all pacman updates were approved no longer count as failed
- an agent is overdue only while outage monitoring watches it (own overdue alert or alert template); otherwise a silent agent stays offline, so shut down devices no longer raise overdue
- stats, widgets, group rules and the dashboard alert icon follow the same rule
- online checks no longer load the alert template of each agent

## 1.01.11.2026 (2026-11-01)

- deleting a role that users still hold is refused with 400
- users list and user detail return a read-only is_superuser
- dashinfo returns is_superuser to allow the web interface to hide superuser-only entries
- Add User stores Active and Deny Dashboard Logins
- dashboard colors are checked against the names the dashboard can show and unchanged old values still save
- send command and bulk command refuse the custom shell without a path
- task command actions refuse the custom placeholder shell and name the action
- meshcentral endpoint returns the agent platform
- alert list takes an optional agent filter
- URL action test run accepts empty body and headers and no longer parses empty fields
- deploy builder validates proxy and mirror URLs and writes the proxy for kickstart, autoyast, agama and archinstall targets
- Windows join details without a domain raise a field error
- global rotation policy saves again and a lifetime equal to the days stays linked
- report schedule time zones are validated
- template dependencies refuse the reserved names data_sources and charts, including in import
- query schema is built when the generated file is missing
- docker init generates the json schemas before collectstatic
- deleting a deployment records what was deleted in the audit log

## 2.31.10.2026 (2026-10-31)

- Windows full-build ISOs no longer fail in Setup at 6 percent with 0x8007007E; pycdlib 1.22 left UDF parent entries, extended attribute headers and the partition length at old positions, iso.inject now rewrites them
- Windows full build puts the agent under sources\$OEM$\$1, Setup ignores a root $OEM$
- scripts travel only inside autounattend.xml; C:\ulrmm is locked to SYSTEM and Administrators in specialize and deleted by the bootstrap
- Windows seed ISO no longer carries the agent, Setup ignores $OEM$ on a second drive; README and plan answer follow
- agent file on ISO media is named agent-<arch>.<ext>, long client and site names broke builds
- Debian BIOS full build no longer stops at the speech synthesis menu
- RHEL, Alma, Rocky and Fedora full builds skip the media check; boot info tables that name block 48 or 64 are updated, Alma 10 BIOS boot hung; kickstart ends with reboot --eject
- Leap and SLES autoyast loads from label:// and runs without confirmation
- isohybrid MBRs pycdlib cannot move are dropped, Leap and Arch builds crashed
- Leap base images are detected as suse with the version from the general section
- mbr_kept also checks the GPT partition array
- unattended Linux full builds note that the image installs again if left attached
- inject-iso.sh applies the same menu rules

## 1.31.10.2026 (2026-10-31)

- Web interface and agent versions update to 1.31.10.2026
- MeshCentral login and auth tokens now build with internal code
- meshctrl and pycryptodome requirements drop from the project
- Login tokens adopt the AES-GCM cookie format MeshCentral writes
- AI script draft settings rename to ai_api_key and ai_model
- Endpoint POST /core/ai/generate/ handles AI generation
- Migration core 0007 runs and stored keys still decrypt
- Built-in Gitea release source activates only when ULRMM_RELEASE_GITEA_TOKEN sets
- GitHub remains the sole source without that token
- Chocolatey package list regenerates from the community feed with 12093 packages
- Release workflow builds the dashboard in a separate job without the signing key
- release_build.sh accepts the --prebuilt flag for this build
- Cryptography packages pin to specific versions
- All workflow actions pin to commit SHAs
- Nginx image builds from the dashboard release tag
- Container images include LICENSE.md and NOTICE.md and THIRD_PARTY_NOTICES.md under /usr/share/doc/ulrmm
- Container images carry OCI license labels
- RustDesk client mirror writes SOURCE.txt with license and source details
- THIRD_PARTY_NOTICES.md documents third-party software and risks
- README sections cover outbound connections and lawful use and trademarks and contributing and sponsoring
- SECURITY.md defines the security scope
- local_settings.example.py switches to GitHub URLs
- flake8 and coverage and mypy settings rewrite with identical options

## 2.29.10.2026 (2026-10-29)

- Web interface 2.29.10.2026 and agent 2.29.10.2026
- self-heal answer for Windows agents carries agent_sha256
- Windows agents can repair a binary that does not match the build
- agent builds use -buildvcs=false
- a commit that does not change the agent code no longer changes the agent hashes
- build_agents.sh keeps the published builds of a version when a rebuild of the same version differs
- build_agents.sh warns that the agent changed without a new version
- a branding or enrollment key change or ULRMM_AGENT_REPLACE=1 replaces them
- this ends the integrity_mismatch reports of Windows agents after a server update rebuilt agent 1.27.10.2026

## 1.29.10.2026 (2026-10-29)

- Bump server to 1.29.10.2026 and agent to 1.29.10.2026
- License is FSL-1.1-ALv2 with NOTICE.md and SPDX headers in every source file
- README rewritten to include feature showcase, architecture overview and quickstart guide
- New Docker Compose deployment in docker/ with services for api, ws, celery, celerybeat, natsapi, nats, mesh, nginx, db and redis plus a one-shot init container
- Added release job to publish images to ghcr.io
- install.sh, update.sh and restore.sh default to GitHub repositories with --source gitea for the Gitea copy
- Added MESH_HOST, ULRMM_CONF_DIR and ULRMM_NATS_RELOAD settings for container setups
- SECURITY.md now points to GitHub private vulnerability reporting
- Build and RustDesk scripts are in English along with the agent build guide
- Removed two personal helper scripts
- Merged beta v1 API modules into a single file with identical routes
- Reworked nginx and systemd generators with no change to rendered configuration
- MeshCentral restarts once during the update

## 2.27.10.2026 (2026-10-27)

- Web interface 2.27.10.2026 and agent 1.27.10.2026
- Updates: new Update Center page at /updates replaces the server update dialog, shows which release source answers (GitHub first, Gitea as fallback), the installed and latest version, a live stepper (pre-flight, download with percent and MB/s, Ed25519 and SHA-256 verification, backup, apply, migration, restart, health) and reconnects to core/health/ after the restart
- Updates: releases are discovered from GitHub releases first and from Gitea when GitHub fails (connection error, non-200, bad JSON, missing asset, bad signature); every release manifest must verify against the pinned Ed25519 release key and every tarball against the manifest sha256 and size before anything is applied, the download stops when a tarball grows beyond the manifest size
- Updates: update.sh --release installs from verified tarballs (server tree and built web app) instead of git, takes a snapshot before the swap, checks core/health/ after the restart and rolls back code and web app on failure or on any error after the swap; an optional ULRMM_UPDATER_HOOK hands the update to a container or compose hook
- Updates: new endpoints core/health/, core/server/update/sources/ and core/server/update/progress/, update progress written to update.progress.json
- Release tooling: riddix/scripts/release_build.sh builds and signs the release assets, .github/workflows/release.yml publishes them to GitHub and mirrors them to Gitea
- Agent: update signatures are required. On Linux, macOS, and FreeBSD, the downloaded binary runs a selftest (mTLS handshake and core/health checks) before replacing the old one. The update is refused if the selftest fails. On Windows, the running agent runs the selftest before starting the installer. Self-heal repairs must carry the same signature. On Linux, macOS, and FreeBSD, an updated agent that does not reach NATS within ten minutes reverts to the previous binary and reports update_reverted.
- Update Center: agent fleet card shows agents below the current version and starts the rollout
- Database: migration adds the update_reverted security event kind
- Security events: update_reverted
- Maintenance: rsync and git clean no longer touch api/ulrmm/ulrmm/private (ISO library, deploy data, logs)
- Agents: GET agents/versions/ includes the agent version

## 1.27.10.2026 (2026-10-27)

- Web interface 1.27.10.2026 and agent 1.26.10.2026
- Deployment builder, base images: installation media download in the background with live progress. The library reports status, bytes, rate and remaining time per image once a second, a second request for the same URL joins the running download instead of starting another, a download that broke off resumes from the partial file, and the finished file is only released after its SHA-256 matches the checksum from the distribution's sums file or the one given by hand
- Deployment builder, base images: downloads can be cancelled and retried, the download target must resolve to a public address and stay on https across redirects
- Database: migration 0014 adds the expected checksum and the verifying state to base images

## 5.26.10.2026 (2026-10-27)

- Web interface 4.26.10.2026 and agent 1.26.10.2026
- Deployment builder, Windows media: built ISOs boot on UEFI again. Windows media list the EFI boot image with a sector count of 1 and without a directory entry, so the rewrite kept only the first 512 bytes of it; the boot catalog entry is widened to the size the FAT boot sector declares. BIOS boot was never affected
- Deployment builder, Debian: the preseed answers the boot device question of grub-installer, so unattended installs no longer stop at "Configuring grub-pc" before the first-boot enrollment is written
- Deployment builder, Linux first boot: the enrollment service waits until the server name resolves (at most ten minutes) before it installs the agent package from the media. network-online fired before the resolver was ready, the package postinst failed on "Could not resolve host" and only the download fallback enrolled the machine. A package whose postinst fails is removed again so later apt runs stay clean
- Deployment builder, Linux first boot: the enrollment service also waits for a TCP connection to the server, orders itself after systemd-resolved and NetworkManager-wait-online, and restarts every 10 seconds on failure until the agent is enrolled instead of failing once
- Deployment builder, Windows first boot: the bootstrap task waits for name resolution and the server port (up to five minutes) before every install try instead of giving up after three port checks and sleeping 15 minutes

## 4.26.10.2026 (2026-10-26)

- Web interface 4.26.10.2026 and agent 1.26.10.2026
- Deployment builder, Windows privacy: the single preset became a preset plus one switch per control (advertising ID, tailored experiences, activity history, location, assistant app, Recall, Spotlight, consumer features, web search, widgets, feedback, OneDrive, Edge diagnostic data, inking and typing, online speech, suggestions, error reporting, Cortana, Find My Device, tips, telemetry services, peer update sharing). The presets Windows defaults, Reduced and Maximum fill the switches and render exactly as before; any switch can be changed on its own. Switches an edition or release does not honour are gated the same way as before (`assistant_recall`, `client_apps` capabilities). `debloat.consumer_policy` is accepted as an alias of `privacy.consumer_content`; profiles without the switches follow their preset. Home editions at Reduced also get the tailored-experiences Settings switch
- Deployment builder, Ubuntu: 26.04 LTS and 26.10 (interim) join 22.04 and 24.04; every Ubuntu and Debian target carries release dates and end of support, shown in the builder
- Deployment builder, official images: Linux targets list the official installation media (Ubuntu Server and Desktop, Debian netinst, Fedora 44, Rocky and AlmaLinux 9 and 10, openSUSE Leap 15.6 and 16.0, Arch, CachyOS, EndeavourOS, Batocera) with size and checksum link; the builder fetches them into the image library in one click. Links are pinned as of 2026-10-26
- Deployment builder, new targets: CachyOS and EndeavourOS as archinstall profiles run from the Arch ISO with the distribution's repository, keys, mirrorlist and kernel (CachyOS kernel choice); Batocera as an experimental target that renders a `batocera.conf` fragment and a `services/ulrmm` script which enrolls and starts the agent from the SHARE partition (no unattended installer exists for Batocera; untested on hardware)
- Deployment builder, software catalog: every Linux target offers a checked catalog of packages per family (browsers, office, development, media, gaming on Arch, remote tools, system tools) with package names verified against the distribution's repositories; selections join the extra packages in the answer file
- archinstall profiles honour the package mirror field and can set kernels and repositories
- Matrix: targets may carry `release`, `downloads` and `presets`; field metadata may carry `group`, `order`, `capability` and `preset`; new field kind `checkgroup`
- Builder texts: one vocabulary across operating systems (Host name, Admin account, Extra packages), shorter labels and one-sentence help

## 3.26.10.2026 (2026-10-26)

- Web interface 3.26.10.2026 and agent 1.26.10.2026
- Image library: images the deployment builder built stay in `private/iso` as library rows (kind built, with builder and target) until deleted instead of being removed after 24 hours; a built image is never offered as a base
- Base images upload from the browser in parts (`deploy/iso/uploads/`), staged in `private/iso/.uploads`, with the same step-up, 14 GiB cap and free-space check as software packages; stale parts are pruned after a day
- Image downloads go through a link valid for ten minutes (`deploy/iso/library/<id>/link/`) that nginx serves from `private/iso`; built images need the step-up for the link. The job download that streamed through Django is gone
- nginx access log leaves the ISO download token out

## 2.26.10.2026 (2026-10-26)

- Web interface 2.26.10.2026 and agent 1.26.10.2026
- Deployment builder: ISO images are built on the server. A seed ISO (volume AUTOUNATTEND, OEMDRV or CIDATA) holds the answer file, the agent package and the signed configuration and is attached as a second drive next to the unchanged install media; a full ISO slipstreams the same files and the unattended boot entries into a base image from the new ISO library. Both keep the BIOS and UEFI boot entries of the base image and report their SHA-256
- ISO library under `private/iso`: files copied there or fetched from an https URL are hashed and inspected (label, OS family, BIOS/UEFI/UDF) in the background
- Every ISO carries `/ulrmm/config.jws`, the deployment's organisation, site, policy, enrollment token and certificate pins signed with the server's Ed25519 key, next to the public key
- Installed systems use the agent package from the install media before downloading one
- Builds run as background jobs with progress; finished images are removed after 24 hours
- Windows 11 26H2 (general availability 2026-09-29) is a selectable release and the default for new Windows 11 profiles; the Recall and assistant-app policies of 24H2/25H2 apply to it

## 1.26.10.2026 (2026-10-26)

- Web interface 1.26.10.2026 and agent 1.26.10.2026
- The dashboard's Content-Security-Policy is enforced. HTML reports and template previews open in a frame from the API host with their own policy (single-use link, valid 2 minutes, up to 32 MiB); SSO sign-in may continue to the identity provider
- Signed build manifest at `/api/v3/integrity/` with the sha256 of every agent build in the dist folder; Windows builds are listed through the new `.agent.sha256` file `build_agents.sh` writes next to each setup. Agents report `integrity_mismatch` and `config_tampered` as security events
- Trust matrix: the key store of each agent (TPM, DPAPI, Keychain, host key or file)

## 5.25.10.2026 (2026-10-25)

- Web interface 5.25.10.2026 and agent 3.25.10.2026
- Agent identity: agents from 3.25.10.2026 register an Ed25519 signing key, an X25519 key and a NATS nkey (`POST /api/v3/<id>/identity/`); a second registration with other keys is refused and recorded as an identity conflict. NATS lists registered agents as nkey users (websocket only) instead of password users, and the `/natsws/<agent id>` path admits only that agent's own client certificate
- Agent tokens are stored as HMAC digests with a pepper (`AGENT_TOKEN_PEPPERS`, created by install and update); registered agents trade the install token for a short-lived access token and a single-use refresh token. A refresh token used twice quarantines the agent (critical security event) and closes its NATS connection
- Commands to registered agents are signed with a command key listed in the pin document and encrypted per session (X25519 handshake signed on both sides, ChaCha20-Poly1305, new keys after an hour, 64 MiB or 100,000 messages); answers and stream and terminal output come back encrypted, answers signed. Package plans, self-healing data and certificates are sealed to the agent's key
- Offline recovery: an agent whose certificate or tokens expired less than 30 days ago (and were not revoked) gets new ones by signing a challenge with its identity key
- Global Settings › Agent security: sec2 mode off / optional (default) / required with coverage, command keys and their rotation, pin promotion after a certificate change; the agent certificate panel shows the identity and offers quarantine, release, reset identity, block and rotation of session, certificate, token or identity
- Agents before 3.25.10.2026 keep working in off and optional; required cuts them off
- Rotation policies: Global Settings › Agent security carries the session rekey interval and volume, the certificate lifetime in hours, the renewal point in percent, the offline recovery grace and whether a reused refresh token quarantines the agent; clients and sites override single values (`/deploy/security/policies/`). Sessions take their limits at the handshake, certificates carry `renew_pct` in the answer the agent gets; without automatic quarantine a reused refresh token is still refused and recorded
- Trust matrix (`/deploy/security/matrix/`): every agent with certificate fingerprint, expiry countdown, token rotation, pin set and a status from blocked over quarantined, clone alert, revoked, offline grace, expired and renewing to valid, filtered by host name and status
- Windows Home answer files mirror the privacy policies Home ignores in per-user settings and services (Cortana consent, feedback, inking and typing, tailored experiences, delivery optimization, error reporting) and say so in the warnings
- Deployment downloads are streamed in 64 KiB chunks with a content length

## 4.25.10.2026 (2026-10-25)

- Web interface 4.25.10.2026
- Firewall: update.sh (and install/restore) loads an nftables table `ulrmm` that lets in only established traffic, loopback, ICMP, SSH, 80, 443, 21115-21117/tcp and 21116/udp (plus the NATS port when NATS runs on its own port) and drops other inbound traffic; other tables stay untouched. A load is rolled back after 5 minutes unless the self-check confirms it; at boot the rules are rendered again with the ssh ports configured then plus those of the saved rules. `FIREWALL=off` in /etc/ulrmm/firewall.conf removes it and keeps it off, `update.sh --no-firewall` leaves it as it is for one run, `riddix/scripts/firewall.sh off` removes it
- install.sh waits for the MeshCentral start it just triggered before it creates the device group (a fresh install could end without one)
- Redis needs a password (`REDIS_PASSWORD`, created by install, update and restore)
- `riddix/scripts/rotate-secrets.sh mesh|db|redis` rotates the MeshCentral login key and mesh token, the Postgres role passwords or the Redis password and restarts what uses them; secrets never go on the command line or into the journal
- Deployment links: optional enrollment limit, the number of enrollments in the list, a 403 and a security event when a link is used past its limit; old deployment tokens are no longer stored in plain text
- Checks that have never run count as pending, not as passing
- The Linux install script checks the sha256 of the mesh agent it downloads
- The server pins are read only from the certificate chain and its issuing root, an unreadable certificate is skipped instead of emptying the list
- Python dependencies with security fixes: aiohttp 3.14.4, brotli 1.2.1, certifi 2026.10.19, filelock 4.2.1, msgpack 1.2.1, sqlparse 0.6.0, urllib3 2.8.0

## 3.25.10.2026 (2026-10-25)

- Web interface 3.25.10.2026 and agent 2.25.10.2026
- nginx: TLS 1.2 only with ECDHE and AES-GCM or ChaCha20, TLS 1.3 with AES-256-GCM and ChaCha20, key exchange X25519MLKEM768 (when nginx uses OpenSSL 3.5 or newer), X25519, P-256 and P-384; the TLS settings live in one place for every vhost. NATS over its own port needs TLS 1.3
- Signed pin document at `/api/v3/pins/` with the SPKI pins of the server certificate chain and the backup pins from Global Settings › Agent security; its sequence number grows with every change. Deployment tokens are no longer issued without pins or for an http API address
- Agent updates carry a signature over URL, version and sha256 for each agent; with `SELF_BUILT_AGENTS_URL` the server downloads the build once and hashes it, and skips the update when it cannot
- Security events: refused agent certificates, refused NATS logins, dashboard sessions past their limit, unencrypted backups and what agents report (pin mismatch, pin rescue, refused update) are kept for 90 days and listed in Global Settings › Agent security
- Agents from 2.25.10.2026 send check-ins to `<agent id>.checkin` and may no longer publish on their own command subject; NATS permissions follow agent updates within 5 minutes. The NATS websocket listens on 127.0.0.1 only
- Dashboard sessions end 12 hours after login (`DASHBOARD_TOKEN_MAX_TTL`), also when they are kept active
- Key store values, URL action headers and bodies and the users' TOTP keys are stored encrypted. Field encryption uses `FIELD_ENCRYPTION_KEYS` (created by install and update); `manage.py rotate_field_keys` re-encrypts every encrypted column with the current key, so keys and `SECRET_KEY` can be rotated
- Backups are encrypted with age when `BACKUP_AGE_RECIPIENTS` is set in backup.conf (`.tar.age`, `restore.sh --age-identity <key file>`); without recipients the backup warns and records a security event. Saving backup settings in the dashboard keeps the recipients
- Install commands hand the installer token over in a root-only file (`-auth-file`); with a self-signed server certificate they pass the certificate as `-cert` instead of the removed insecure mode; downloads in the install scripts need https. Agents that were installed in the insecure mode against an IP address or a name the certificate does not cover lose the connection after the update to agent 2.25.10.2026: reinstall them with the certificate's host name (and the certificate as `-cert` for a self-signed server) before updating
- Logs: one filter masks tokens, passwords and certificates in every Django log; nginx logs deployment links, download tokens and sign-in callbacks without their secret part, the mesh site logs nothing; failed URL actions and mesh downloads no longer return the address; the audit log keeps literal script arguments of bulk runs as markers and only exit code, run time and output size of test runs
- Script environment variables: interpreter hooks such as `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `OPENSSL_CONF` and `GCONV_PATH` are refused

## 2.25.10.2026 (2026-10-25)

- Web interface 2.25.10.2026: dropdowns in the deployment builder
- Deployment builder, Windows: release per target (Windows 11 23H2, 24H2, 25H2; Windows 10 22H2; IoT Enterprise LTSC 2021 and 2024; Server 2019, 2022, 2025) with its image name and notes; display language, region formats, keyboard and all Windows time zones as lists; privacy level default, reduced or maximum on every edition (diagnostic data at the lowest level the edition honours, telemetry services and tasks off, advertising ID, activity history, suggestions, Spotlight, web results in Start search, the assistant sidebar, Recall and peer-to-peer updates off; the notes say what Home and Pro cannot turn off); OpenSSH server with key, password or both and the key built in; the OOBE privacy page can be shown or skipped
- Deployment builder, Linux: desktop environment per distribution, offered only where the release ships it (Ubuntu and Debian GNOME, KDE, Xfce, Cinnamon, MATE, LXQt and more; RHEL, Rocky and Alma GNOME; Fedora spins; SUSE patterns; Arch through the archinstall desktop profile up to Sway and Hyprland), with display manager, NetworkManager and the graphical target; SSH with key, password or both, keys built in for the admin (and root when root login is on); locale, keyboard and time zone as lists. Debian installs only the standard system unless a desktop is chosen, the keyboard variant reaches the installed system, SLES and Leap 15 up to 15.5 read the SSH settings, Kickstart turns sshd off when SSH is off
- Deployment links can be valid for up to 365 days, for install sticks used over months
- The matrix ships each long choice list once

## 1.25.10.2026 (2026-10-25)

- Web interface 1.25.10.2026: deployment builder, software catalog with archives and baselines, agent security settings
- Deployment links work again: `/clients/<uid>/deploy/` hands out per-deployment agent installers for Windows (setup exe) and Linux (.deb, .rpm, .tar.gz, and a shell script with a detached Ed25519 signature for `openssl pkeyutl -verify`). Each carries an Ed25519-signed enrollment token bound to client, site, agent type and automation policy, valid until the deployment expires; agent and server refuse a token that was changed, and deleting the deployment revokes it. New deployments no longer hold a knox token
- Unattended OS answer files from the builder: autounattend.xml for Windows 10/11 Home, Pro, Pro IoT, Enterprise, IoT Enterprise and Windows Server 2019/2022/2025 Standard and Datacenter (Core and Desktop), with the edition limits applied (Home: no domain join, no BitLocker; consumer-features policy only on Enterprise, Education and IoT Enterprise; diagnostic data off only on Enterprise, Education and Server; Unified Write Filter only on Enterprise and IoT Enterprise); Ubuntu autoinstall, Debian preseed, Kickstart for RHEL, Rocky and Alma 9 and 10 and Fedora, AutoYaST for SLES and Leap 15, Agama for SLES and Leap 16, archinstall. The agent installs on first boot before anyone logs in (Windows: a SYSTEM start-up task that retries until the agent has checked in), with baseline policies for disk, BitLocker or LUKS, firewall, RDP or SSH, local admin (the site's LAPS account), debloat and telemetry. Downloads are single files or a zip with inject scripts; answer-file secrets are never stored
- Agent client certificates (mTLS): an agent CA in `/etc/ulrmm/agent-ca` (created by install.sh/update.sh, kept by backup.sh and restore.sh), certificates issued at enrollment and to existing agents, renewal after two thirds of the lifetime, reset per device; modes off, optional (default) and required in Global Settings › Agent security, where required needs every agent to have shown its certificate and is refused while NATS listens beyond localhost. nginx asks API clients for a certificate and checks the NATS websocket through Django
- Agents enrolled through a deployment get the deployment's agent type and policy, a LAPS rotation within minutes and a BitLocker key collection after half an hour
- Software catalog: archive packages (.zip, .7z, .tar.gz) with a setup command, exit codes and a detection rule; uploads of any size in 32 MiB parts that resume; large packages are downloaded by the agent itself with resume and sha256 check
- Software baselines: lists of winget, Chocolatey, hosted and Linux packages per automation policy or deployment. Agents install what is missing after setup, the server checks every item (inventory, file or registry rule), retries failed ones and checks installed ones again every day
- backup.sh leaves package files above 1 GiB out unless `--with-large-packages` and lists them in the MANIFEST
- The PowerShell install method checks the sha256 of the setup exe; Linux and macOS install commands keep their sha256 pin when SELF_BUILT_AGENTS_URL is set
- install.sh 99, update.sh 179, restore.sh 73, backup.sh 38

## 1.24.10.2026 (2026-10-24)

- Web interface 1.24.10.2026: right-click menus of the device list, the client tree, report templates, policies and scripts stay on screen
- Bulk action audit entries list the agent hostnames in a fixed order

## 2.21.10.2026 (2026-10-21)

- FreeBSD agents (amd64, arm64; tested on 14.4): install script for `sh` with sha256, ELF and architecture checks, rc.d service, self-healing through `/etc/cron.d`, MeshCentral agent on amd64 (it needs procfs, the agent adds the `/proc` line to `/etc/fstab`). Services, file logs (`/var/log/messages`), processes, terminal and commands with `sh`, performance history, system state (rc.d, ZFS, gmirror, graid, sysctl sensors), service checks, package inventory and updates with `pkg`, vulnerabilities from the FreeBSD VuXML database (`pkg audit`, severity unknown). New global default shell for FreeBSD. pfSense, OPNsense and TrueNAS CORE are refused by the installer
- TrueNAS SCALE: the Linux installer detects it and installs under `/root` (the rest of the system is read-only or replaced on every TrueNAS update); a POSTINIT init script restores the agent, its timer and the mesh agent after an update. Package scans and installs are refused ("package updates are managed by TrueNAS"); the inventory still works
- macOS install command checks the sha256 of the download when the server has it
- Fleet "Scan all" also queues a package scan on online FreeBSD agents

## 1.21.10.2026 (2026-10-21)

- Policy status of a check or task lists every agent it applies to, also before the first result ("Awaiting First Synchronization")
- A policy that reaches no agent is visible and editable only for roles that see every client, site and agent it is assigned to; a policy in a server default slot only for unrestricted users. Unassigned policies stay open, so a restricted role can still create one and assign it
- Editing an agent checks the chosen policy the same way as client and site edits ("You cannot assign this policy.")
- SMS test: network errors are reported as a message instead of an error 500; SMS requests time out after 15 seconds, a failed SMS alert is sent again on the next run as before
- Copying a policy copies its checks and tasks in their order (the order depended on the database before)
- Agent 1.21.10.2026 is the current agent version

## 7.20.10.2026 (2026-10-20)

- SDIO: fleet-wide list of newer pack drivers for the devices in the user's scope; progress of the index refresh (phase and counts), of the Microsoft Update Catalog check and of pack downloads (agent 7.20.10.2026)
- Overview widget "Actions" with pending and recently completed actions, optional client filter; pending count for the menu
- Agent 7.20.10.2026 is the current agent version

## 6.20.10.2026 (2026-10-20)

- Python is built with liblzma; the update rebuilds a Python without the lzma module (5.20.10.2026 stopped at the migration on such servers)
- The SDIO index reader loads lzma only when it reads, so a missing module cannot take the server down

## 5.20.10.2026 (2026-10-20)

- Drivers: SDIO driver pack indexes are fetched once a day from SDIO's web seed (only renamed index files, every piece checked against the torrent's SHA1 hashes where the seed has the neighbouring files) and matched against the driver lists of the Windows agents; newer drivers show per device, marked "BitTorrent only" when the seed does not serve the pack
- Drivers: fleet-wide approval of an SDIO driver version per hardware id (unrestricted role with package install permission and the two-factor step-up); approved drivers install on every matching agent from 5.20.10.2026 on whose patch policy does not exclude drivers, one job per agent, failed installs wait a week, installed ones are never sent again
- The package install script installs a driver folder the agent unpacked itself (signed drivers only, folder below ProgramData)
- Agent details list their patch policy rows in a stable order
- Agent 5.20.10.2026 is the current agent version

## 4.20.10.2026 (2026-10-20)

- Agent 4.20.10.2026 is the current agent version (winget without a signed-in user)

## 3.20.10.2026 (2026-10-20)

- Software: winget packages next to Chocolatey; the winget catalog is refreshed daily from the official index and searched on the server; installs need agent 3.20.10.2026 and report their exit code
- Drivers: daily check of the Microsoft Update Catalog per hardware id (cached a week, slow and polite), newer driver versions shown per device; one-click install downloads the cab from Microsoft's download hosts, checks Microsoft's checksum and installs it as a driver package
- Driver removal output keeps umlauts
- App update ids with characters such as & ! @ + are accepted
- Agent 3.20.10.2026 is the current agent version

## 2.20.10.2026 (2026-10-20)

- Removing a driver drops it from the device's driver list right away
- Agent 2.20.10.2026 is the current agent version

## 1.20.10.2026 (2026-10-20)

- Vulnerabilities: findings are split into "needs update" (a fixed version exists for the device's own release) and "no fix yet"; summaries, device counts and notifications count only findings with an update; device counts are computed on the server, so devices with more than 1,000 findings show the right numbers
- Windows drivers: daily driver and problem-device inventory per agent, refresh on demand, removal of driver packages installed as packages (never built-in drivers, never boot-critical classes)
- Windows Update: driver updates are scanned and listed as drivers; patch policies get a driver setting (off for existing policies); driver rows without a KB are kept
- Software packages: new kind "driver" (.zip or .cab with INF files) installed with pnputil, catalogs signature-checked, archive paths and sizes checked
- Agent 1.20.10.2026 is the current agent version

## 3.19.10.2026 (2026-10-19)

- Agents push a state document every five minutes (system units, mounts, time sync, RAID, sensors, network interfaces, containers and virtual machines, performance); the server keeps the latest state per agent and one metric sample per push
- Metric history: samples now carry named series (CPU, memory, swap, load, per-mount usage and inodes, per-interface rates and errors, temperatures, time offset, per-container CPU and memory, VM counts); new endpoints for the latest state, the series catalog and downsampled series; retention is a global setting (default 30 days)
- New check types: systemd unit, container, and metric threshold (warning and error thresholds above or below, averaged over N samples, judged on every push); policies, alert templates and failing-task actions work with them
- The old five-minute remote sampler skips agents that push state; it keeps sampling older agents
- Site and client warning flags no longer depend on row order when several agents report problems
- Agent 1.19.10.2026 is the current agent version

## 2.19.10.2026 (2026-10-19)

- No changes here; version kept in step with the other components

## 1.19.10.2026 (2026-10-19)

- Web interface rebuilt file by file with the same look and behaviour (see the web changelog)
- Dashboard info tells the web app whether the user may run policy tasks on demand

## 3.18.10.2026 (2026-10-18)

- Changes to other accounts and to roles need a current code from your authenticator app: password and two-factor resets of other users, API keys of other users, creating, editing and deleting roles, and changing another user's role, active state or dashboard block; API-key callers cannot do these at all
- Users and roles can only grant permissions and client or site scope they hold themselves; superusers are not limited
- Client- and site-restricted roles see only debug log lines of agents in their scope
- Installing Windows updates with nothing approved answers 400 and sends nothing to the agent; an unknown update guid answers 400
- A second patch policy for the same policy answers 400
- Role superusers are exempt from "block local user logon" like the built-in superuser
- Cancelling a reboot that already ran deletes the entry without contacting the agent
- Test suite rebuilt: 1,790 generated endpoint and task tests from the parity bench replace the old suite; the web app gains the code prompts for the account changes above

## 2.18.10.2026 (2026-10-18)

- Database migrations rebuilt as one squashed set per app; existing installs record them without any schema change, new installs run them from scratch. Installs must be on 1.18.10.2026 or newer before this update; going back to an older version afterwards needs a backup restore
- Audit log and debug log get indexes on time and agent, searches stay fast as the tables grow
- Older audit rows that still held script environment values in clear are masked
- One custom field value per client, site and agent, one software inventory per agent, one open alert per check or task; duplicates are merged on update
- Global key store names are unique; a second key with the same name answers 400
- Disk checks accept mount paths up to 255 characters
- Script snippet changes are audited like other objects (object type "scriptsnippet")

## 1.18.10.2026 (2026-10-18)

- Accounts, clients, policies, scripts, software, Windows updates, services, audit log, nats-api and the server scripts re-implemented; endpoints, database tables and agent messages are unchanged
- The dashboard web app is unchanged in this release
- Client- and site-restricted roles only see and change policies that reach agents in their scope; they cannot assign such policies, exclude foreign agents or move a site to a client outside their scope
- Running a policy task needs the permission to run tasks and runs only on agents the active policy applies to
- Blocking or disabling a user ends all its sessions at once, and blocked users can no longer use an existing session; the last active superuser cannot be disabled, blocked or deleted
- Password and two-factor resets, from the dashboard or with reset_password and reset_2fa, end the user's other sessions and API keys; the commands fail for unknown users
- API keys cannot belong to agent or installer accounts; an API key saved without an expiry date expires after 90 days
- Only superusers can end superuser sessions; ending a session is audited and the user's other sessions need the two-factor step-up again before MeshCentral terminal and files
- Malformed requests answer 400 with a short message instead of a server error across accounts, clients, deployments, policies, scripts, software, services, Windows updates and the audit log
- New audit rows for failed logins, ended sessions, cancelled pending actions, snippet changes, software installs, service actions and deployments; a change is rolled back when its audit row cannot be written
- Script environment values are masked for roles without script management and in audit rows; URL action audit rows show only scheme and host
- Deleting a script still used by checks, tasks or alert templates is refused and says where it is used; two snippets on one line are both expanded; script tests need keystore rights for global values
- Software installs need a valid chocolatey package id; duplicate software inventory rows are cleaned up
- Agent API: mesh node ids must be hex and cannot be taken from an agent of another site or from an online agent (cloned images); agent registration checks its fields and is throttled; agents reach only their own config and results
- Windows update scans skip malformed items, drop links that are not http(s) and cap text length; oversized software, disk and service lists are refused or cut
- nats-api stores over-long or invalid text cleaned and cut instead of dropping the whole update, and waits up to 5 minutes for the database at start
- install.sh and restore.sh support Debian 12/13 and Ubuntu 22.04/24.04; a failing install or restore step stops with an error instead of carrying on
- backup.sh adds a manifest and SHA256 checksums, never leaves a partial archive, needs passwordless sudo and refuses a second run at the same time
- restore.sh checks checksums, archive contents, database dumps and certificate paths before it changes the host, drops certbot hooks from the archive and restores the backup schedule
- MeshCentral location lookup is switched off on new and updated installs
- The Linux agent installer stops with an error when the agent install fails, refuses plain http download links and removes itself afterwards
- update.sh refuses an older version unless --force is given, stops on unknown options (--help lists them), refuses a second update at the same time and on a failed step prints the pre-update backup and the restore command

## 2.17.10.2026 (2026-10-17)

- Holders of "Manage Server Updates and Backups" can download server backups too, with the two-factor step-up; every download is audited

## 1.17.10.2026 (2026-10-17)

- Server update from the dashboard: the new-version notice and Help > Server update show the changes of the new version and start the update; the log follows live through the restart
- Server backups in the dashboard (Settings > Server Backups): sortable list, back up now, delete, download (superusers only), nightly schedule and retention per type
- update.sh takes a backup before every update (kept in /rmmbackups/pre-update); --no-backup skips it
- backup.sh reads its schedule and retention from /rmmbackups/backup.conf; --schedule replaces its crontab line instead of adding one and can switch the schedule off
- New role permission "Manage Server Updates and Backups"; every action needs the two-factor step-up and is audited
- Fresh installs schedule nightly backups

## 1.14.10.2026 (2026-10-14)

- Latest agent 1.14.10.2026: process list on macOS shows names and memory, process CPU is the current share of the whole machine

## 1.13.10.2026 (2026-10-13)

- Agents, core, alerts, checks, automated tasks and the server's shared modules re-implemented; endpoints, database tables, agent messages and management commands are unchanged
- Integration secrets (SMTP password, Twilio token, MeshCentral token, OpenAI token) are stored encrypted and no longer kept in the settings cache; existing values are encrypted by migration
- Client- and site-restricted roles only see and change policy checks and tasks of policies that reach agents in their scope
- Server scripts run with a minimal environment; URL actions refuse internal and reserved addresses and encode agent values; API keys need the same step-up as the dashboard for server-type alert templates
- Alert template environment values are masked for roles that cannot manage templates and in the agent details
- Alert notifications and actions are claimed atomically, so they are not sent twice; alert actions from check and task results run in a background task
- Snoozed alerts send no mail, SMS or action; resolving never creates a new alert
- Invalid input returns 400 instead of a server error across agents, alerts, checks and tasks; registry changes, process kills, recoveries and maintenance actions are audited
- MeshCentral wake-on-LAN works again; tasks created by earlier versions are still synced and removed on the agents
- SMTP STARTTLS verifies the server certificate

## 5.11.10.2026 (2026-10-11)

- Agent 3.11.10.2026 is the latest agent version (dependency update, no known vulnerabilities)

## 4.11.10.2026 (2026-10-11)

- Agent 2.11.10.2026 is the latest agent version; the agent build toolchain is Go 1.27.2 and clears the known net/http, HTTP/2, TLS and text vulnerabilities

## 3.11.10.2026 (2026-10-11)

- Agent 1.11.10.2026 is the latest agent version and rolls out to the fleet

## 2.11.10.2026 (2026-10-11)

- Agent check-in config carries sha256 digests for the nushell and deno downloads and for a chocolatey install script mirrored on the server; agents verify downloads against them
- Agents with nobody logged in are shown the same way on every platform; natsapi no longer blanks the last logged-in user of Linux and macOS agents
- Streamed command output: the server subscribes before it publishes the command, so output of fast commands is no longer lost
- Registry browsing clamps page numbers and page sizes; path search pages through all results
- Terminal output with a split multi-byte character no longer breaks the dashboard decode

## 1.11.10.2026 (2026-10-11)

- About panel in the Help menu with versions, changelogs and donation links
- Single sign-on and reporting rebuilt as own apps; SSO sign-in now works end to end
- Reporting: role scope on every data query, relation and dependency; secret fields are no longer readable from templates; stricter asset uploads and serving; PDF rendering only loads report assets; schedules have an owner whose scope they run with; history is shown per user
- Report history from before the update is linked to the users who ran it

## 3.09.10.2026 (2026-10-09)

- No changes here; version kept in step with the other components

## 2.09.10.2026 (2026-10-09)

- Audit save for singletons created with a preset primary key

## 1.09.10.2026 (2026-10-09)

- App updates, notification channels, vulnerabilities for Windows and macOS, local admin rotation, assets and licenses, UniFi and OPNsense sync, agent protection

## 2.08.10.2026 (2026-10-08)

- Harden accounts, scripts, server actions, audit and the install templates

## 1.08.10.2026 (2026-10-08)

- RustDesk release check, server update and client pin from the dashboard

## 5.07.10.2026 (2026-10-07)

- Check downloads in the Linux installer before replacing the agent

## 4.07.10.2026 (2026-10-07)

- Keep devices awake from the dashboard, lid included

## 3.07.10.2026 (2026-10-07)

- Sign macOS agents with a fixed identifier

## 2.07.10.2026 (2026-10-07)

- Performance history, tags and groups, timeline, discovery, vulnerabilities, vault, recovery keys, dashboard widgets and POSIX management

## 1.07.10.2026 (2026-10-07)

- Device display name, pushed to MeshCentral

## 1.06.10.2026 (2026-10-06)

- Own script library, typed script variables and library sync

## 1.27.09.2026 (2026-09-27)

- Default agent double-click to the device page and move the old default

## 2.26.09.2026 (2026-09-26)

- Mark updates installing and clear them on results, check-in or timeout

## 1.26.09.2026 (2026-09-26)

- No changes here; version kept in step with the other components

## 3.25.09.2026 (2026-09-25)

- Software packages, Mac script and NATS fixes

## 2.25.09.2026 (2026-09-25)

- Agent 2.25.09.2026

## 1.25.09.2026 (2026-09-25)

- Maintenance Windows, endpoint health, network monitors and RustDesk client updates

## 2.24.09.2026 (2026-09-24)

- Send every reported Mac in the wake packet

## 1.24.09.2026 (2026-09-24)

- First release under the UniversalLocal RMM name

