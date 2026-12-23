# ISO builder

The deployment builder makes install media that set up Windows or Linux without questions and enroll the agent on the first boot. This guide covers what you need, how to build an image, which systems were tested and what to do when something fails.

> **The full ISO erases the target disk without asking.** Test each new image in a virtual machine first, and remove the medium after the install.

## Before you start

- The dashboard and the API use a certificate that devices trust. Deployments are not available on a server in insecure mode (self-signed Docker test setup).
- The agent packages are built: `update.sh` does this on a standard installation, `docker compose run --rm agents` with Docker. The builder says so when they are missing.
- Free disk space on the server: the size of the base image, the size of the built image and 1 GiB in reserve. The server checks this before a download, an upload and a build.
- A role with the deployment permissions, and the two-factor code for uploads and builds.
- A license for the system you install. Windows, Windows Server, RHEL and SUSE Linux Enterprise images are not offered as downloads; upload your own.

## Build an image

1. Open **Deployment builder**. Under **Scope**, choose the client, the site and how long the enrollment stays valid. A device installed after that date cannot enroll.
2. Under **Target**, choose **OS image** and the system. If the base image is missing, choose **Download**, add a mirror link, or upload the file on the **Images** page.
3. Choose hardening, software and the settings of the system: host name, language, time zone, administrator, disk, encryption, packages.
4. Under **Preview & export**, check the answer file. Save generated passwords and the disk passphrase now: **they are shown once and stored nowhere**.
5. Choose the output:

| Output | Use it when |
| --- | --- |
| **Full bootable ISO** | One medium that boots and installs by itself |
| **Instant seed ISO** | You keep the unchanged install medium and attach a small second drive with the answer file |
| **Download bundle (zip)** | You only need the answer files, for example for PXE |

6. For a full ISO, choose **Build ISO**. You can leave the page: the build goes on, and the page finds it again when you return. **Cancel build** stops it and removes the partial file.
7. Compare the SHA-256 shown with the file you downloaded.

A built image contains the enrollment token and the password of the administrator. Treat it as a secret and delete it from the library when the devices are installed. The library marks an image whose enrollment has expired with **token expired**.

## Base images

- Links in the builder point to the publishers' servers. When a publisher has replaced a release, the server reads the publisher's checksum file and takes the newest point release of the same version.
- Every download is compared with the publisher's SHA-256 before it can be used. If you add a link or a file without a checksum, the library shows **checksum not compared**.
- A canceled or interrupted download goes on where it stopped when you choose **Retry**.
- **Verify** on the Images page reads a file again and compares it with the recorded SHA-256.
- The server refuses a base image that belongs to another system than the target, and Windows images that are not 64-bit x86.

The details of a built image show the base image and its SHA-256, the target, the versions of server and agent, and who built it. Two builds of the same settings are not identical byte for byte, because each holds a new enrollment token.

## Which disk is erased

| Installer | Without a disk name in the settings |
| --- | --- |
| Debian | The only disk. With several disks, the installer asks |
| Ubuntu | The installer chooses one of the disks |
| RHEL, Rocky, AlmaLinux, Fedora | The only fixed disk. With several disks, the installer asks. With disk encryption it stops instead: enter the disk name and build again |
| Windows | Disk 0, or the number in the settings |

Enter a stable name such as `/dev/disk/by-id/...` for machines with several disks, or detach the other disks. The installer medium itself is never the target.

## Start the image

- **Virtual machine**: attach the ISO as a CD drive, and put the disk before the CD in the boot order. An empty disk is skipped at the first start, and the installed system starts afterwards.
- **USB stick**: the build result says which way works. Debian, Rocky and AlmaLinux images start from a plain copy (`dd`) in BIOS and UEFI mode. For the others, use Rufus or Ventoy.
- **Windows on UEFI**: press a key when the screen shows `Press any key to boot from CD or DVD`. Without a key press, the firmware goes on to the next device.
- **Windows 11** needs TPM 2.0, UEFI with Secure Boot, 4 GiB memory and a 64 GiB disk, also in a virtual machine.
- **Secure Boot**: the builder does not change boot loaders or kernels, so they keep the signatures of their publisher. Secure Boot can stay on for systems that support it.

The first start waits for the network, installs the agent and enrolls the device. This needs name resolution and HTTPS to the API from the network of the device. The files of the first start, which hold the token, are deleted once the agent is enrolled.

## Tested systems

Tested on 22 December 2026 with real installs in virtual machines (QEMU, no hardware acceleration). "Checked" means that the automated tests build an image for the system and check its files; nobody has started that image yet.

| System | BIOS | UEFI | UEFI with Secure Boot | USB stick by plain copy |
| --- | --- | --- | --- | --- |
| Debian 13 | Installed, enrolled | Starts | Installed, enrolled | Starts |
| Rocky Linux 9 | Checked | Installed, enrolled | Checked | Starts (UEFI) |
| Windows 11 Pro | Not possible, Windows 11 needs UEFI | Not possible, Windows 11 needs Secure Boot | Installs unattended and restarts from the disk; the first sign-in was not tested yet | Use Rufus |
| Debian 12, Ubuntu, RHEL, AlmaLinux, Fedora, Rocky Linux 10 | Checked | Checked | Checked | See the build result |
| openSUSE Leap, SUSE Linux Enterprise, Arch Linux, CachyOS, EndeavourOS, Batocera | Checked | Checked | Not supported by all of them, turn it off if the medium does not start | See the build result |
| Windows 10, Windows Server 2019, 2022, 2025 | Checked | Checked | Checked | Use Rufus |

Base images are 64-bit x86.

## If something does not work

| Message or symptom | What to do |
| --- | --- |
| `agent build needed: run update.sh` | Build the agent packages, see [Before you start](#before-you-start) |
| `The base image does not match this target` | Choose the image of the same system and major version |
| `No known boot menu was found in the base image` | The medium has an unusual layout. Use the seed ISO or the publisher's standard image |
| `SHA-256 mismatch` | The download is damaged or the publisher replaced the file. Choose **Retry**, then compare the link and the checksum with the publisher's page |
| `Not enough free space` | Delete old images in the library, or make the disk larger |
| `the host resolves to a private address` | The server downloads from public addresses only. Upload the file instead |
| `The file changed on the disk` | The file is not the one that was checked. Delete it and download it again |
| The machine installs again after the restart | The CD comes before the disk in the boot order. Remove the medium |
| The installer asks for a disk | The machine has several fixed disks. Choose one, or enter its name in the settings and build again |
| The system runs, but the device does not appear | Check the date of the deployment, name resolution and HTTPS to the API. On Linux, read `journalctl -u ulrmm-agent-firstboot`; it tries again every 10 seconds |
| `Not available in insecure mode` | Use a trusted certificate. On Docker, set `ULRMM_TLS=own`, mount the certificate and remove `ULRMM_INSECURE` from `local_settings.py` |
