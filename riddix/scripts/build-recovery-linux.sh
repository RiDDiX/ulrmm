#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

# Build a token-free amd64 base and iPXE payloads. Supply the two statically
# built cmd/ulrmm-recovery binaries and a trusted, installed kernel release.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1704067200}
umask 022
if [[ $# != 4 ]]; then
    echo "usage: $0 KERNEL_RELEASE RECOVERY RECOVERY.EXE OUTPUT_DIRECTORY" >&2
    exit 2
fi
kernel=$1
[[ $kernel =~ ^[0-9][a-zA-Z0-9.+_-]+$ && -r /boot/vmlinuz-$kernel ]]
iso_lib=${ISOLINUX_LIB:-/usr/lib/ISOLINUX}
sys_lib=${SYSLINUX_LIB:-/usr/lib/syslinux/modules/bios}
busybox=${BUSYBOX_STATIC:-$(command -v busybox)}
file -L "$busybox" "$2" | grep -c 'statically linked' | grep -qx 2
[[ $(head -c 2 "$3") == MZ ]]
mkdir -p "$4"
out=$(realpath "$4")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
root=$tmp/root
iso=$tmp/iso
mkdir -p "$root"/{bin,dev,etc,lib,proc,sys,tmp,media,run} "$iso"
install -m 755 "$busybox" "$root/bin/busybox"
install -m 755 "$2" "$root/bin/recovery"
install -m 644 "/boot/vmlinuz-$kernel" "$iso/vmlinuz"
# Resolve and flatten the exact kernel dependency order at build time.
for module in virtio_pci virtio_net e1000 e1000e igb ixgbe r8169 vmxnet3 hv_netvsc \
              usbnet cdc_ether xhci_pci ehci_pci usbhid hid_generic usb_storage uas \
              sd_mod sr_mod ata_piix ahci nvme virtio_blk virtio_scsi hv_storvsc vmw_pvscsi \
              megaraid_sas mpt3sas dm_mod dm_crypt ext4 btrfs xfs isofs vfat \
              nls_cp437 nls_ascii nls_utf8 nls_iso8859_1; do
    modprobe --set-version "$kernel" --show-depends "$module" 2>/dev/null || echo "optional module missing: $module" >&2
done | awk '$1=="insmod" && !seen[$2]++ {print $2}' >"$tmp/deps"
while read -r path; do
    mod=${path##*/}
    dest="$root/lib/${mod%%.ko*}.ko"
    case $path in
        *.xz) xz -dc "$path" >"$dest" ;;
        *.zst) zstd -dc "$path" >"$dest" ;;
        *.gz) gzip -dc "$path" >"$dest" ;;
        *.ko) cp "$path" "$dest" ;;
        *) exit 3 ;;
    esac
    echo "/lib/${dest##*/}" >>"$root/modules"
done <"$tmp/deps"
test -s "$root/modules"
cat >"$root/dhcp" <<'DHCP'
#!/bin/sh
case "$1" in
    bound|renew)
        ifconfig "$interface" "$ip" netmask "$subnet" up
        for gw in $router; do route add default gw "$gw" dev "$interface" && break; done
        : >/etc/resolv.conf
        for ns in $dns; do echo "nameserver $ns" >>/etc/resolv.conf; done ;;
esac
DHCP
cat >"$root/init" <<'INIT'
#!/bin/busybox sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
mount -t sysfs sys /sys
mount -t proc proc /proc
touch /run/ulrmm-live
echo "ULRMM Recovery - loading drivers"
while read -r driver; do insmod "$driver" 2>>/run/modules.log || true; done </modules
sleep 2
for dev in /dev/sr*; do
    [ -s /config.json ] && break
    [ -b "$dev" ] || continue
    mount -t iso9660 -o ro,nodev,nosuid,noexec "$dev" /media 2>/dev/null || continue
    for cfg in /media/ULRMM/CONFIG.JSON /media/ulrmm/config.json; do
        if [ -f "$cfg" ]; then cp "$cfg" /config.json; break; fi
    done
    umount /media
done
if [ -s /config.json ]; then
    echo "ULRMM Recovery - paired configuration found"
    for nic in /sys/class/net/*; do
        iface=${nic##*/}
        [ "$iface" != lo ] || continue
        ip link set "$iface" up
        udhcpc -n -q -t 4 -s /dhcp -i "$iface" && break
    done
    if /bin/recovery -config /config.json; then
        rm -f /config.json
        sync
        echo "Recovery finished. Remove the recovery medium before restarting."
    fi
else
    echo "No pairing config. Check the recovery CD or iPXE profile."
fi
exec /bin/sh
INIT
chmod 755 "$root/init" "$root/dhcp"
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
(cd "$root"; find . -print0 | sort -z | cpio --quiet --null --owner=0:0 --reproducible -o -H newc | gzip -n -6) >"$iso/initrd"
cp "$iso_lib/isolinux.bin" "$sys_lib/ldlinux.c32" "$iso/"
cat >"$iso/isolinux.cfg" <<'CFG'
DEFAULT recovery
PROMPT 0
TIMEOUT 1
LABEL recovery
    KERNEL /vmlinuz
    INITRD /initrd
    APPEND console=ttyS0,115200 console=tty0 quiet
CFG
cat >"$tmp/grub.cfg" <<'CFG'
search --file --set=root /vmlinuz
linux /vmlinuz console=ttyS0,115200 console=tty0 quiet
initrd /initrd
boot
CFG
grub-mkimage -O x86_64-efi -p /boot/grub -o "$tmp/BOOTX64.EFI" -c "$tmp/grub.cfg" \
    part_gpt part_msdos iso9660 fat normal linux search search_fs_file efi_gop echo boot
touch -d "@$SOURCE_DATE_EPOCH" "$tmp/BOOTX64.EFI"
truncate -s 8M "$iso/efi.img"
mkfs.vfat --invariant "$iso/efi.img" >/dev/null
# FAT directory creation times must not depend on the build wall clock.
fat() {
    LD_PRELOAD=${FAKETIME_LIB:-/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1} \
    FAKETIME="$(date -u -d "@$SOURCE_DATE_EPOCH" '+%F %T')" "$@"
}
test -r "${FAKETIME_LIB:-/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1}"
fat mmd -i "$iso/efi.img" ::/EFI ::/EFI/BOOT
fat mcopy -m -i "$iso/efi.img" "$tmp/BOOTX64.EFI" ::/EFI/BOOT/
find "$iso" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
stamp=$(date -u -d "@$SOURCE_DATE_EPOCH" '+%Y%m%d%H%M%S00')
xorriso -as mkisofs -quiet -iso-level 3 -J -V ULRMM_RECOVERY --modification-date="$stamp" \
    -b isolinux.bin -no-emul-boot -boot-load-size 4 -boot-info-table \
    -eltorito-alt-boot -e efi.img -no-emul-boot -o "$tmp/recovery.iso" "$iso"
install -m 644 "$iso/vmlinuz" "$iso/initrd" "$tmp/recovery.iso" "$out/"
install -m 644 "$3" "$out/recovery.exe"
(cd "$out"; sha256sum vmlinuz initrd recovery.iso recovery.exe)
