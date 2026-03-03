#!/bin/bash
#
# create-rootfs.sh — Build minimal Debian rootfs for eBPF fuzzing
#
# Usage:
#   sudo ./create-rootfs.sh [release]
#
# Default release: bullseye (Debian 11, compatible with 5.11 kernel)
#
# Requirements:
#   - debootstrap
#   - qemu-utils (for qemu-img, optional)
#   - Must run as root
#
# Output:
#   configs/rootfs.img       — ext4 disk image (2GB)
#   configs/rootfs.id_rsa    — SSH private key for root login
#

set -eux

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RELEASE="${1:-bullseye}"
IMAGE="${SCRIPT_DIR}/rootfs.img"
SSH_KEY="${SCRIPT_DIR}/rootfs.id_rsa"
ROOTFS="${SCRIPT_DIR}/rootfs.dir"
IMAGE_SIZE="2G"

# ── Packages ─────────────────────────────────────────────────────────
PACKAGES="openssh-server"
PACKAGES="${PACKAGES},curl,wget,tar,gzip"
PACKAGES="${PACKAGES},gcc,make,pkg-config"
PACKAGES="${PACKAGES},libc6-dev,libelf-dev,zlib1g-dev"
PACKAGES="${PACKAGES},strace,gdb"
PACKAGES="${PACKAGES},iproute2,iputils-ping,net-tools"
PACKAGES="${PACKAGES},kmod,udev"
PACKAGES="${PACKAGES},sudo,vim-tiny,less"
PACKAGES="${PACKAGES},procps,psmisc"
PACKAGES="${PACKAGES},ca-certificates"

# ── Generate SSH key ─────────────────────────────────────────────────
if [ ! -f "${SSH_KEY}" ]; then
    ssh-keygen -t rsa -b 4096 -f "${SSH_KEY}" -N "" -C "ebpf-fuzz-vm"
fi

# ── Debootstrap ──────────────────────────────────────────────────────
rm -rf "${ROOTFS}"
mkdir -p "${ROOTFS}"

debootstrap \
    --arch=amd64 \
    --include="${PACKAGES}" \
    --components=main,contrib \
    "${RELEASE}" \
    "${ROOTFS}" \
    http://deb.debian.org/debian

# ── Configure rootfs ─────────────────────────────────────────────────

# 1. Passwordless root login
sed -i 's/^root:\*:/root::/' "${ROOTFS}/etc/shadow"

# 2. SSH authorized keys
mkdir -p "${ROOTFS}/root/.ssh"
cp "${SSH_KEY}.pub" "${ROOTFS}/root/.ssh/authorized_keys"
chmod 700 "${ROOTFS}/root/.ssh"
chmod 600 "${ROOTFS}/root/.ssh/authorized_keys"

# 3. SSH config
mkdir -p "${ROOTFS}/etc/ssh/sshd_config.d"
cat > "${ROOTFS}/etc/ssh/sshd_config.d/fuzzing.conf" << 'EOF'
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
ClientAliveInterval 420
EOF

# 4. Serial console
chroot "${ROOTFS}" systemctl enable serial-getty@ttyS0.service || true

# 5. Network: DHCP on eth0
mkdir -p "${ROOTFS}/etc/systemd/network"
cat > "${ROOTFS}/etc/systemd/network/10-eth0.network" << 'EOF'
[Match]
Name=eth0

[Network]
DHCP=yes
EOF
chroot "${ROOTFS}" systemctl enable systemd-networkd || true

# 6. fstab
cat > "${ROOTFS}/etc/fstab" << 'EOF'
/dev/sda            /                 ext4    defaults    0 1
none                /sys/kernel/debug debugfs defaults    0 0
none                /sys/fs/bpf       bpf     defaults    0 0
none                /sys/kernel/config configfs defaults  0 0
EOF

# 7. Boot-time BPF environment setup
cat > "${ROOTFS}/root/setup-bpf.sh" << 'SETUP'
#!/bin/bash
# Set up BPF environment after boot

# Mount 9pfs shared directory (host project dir)
mkdir -p /mnt/shared
mount -t 9p -o trans=virtio,version=9p2000.L shared0 /mnt/shared 2>/dev/null || true

# Enable unprivileged BPF
sysctl -w kernel.unprivileged_bpf_disabled=0 2>/dev/null || true

# Enable JIT
sysctl -w net.core.bpf_jit_enable=1 2>/dev/null || true

# Mount bpffs
mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true

echo "BPF environment ready."
echo "  Project dir: /mnt/shared"
echo "  Run fuzzer:  cd /mnt/shared && make harness && sudo ./verifier_harness -n 1000"
SETUP
chmod +x "${ROOTFS}/root/setup-bpf.sh"

# Auto-run on login
echo '[ -x /root/setup-bpf.sh ] && /root/setup-bpf.sh' >> "${ROOTFS}/root/.profile"

# 8. Hostname
echo "fuzzbox" > "${ROOTFS}/etc/hostname"

# ── Create disk image ────────────────────────────────────────────────
rm -f "${IMAGE}"
dd if=/dev/zero of="${IMAGE}" bs=1 count=0 seek="${IMAGE_SIZE}"
mkfs.ext4 -F -L rootfs "${IMAGE}"

MOUNT_DIR=$(mktemp -d)
mount -o loop "${IMAGE}" "${MOUNT_DIR}"
cp -a "${ROOTFS}/." "${MOUNT_DIR}/"
umount "${MOUNT_DIR}"
rmdir "${MOUNT_DIR}"

# ── Cleanup ──────────────────────────────────────────────────────────
rm -rf "${ROOTFS}"

echo ""
echo "=== Done ==="
echo "  Image:    ${IMAGE}"
echo "  SSH key:  ${SSH_KEY}"
echo ""
echo "Next steps:"
echo "  1. Build kernel:  cd linux-5.11 && cp ../configs/kernel-5.11-kasan.config .config && make olddefconfig && make -j\$(nproc)"
echo "  2. Copy bzImage:  cp arch/x86/boot/bzImage ../configs/bzImage-kasan"
echo "  3. Launch VM:     ./configs/launch-vm.sh kasan"
echo "  4. SSH into VM:   ssh -i configs/rootfs.id_rsa -p 10021 root@localhost"
