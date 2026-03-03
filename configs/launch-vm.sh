#!/bin/bash
#
# launch-vm.sh — Launch QEMU VM for eBPF fuzzing
#
# Usage:
#   ./launch-vm.sh              # default: KASAN build
#   ./launch-vm.sh kasan        # KASAN (memory safety + coverage)
#   ./launch-vm.sh kcsan        # KCSAN (race detection, 4 CPUs)
#
# Prerequisites:
#   - QEMU with KVM support
#   - Kernel bzImage built from configs/kernel-5.11-*.config
#   - Root filesystem image from create-rootfs.sh
#
# Guest access:
#   ssh -i configs/rootfs.id_rsa -p 10021 root@localhost
#
# Shared directory (inside guest):
#   mount -t 9p -o trans=virtio,version=9p2000.L shared0 /mnt/shared
#

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
VARIANT="${1:-kasan}"

# ── Paths (adjust as needed) ────────────────────────────────────────
IMAGE="${SCRIPT_DIR}/rootfs.img"
SHARED_DIR="${PROJECT_DIR}"

case "$VARIANT" in
    kasan)
        BZIMAGE="${SCRIPT_DIR}/bzImage-kasan"
        MEM="4G"    # KASAN inflates memory ~3x
        SMP=2
        ;;
    kcsan)
        BZIMAGE="${SCRIPT_DIR}/bzImage-kcsan"
        MEM="2G"
        SMP=4       # More CPUs for race detection
        ;;
    *)
        echo "Usage: $0 [kasan|kcsan]"
        exit 1
        ;;
esac

# ── Validate files exist ────────────────────────────────────────────
for f in "$BZIMAGE" "$IMAGE"; do
    if [ ! -f "$f" ]; then
        echo "Error: $f not found"
        echo ""
        echo "Build steps:"
        echo "  1. Build kernel:  cd linux-5.11 && cp ../configs/kernel-5.11-${VARIANT}.config .config && make olddefconfig && make -j\$(nproc)"
        echo "  2. Copy bzImage:  cp arch/x86/boot/bzImage ../configs/bzImage-${VARIANT}"
        echo "  3. Build rootfs:  sudo ./configs/create-rootfs.sh"
        exit 1
    fi
done

# ── Kernel command line ──────────────────────────────────────────────
KCMD="console=ttyS0 root=/dev/vda earlyprintk=serial net.ifnames=0"
KCMD="${KCMD} nokaslr"            # Reproducible crash symbolization
KCMD="${KCMD} panic_on_warn=1"    # Sanitizer warns → kernel panic
KCMD="${KCMD} panic=86400"        # Reboot after 24h (not immediately)

if [ "$VARIANT" = "kasan" ]; then
    KCMD="${KCMD} kasan.fault=panic"
fi

# ── Launch ───────────────────────────────────────────────────────────
echo "=== Launching QEMU VM (${VARIANT}) ==="
echo "  Kernel:  ${BZIMAGE}"
echo "  Image:   ${IMAGE}"
echo "  Memory:  ${MEM}"
echo "  CPUs:    ${SMP}"
echo "  Shared:  ${SHARED_DIR} -> /mnt/shared"
echo "  SSH:     ssh -p 10021 root@localhost"
echo ""
echo "  Press Ctrl-A X to exit QEMU"
echo ""

exec qemu-system-x86_64 \
    -m "${MEM}" \
    -smp "${SMP}" \
    -cpu host \
    -enable-kvm \
    -kernel "${BZIMAGE}" \
    -append "${KCMD}" \
    -drive "file=${IMAGE},format=raw,if=virtio" \
    -net "user,host=10.0.2.10,hostfwd=tcp:127.0.0.1:10021-:22" \
    -net nic,model=e1000 \
    -virtfs "local,id=shared0,path=${SHARED_DIR},security_model=none,mount_tag=shared0" \
    -serial stdio \
    -display none \
    -no-reboot \
    -pidfile "${SCRIPT_DIR}/vm.pid" \
    2>&1 | tee "${SCRIPT_DIR}/vm-${VARIANT}.log"
