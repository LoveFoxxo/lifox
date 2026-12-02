#!/bin/sh
set -eu
src=$(
	CDPATH=
	cd -- "$(dirname -- "$0")/../../../.."
	pwd
)
build=${LIFOX_BUILD:-$(readlink -f "$src/../lifox-build")}
testdir=${LIFOX_TEST:-$build/qemu-test}
busybox=${BUSYBOX:-$(command -v busybox)}
kernel="$build/arch/x86/boot/bzImage"
[ -f "$kernel" ] || { echo 'build the kernel first' >&2; exit 1; }
mkdir -p "$testdir"
rootdir="$testdir/root"
rm -rf "$rootdir"
mkdir -p "$rootdir/bin" "$rootdir/sbin" "$rootdir/usr/bin" "$rootdir/usr/sbin" \
	"$rootdir/tests" "$rootdir/proc" "$rootdir/sys" "$rootdir/dev" \
	"$rootdir/run" "$rootdir/tmp" "$rootdir/mnt/config"
install -m 0755 "$busybox" "$rootdir/bin/busybox"
"$busybox" --install -s "$rootdir"
rm -f "$rootdir/sbin/init"
install -m 0755 "$src/tools/testing/selftests/lifox/qemu-init.sh" "$rootdir/sbin/init"
make -C "$src/tools/testing/selftests/lifox" clean all LDFLAGS=-static
install -m 0755 "$src/tools/testing/selftests/lifox/lifox-mm-test" "$rootdir/tests/lifox-mm-test"
install -m 0755 "$src/tools/testing/selftests/lifox/lifox-swap-test" "$rootdir/tests/lifox-swap-test"
truncate -s 512M "$testdir/root.img"
mkfs.ext4 -q -F -L LIFOXROOT -d "$rootdir" "$testdir/root.img"
truncate -s 256M "$testdir/swap.img"
mkdir -p "$testdir/config"
printf 'lifox.root=LABEL=LIFOXROOT\nlifox.rootfstype=ext4\nlifox.mem=audit\nlifox.ui=readonly\n' > "$testdir/config/lifox-boot.conf"
truncate -s 32M "$testdir/config.img"
mkfs.ext4 -q -F -L LIFOXCFG -d "$testdir/config" "$testdir/config.img"
timeout 300 qemu-system-x86_64 -machine q35,accel=tcg -cpu max -m 256M -smp 2 \
	-kernel "$kernel" -nographic -no-reboot \
	-drive file="$testdir/root.img",format=raw,if=virtio \
	-drive file="$testdir/swap.img",format=raw,if=virtio \
	-drive file="$testdir/config.img",format=raw,if=virtio \
	-append 'console=ttyS0 lifox.root=LABEL=LIFOXROOT lifox.rootfstype=ext4 lifox.mem=strict lifox.ui=readonly lifox.ui_addr=127.0.0.1 lifox.persist=1 lifox.rescue=0' \
	2>&1 | tee "$testdir/qemu.log"
grep -q '^TEST_RESULT=PASS' "$testdir/qemu.log"
