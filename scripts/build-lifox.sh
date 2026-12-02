#!/bin/sh
# Reproducible Lifox build scheduler: validate -> configure -> audit -> compile.
set -eu
src=$(
	CDPATH=
	cd -- "$(dirname -- "$0")/.."
	pwd
)
build=${LIFOX_BUILD:-$(readlink -f "$src/../lifox-build")}
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 2)}
stage=${1:-all}
busybox=${BUSYBOX:-$(command -v busybox || true)}
mkdir -p "$build"

configure()
{
	[ -n "$busybox" ] || { echo 'static BusyBox is required' >&2; exit 1; }
	if ldd "$busybox" 2>&1 | grep -q '=>'; then
		echo 'BusyBox must be statically linked (Debian: busybox-static)' >&2
		exit 1
	fi
	cp "$src/linux-native-ai.config" "$build/.config"
	"$src/scripts/config" --file "$build/.config" \
		-e LIFOX_MATH -e LIFOX_SECURITY -e LIFOX_MEMORY_POLICY \
		-e LIFOX_ENCRYPTED_SWAP -d HIBERNATION \
		-e CRYPTO_XTS -e CRYPTO_AES -e CRYPTO_AES_NI_INTEL \
		-e CRYPTO_USER_API_HASH -e CRYPTO_SHA256 -e CRYPTO_SHA512 \
		-e EXT4_FS -e XFS_FS -e FAT_FS -e VFAT_FS -e BLK_DEV_INITRD \
		-d PTP_1588_CLOCK -e PTP_1588_CLOCK_OPTIONAL -d PPS \
		-d PROVIDE_OHCI1394_DMA_INIT \
		-d BTRFS_FS -d F2FS_FS -d NFS_FS -d CIFS -d FUSE_FS
	list="$build/lifox-initramfs.list"
	sed -e "s|@@SRC@@|$src|g" -e "s|@@BUSYBOX@@|$busybox|g" \
		"$src/usr/lifox-initramfs/initramfs.list.in" > "$list"
	"$src/scripts/config" --file "$build/.config" --set-str INITRAMFS_SOURCE "$list"
	make -C "$src" O="$build" olddefconfig
	python3 "$src/scripts/lifox-audit.py" "$src" "$build/.config"
}

check()
{
	"$busybox" sh -n "$src/usr/lifox-initramfs/init"
	"$busybox" sh -n "$src/usr/lifox-initramfs/www/cgi-bin/validate"
	"$busybox" sh "$src/usr/lifox-initramfs/init" --self-test
	shellcheck -s sh -S warning \
		"$src/usr/lifox-initramfs/init" \
		"$src/usr/lifox-initramfs/www/cgi-bin/validate" \
		"$src/tools/testing/selftests/lifox/qemu-init.sh" \
		"$src/tools/testing/selftests/lifox/run-qemu.sh" \
		"$src/scripts/build-lifox.sh" \
		"$src/lifox-lib-security/openssl-oqs-accel/build-openssl.sh" \
		"$src/lifox-lib-security/openssl-oqs-accel/test-provider.sh" \
		"$src/lifox-lib-security/openssl-oqs-accel/openssl-oqs-accel"
	make -C "$src/tools/testing/selftests/lifox" clean all LDFLAGS=-static
	make -C "$src/lifox-lib-security/openssl-oqs-accel" clean all test
	git -C "$src" diff --check
}

case "$stage" in
check) check ;;
configure) configure ;;
kernel) configure; make -C "$src" O="$build" -j"$jobs" ;;
initramfs) configure; make -C "$src" O="$build" -j"$jobs" usr/initramfs_data.cpio.o ;;
openssl) "$src/lifox-lib-security/openssl-oqs-accel/build-openssl.sh" "$build/openssl-runtime" ;;
all) check; configure; make -C "$src" O="$build" -j"$jobs" ;;
*) echo "usage: $0 [check|configure|kernel|initramfs|openssl|all]" >&2; exit 2 ;;
esac
