#!/bin/busybox sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
fail()
{
	printf 'TEST_RESULT=FAIL reason=%s\n' "$1" > /dev/console
	poweroff -f
	sleep 3600
}
grep -q ' /proc ' /proc/mounts || mount -t proc proc /proc || fail proc_mount
grep -q ' /sys ' /proc/mounts || mount -t sysfs sysfs /sys || fail sys_mount
mkdir -p /tmp /mnt/config || fail test_directories
mount -t tmpfs -o size=16m tmpfs /tmp || fail tmp_mount
swap_used()
{
	awk '/^SwapTotal:/ { total = $2 } /^SwapFree:/ { free = $2 }
		END { if (!total) exit 1; print total - free }' /proc/meminfo
}
printf 'LIFOX_QEMU_SWITCH_ROOT=PASS\n'
[ "$(cat /sys/module/lifox_memory_adapter/parameters/memory_mode)" = 2 ] || fail memory_mode
/tests/lifox-mm-test || fail mm_test
# Isolate swap integrity from the deliberately strict per-node admission budget.
printf '0\n' > /sys/module/lifox_memory_adapter/parameters/memory_mode || fail memory_audit_mode
mkswap /dev/vdb || fail mkswap
swapon /dev/vdb || fail encrypted_swapon
used_before=$(swap_used) || fail swap_used_before
used_after=$used_before
/tests/lifox-swap-test 112 112 &
test_pid=$!
while kill -0 "$test_pid" 2>/dev/null; do
	current=$(swap_used) || fail swap_used_sample
	[ "$current" -gt "$used_after" ] && used_after=$current
	sleep 1
done
wait "$test_pid" || fail swap_data
[ "$used_after" -gt "$used_before" ] || fail no_swap_usage
if dd if=/dev/vdb bs=1M count=256 2>/dev/null | strings | grep -Fq 'LIFOX_PLAINTEXT_SENTINEL_V1'; then
	fail plaintext_swap
fi
printf 'LIFOX_SWAP_CIPHERTEXT_SCAN=PASS used_before=%s used_after=%s\n' "$used_before" "$used_after"
mount -t ext4 -o ro LABEL=LIFOXCFG /mnt/config || fail config_mount
grep -q '^lifox.mem=strict$' /mnt/config/lifox-boot.conf || fail persistence
umount /mnt/config
[ -f /run/lifox/www/effective.conf ] || fail runtime_handoff
grep -q '^memory=strict$' /run/lifox/www/effective.conf || fail runtime_policy
printf 'LIFOX_INIT_PERSISTENCE=PASS\nTEST_RESULT=PASS\n'
poweroff -f
