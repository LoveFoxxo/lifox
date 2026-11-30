#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef LIFOX_ROOT_DEVICE
#define LIFOX_ROOT_DEVICE "/dev/vda"
#endif

static void fail(const char *operation)
{
    dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT_FATAL: %s: %s\n", operation,
            strerror(errno));
    sync();
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
}

static void make_directory(const char *path)
{
    if (mkdir(path, 0755) < 0 && errno != EEXIST)
        fail(path);
}

static void relocate_mount(const char *source, const char *destination)
{
    make_directory(destination);
    if (mount(source, destination, NULL, MS_MOVE, NULL) < 0)
        fail(destination);
}

int main(void)
{
    char *const arguments[] = { (char *)"switch_root", (char *)"/newroot",
                                (char *)"/sbin/init", NULL };
    int attempt;

    setvbuf(stdout, NULL, _IONBF, 0);
    umask(077);
    dprintf(STDOUT_FILENO, "LIFOX_INITRAMFS: production switch_root chain\n");
    make_directory("/dev");
    make_directory("/proc");
    make_directory("/sys");
    make_directory("/run");
    make_directory("/newroot");
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755") < 0 &&
        errno != EBUSY)
        fail("mount devtmpfs");
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
        fail("mount proc");
    if (mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
        fail("mount sysfs");
    if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16m") < 0)
        fail("mount run");

    for (attempt = 0; attempt < 100; ++attempt) {
        if (access(LIFOX_ROOT_DEVICE, F_OK) == 0)
            break;
        usleep(100000);
    }
    if (attempt == 100)
        fail("wait for " LIFOX_ROOT_DEVICE);
    if (mount(LIFOX_ROOT_DEVICE, "/newroot", "ext4", 0, NULL) < 0)
        fail("mount real ext4 root");
    if (access("/newroot/sbin/init", X_OK) < 0)
        fail("real /sbin/init executable");

    relocate_mount("/dev", "/newroot/dev");
    relocate_mount("/proc", "/newroot/proc");
    relocate_mount("/sys", "/newroot/sys");
    relocate_mount("/run", "/newroot/run");
    dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT: entering /newroot /sbin/init\n");
    execv("/bin/busybox", arguments);
    fail("busybox switch_root exec");
}
