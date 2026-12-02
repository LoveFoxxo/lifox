# Lifox Independent Kernel

> **独立实现声明**：本分支是 Lifox 的独立实验基线，永久不参与 `main` 的 merge，不接受以合并进 `main` 为目标的 Pull Request，也不把上游合并提示视为待办。新功能只能在独立审阅、独立测试和明确同意后进入本分支。
>
> 正式入口为 `https://github.com/LoveFoxxo/lifox-independent`，该仓库不创建 `main` 分支；`LoveFoxxo/lifox` 中的同名 orphan 分支仅作镜像。任何 GitHub PR/merge 提示都不构成合并授权。
>
> 本树仍以 Linux GPL-2.0-only 内核为技术基础；独立指开发历史与合并治理独立，不表示脱离 Linux 许可证或上游安全修复责任。

## 1. 当前基线

- 上游技术基线：Linux `7.4.0-rc4`；原参考点为 `4f069ab1ec24`。
- 已验证架构：x86_64。其他架构即使仍保留源码，也不视为已验证目标。
- 默认配置：`linux-native-ai.config`，构建时由 `scripts/build-lifox.sh` 复制到独立 `O=` 输出目录并执行 `olddefconfig`。
- 两个原参考子模块路径 `lib_math/`、`lib_security/` 已由实际参与构建的 `lifox-lib-math/`、`lifox-lib-security/` 替代。内核通过薄适配编译单元直接构建独立库中的 `kernel/` 实现，不维护第二份算法副本。

## 2. 安全边界与不变量

1. 关键安全路径失败关闭：加密算法、密钥或反弹内存不可用时不写明文 swap。
2. 不将 Armadillo、OpenSSL、liboqs 等用户态实现直接链接进 ring0；内核适配代码只能使用内核 API、固定宽度整数和可失败分配。
3. 不用自写 PRNG 替代内核 CSPRNG。数学库负责无偏有界随机、密钥材料边界和 IV 域分离，熵来自 `get_random_bytes()`。
4. 不通过缩小 `order` 或缩短普通 `mmap` 返回长度破坏 Linux 内存 ABI。高持有者的 `brk` 可以返回实际较短结果；匿名 `mmap` 在高水位时明确返回 `ENOMEM`。
5. 不宣称 AES-XTS 提供认证或防回滚。它防止离线直接读取交换数据，但不能检测恶意磁盘改写；需要该保证时应使用受信硬件与完整磁盘完整性体系。
6. 每次 `swapon` 都生成新密钥，密钥不写盘；休眠/恢复与不定期换密钥模型不兼容，因此 `CONFIG_HIBERNATION=n`。

## 3. 驱动与文件系统收敛

### 3.1 驱动白名单

保留以下驱动族及其必要依赖：

- ACPI、时钟、复位、GPIO、pinctrl、I²C/I3C/SPI、MFD、regulator、RTC、watchdog、thermal/hwmon 等板级电路；
- CPU、cpufreq/cpuidle、内存、DMA/IOMMU、中断与主板平台驱动；
- USB host/gadget/storage/HID、Android binder 及 USB 网络 tethering 所需通路；
- Wi-Fi、Bluetooth、Ethernet、常见 PHY/MDIO/PCS 与 VirtIO 网络；
- SATA/AHCI/SCSI 与 NVMe 两类主存储，以及 USB storage、MMC/SD 等明确兼容通路；
- PCI/PCIe、Thunderbolt、常见扩展卡、VirtIO 和必要的虚拟化平台支持；
- DRM/KMS 通用框架及各系通用显卡驱动；
- 音频、输入和固件加载所需的通用驱动。

已删除媒体采集、InfiniBand、FireWire、ISDN/ATM、NFC、FPGA、CXL、远程处理器、存储 target、VME、1-Wire、IrDA、HAM radio、WAN 等不在白名单内的源码及其构建引用。Ethernet 被明确保留为系统基本联网能力，不因原需求只点名 Wi-Fi/蓝牙而误删。

### 3.2 文件系统

仅保留三种磁盘格式：

| 格式 | 内置用途 |
| --- | --- |
| ext4 | 通用 rootfs、兼容性与日志可靠性 |
| XFS | 大规模高并发数据与rootfs选择 |
| VFAT/FAT | EFI System Partition、固件及可移动设备兼容 |

proc、sysfs、tmpfs、devtmpfs、kernfs、cgroup 等属于系统运行所必需的伪文件系统，不计入磁盘格式额度。其他磁盘/网络文件系统（包括 Btrfs、F2FS、NFS、CIFS、NTFS、exFAT、ISO9660、FUSE、overlayfs 等）已删除或从配置中失败关闭。

`scripts/lifox-audit.py` 同时检查必需配置、禁用配置和已删除目录，避免只改 `.config` 而留下可重新启用的入口。

## 4. 树形 ring0/ring3 内存策略

### 4.1 结构

- ring0 与 ring3 使用不同根节点；ring0 下预置 core、I/O、crypto 服务节点。
- 每个用户 `mm_struct` 对应一个 ring3 节点，fork/exec 形成可任意分叉的层级。
- 节点退出时，其子节点在全局树锁内回接到最近存活祖先，权重总和与节点计数同步更新，不留下悬垂父指针。
- 底层伙伴系统、SLAB、页回收和 memcg 仍保留；Lifox 在这些成熟机制之前增加层级准入，而不是用未经验证的分配器替换整个内核。

### 4.2 权重与水位

用户总软预算先取物理内存的 75%，再按节点权重占 ring3 总权重的比例分配；单节点最小预算为 16384 页，硬上限在 balanced 模式为软预算两倍、strict 模式等于软预算。持有量使用 `mm->total_vm`，因此尚未缺页的匿名映射也进入决策，不能靠“只映射不触碰”绕过。

- 当前持有低且请求不超过硬上限：批准完整申请；
- 当前持有已高但请求仍可落在硬上限内：`brk` 增长折半，普通匿名 `mmap` 拒绝；
- 超过硬上限或页数计算溢出：拒绝；
- `audit` 只观察，不限制。

ring0 使用不可回收 slab 与页表的当前占用作为保守近似。只限制可阻塞、非原子、非 `__GFP_NOFAIL`、非 `__GFP_HIGH`、非 `PF_MEMALLOC` 的可失败路径；balanced 默认不拒绝 order-0 内核页，strict 下也只对允许 `__GFP_NORETRY` 的 order-0 请求实施硬限制。内核分配从不“减半返回”。

### 4.3 模式与接口

`/init` 将 `lifox.mem=audit|balanced|strict` 映射为 0/1/2，写入：

```text
/sys/module/lifox_memory_adapter/parameters/memory_mode
```

该参数由范围校验 setter 保护，只接受 0..2。新增 `prctl`：

- `PR_LIFOX_MEM_SET_WEIGHT`（82）：权重 1..1024；降低自身权重无需特权，提高权重需要 `CAP_SYS_ADMIN`。
- `PR_LIFOX_MEM_GET_STATUS`（83）：读取 `struct lifox_mem_status`，包含 ring、权重、节点数、模式、持有页与预算页。

## 5. AES-256-XTS 加密 swap

### 5.1 密钥与 IV

- 每个 swap area 在 `swapon` 时生成 64 字节 XTS 密钥材料（两个独立 AES-256 子密钥）和 16 字节随机 area salt。
- 密钥由数学库从内核 CSPRNG 取得；设置进 crypto tfm 后，原始材料使用 `memzero_explicit` 清除。
- 每页 IV 由 area salt、swap type 和 swap offset 进行域分离；同一槽位读写使用同一 IV，不同 area 不共享 salt。
- 算法不可用、请求分配失败或加密失败都会拒绝操作，不存在“密钥为空则明文”的分支。

### 5.2 异步 I/O

写入时使用同阶密文反弹 folio，原 swap-cache folio 始终保留明文并按原有 writeback 语义完成；写入失败会重新标记脏页。读取时块层先写入密文反弹页，完成回调只排队工作，不在中断上下文睡眠；工作队列解密到原页后才标记 uptodate。任一页失败会清空原页内容并保持失败状态。`swapoff` 在销毁 tfm 前排空解密工作队列。

swap 签名/头部不是用户有效载荷；所有实际换出的数据页经过加密。zswap 是内存压缩缓存，其最终写回磁盘仍经过该路径。随机密钥使休眠恢复不受支持。

## 6. OpenSSL / OQS accel

`lifox-lib-security/openssl-oqs-accel/` 是真实可加载的 OpenSSL 3.x/4.x provider：

- 提供 SHA2-256 与 SHA2-512，通过 Linux `AF_ALG` 调用内核哈希实现；
- 不提供 MD5、SHA1 或其他弱算法，不实现未经验证的“国产/后量子自写算法”；
- 后量子 KEM/签名仍由 liboqs 与既有 oqs-provider 负责；本 provider 加速其周边经典哈希通路；
- AF_ALG 无法复制进行中的哈希状态，因此 in-flight `dupctx` 明确失败，而不是复制出错误状态；
- `build-openssl.sh` 使用独立前缀构建随树 OpenSSL 和本 provider，不覆盖宿主机 OpenSSL；provider 直接调用 `AF_ALG`，不依赖 OpenSSL 4 已废弃的 `afalgeng`；`openssl-oqs-accel` 是统一入口。

### 60% 的准确含义

`crypto/lifox-services.json` 定义五个 **Lifox 自己管理的安全服务面**：启动随机与域分离、swap 密钥生命周期、OpenSSL/OQS AF_ALG provider、AES-XTS 块变换、RSA/SHA-512 模块签名。前三项由两个独立库负责，后两项复用内核成熟实现，因此是 `3/5 = 60%`。这不是整个上游 Linux crypto API 的代码行数或算法数量占比，也不应被解释为完成了 60% 上游代码替换。

## 7. 正式 `/init` 与下一节点界面

`usr/lifox-initramfs/init` 是静态 BusyBox initramfs 的 PID 1 入口：

1. 挂载 devtmpfs/proc/sysfs/tmpfs，设置收敛权限；
2. 从 `LIFOXCFG` 读取只接受 `key=value` 的持久策略，不使用 `source`/`eval`；
3. 解析命令行并覆盖持久值，非法 Lifox 参数失败关闭；
4. 应用并验证内存模式；
5. 仅在命令行明确存在 `lifox.persist=1` 时，将完整生效策略原子写入 `LIFOXCFG/lifox-boot.conf`，随后 remount 为只读；
6. 可选启动硬编码 HTML 只读界面及 CGI 服务端校验；CGI 不写配置、不启动 shell；
7. 等待并挂载经过校验的 root，选择固定的 systemd/SysV/OpenRC 路径，移动 dev/proc/sys/run，执行正式 `switch_root`。

默认不开放 rescue shell、不启用网络、不启动 HTTP。监听非回环地址必须同时显式配置 `lifox.net=dhcp` 和 `lifox.ui_addr=<IPv4>`。UI 使用本地静态资源、严格 CSP、服务端二次校验和移动端布局。

### 参数表

| 参数 | 允许值/约束 | 默认值 |
| --- | --- | --- |
| `lifox.root` / `root=` | `/dev/...`、`UUID=`、`LABEL=`、`PARTUUID=`、`PARTLABEL=`；禁止空白和 shell 元字符 | `LABEL=LIFOXROOT` |
| `lifox.rootfstype` | `auto`、`ext4`、`xfs` | `auto` |
| `lifox.rootflags` | 1..256 个受限挂载字符 | `defaults` |
| `lifox.rootmode` | `ro`、`rw` | `ro` |
| `lifox.init` | `auto`、`systemd`、`sysv`、`openrc` | `auto` |
| `lifox.mem` | `audit`、`balanced`、`strict` | `balanced` |
| `lifox.ui` | `off`、`readonly` | `off` |
| `lifox.ui_addr` / `lifox.ui_port` | 合法 IPv4 / 1024..65535 | `127.0.0.1` / `8080` |
| `lifox.net` / `lifox.iface` | `off`、`dhcp` / 最长 15 字符接口名 | `off` / `eth0` |
| `lifox.timeout` | 1..120 秒 | `20` |
| `lifox.loglevel` | 0..7 | `4` |
| `lifox.config` | 与 root 相同的受限设备标识 | `LABEL=LIFOXCFG` |
| `lifox.persist` | 仅命令行，0/1 | `0` |
| `lifox.rescue` | 仅命令行，0/1；属于显式高风险救援入口 | `0` |

脚本可直接执行 `init --self-test`；CGI 通过 `init --validate KEY VALUE` 调用同一验证逻辑，避免前后端规则漂移。

## 8. 构建与测试

Debian 构建依赖示例：

```bash
apt-get install build-essential flex bison bc libelf-dev dwarves \
  libncurses-dev kmod cpio xz-utils zstd busybox-static \
  libssl-dev pkg-config cmake ninja-build shellcheck qemu-system-x86 e2fsprogs

git clone https://github.com/LoveFoxxo/lifox-independent.git
cd lifox
git checkout lifox-independent-20261202
git submodule update --init lifox-lib-math lifox-lib-security

# 静态脚本、init 自测、provider 已知答案测试和 diff 检查
scripts/build-lifox.sh check

# 配置与策略审计
scripts/build-lifox.sh configure

# 完整内核与内嵌 initramfs
scripts/build-lifox.sh kernel

# 可选：隔离构建正式 OpenSSL 运行时，不覆盖系统安装
scripts/build-lifox.sh openssl

# 完整 QEMU 验收：switch_root、内存接口、换页完整性、密文扫描和持久化
scripts/build-lifox.sh kernel
tools/testing/selftests/lifox/run-qemu.sh
```

可用 `LIFOX_BUILD`、`LIFOX_TEST`、`JOBS`、`BUSYBOX` 覆盖路径和并行度。内核与完整 OpenSSL 的生成物留在独立构建目录；provider 和自测程序的少量本地产物由各自 `.gitignore` 排除，并可由对应 `clean` 目标清理。

### 当前验证范围（2026-12-02 实际执行）

- ShellCheck 以 `sh`/`warning` 级别通过 init、CGI、构建和 QEMU 脚本；两个 C 自测程序以 `-Wall -Wextra -Werror` 静态编译通过，`git diff --check` 通过。
- `/init --self-test` 覆盖合法输入、shell 元字符、路径逃逸、非法协议、危险持久化/救援参数和未知字段，结果为 `LIFOX_INIT_SELF_TEST=PASS`。
- 配置审计通过：新库、AES/XTS、AF_ALG、三种磁盘格式、禁用驱动/文件系统与 60% 服务面定义均符合约束；完整 x86_64 内核、模块 MODPOST 和内嵌 initramfs 构建成功，`bzImage` 已生成。
- QEMU 使用 256 MiB RAM、双 vCPU、ext4 root、256 MiB swap 和独立 LIFOXCFG 盘，真实 `switch_root`、prctl/权重/fork/exec 内存测试、原子持久化及运行时策略交接均通过。
- swap 测试在父子进程分别填充并校验 112 MiB 数据，运行期间 `SwapTotal-SwapFree` 峰值从 0 增至 32220 KiB；全量数据读回一致，扫描整块 256 MiB swap 未发现 `LIFOX_PLAINTEXT_SENTINEL_V1`，最终为 `TEST_RESULT=PASS`。
- 随树 OpenSSL 4.2.0-dev 已在隔离前缀完整构建，provider 也使用该隔离二进制，对空输入与含 NUL 的二进制输入执行 SHA-256/SHA-512，结果与系统 OpenSSL 逐项一致，结果为 `LIFOX_OPENSSL_OQS_ACCEL_TEST=PASS`。

以上结果只覆盖该次构建与测试矩阵；后续改动必须重新运行，不得沿用旧的通过结论。

## 9. 尚未覆盖与部署纪律

- 当前不是通用发行版，也未完成所有真实主板、Android 设备、GPU、Wi-Fi 固件、SATA/NVMe 型号的兼容矩阵。
- 尚需 KASAN/KCSAN/UBSAN/lockdep、故障注入、swap 压力长稳、并发 swapoff、内存热插拔和断电恢复测试。
- AES-XTS 不提供认证；OpenSSL provider 不等于 FIPS 认证；后量子安全取决于所选 liboqs 算法及独立审计。
- 上生产前必须保留可启动恢复介质、验证签名模块与引导链、限制命令行和 `LIFOXCFG` 写权限，并完成回滚演练。

## 10. 许可证

内核及 Lifox 内核适配代码遵循 GPL-2.0-only；OpenSSL provider 使用 Apache-2.0。各独立参考组件保留原许可证与 `UPSTREAMS.md`。第三方源码被纳入构建不表示其上游对 Lifox 修改作出背书。
