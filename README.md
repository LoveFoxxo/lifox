<div align="center">

# LIFOX

### 面向 IPv4-only 场景的实验性 Linux 内核硬化分支

**减少遗留攻击面 · 白名单控制 · 失败关闭 · 强制模块签名 · 可复现验证**

[![QEMU](https://img.shields.io/badge/QEMU-ring0%20%2B%20switch__root%20PASS-2ea44f)](#验证结果)
[![Platform](https://img.shields.io/badge/Validated-x86__64-8250df)](#验证结果)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-d97706)](./COPYING)

</div>

> [!WARNING]
> **Lifox 仍是研究和安全实验版本，不是可直接投产的发行版。**
> 当前证据来自特定 x86_64 配置、隔离 QEMU、宿主单元测试和最小 ext4 根盘，不等于完整代码审计、硬件兼容性认证、长稳测试、性能认证或等级保护合规证书。任何“PASS”都只适用于本文明确给出的验证范围。

## 1. 项目概览

Lifox 基于上游 Linux 内核，保留明确需要的 IPv4、ext4、VirtIO、模块化和用户态控制通路，删除多类遗留协议与文件系统，并通过 Kbuild、CMake/CTest、签名模块和真实客户机启动验证修改结果。

当前开发分支：

```text
lifox/alloy-standalone-20261130
```

当前已验证的主要能力：

- ext2、ext3、IPv6 和指定遗留网络协议删除及构建引用清理；
- XZ 内核镜像、独立 `O=` 构建目录、staging 安装和强制模块签名；
- 内核内置、带溢出检查的页取整／容量增长／重试预算 API；
- wolfSSL 官方 LinuxKM 的签名 `.ko`、LKCAPI SHA-2 注册和 ring0 已知答案测试；
- initramfs 到真实 ext4 根盘的 BusyBox `switch_root` 双次启动；
- 内嵌 HTML/CSS 的裁剪 nginx，提供回环地址上的白名单启动策略控制；
- THP、2MiB／1GiB hugetlb、单个 nginx AppArmor profile、USB／8250／AHCI 控制；
- 每次启动独立的 Basic 认证令牌和 CSRF 令牌；
- v2 策略严格解析、`0600`、`fsync`、父目录同步和原子替换；
- 宿主运行时与 Lifox 目标证据分离的基线审计。

## 2. 架构与信任边界

### 2.1 ring0 与用户态不是同一融合概念

| 组件 | 运行位置 | 当前形态 | 说明 |
| --- | --- | --- | --- |
| `lib/lifox_math.c` | ring0 | **内置 vmlinux** | 独立 C 实现，不含 C++、异常、`malloc`、浮点、线程或用户态 ABI |
| wolfSSL LinuxKM | ring0 | **签名 `libwolfssl.ko`** | 官方 LinuxKM，cryptonly，当前注册 SHA-2 LKCAPI |
| `lifox_math_selftest.ko` | ring0 | 测试模块 | 不是正式开机必需组件 |
| `lifox_wolfssl_selftest.ko` | ring0 | 测试模块 | 验证 SHA-256、HMAC-SHA-256、HKDF-SHA-256 |
| nginx | 用户态 | 根盘中的裁剪 ELF | “内置”指集成到系统镜像，**不是把 nginx 搬进 ring0** |
| PID 1 策略执行器 | 用户态 | 静态链接 `/sbin/init` | 只写白名单 sysctl／sysfs，并回读结果 |
| AppArmor parser | 用户态 | 根盘工具 | 只加载指定 nginx profile |

Armadillo、mlpack、OpenBLAS、BoringSSL 等完整用户态库没有被直接搬入内核。宿主融合验证器与 ring0 自测是两套不同证据，不应混算覆盖率。

### 2.2 启动链

```text
bzImage + initramfs
  -> 挂载 devtmpfs / proc / sysfs / tmpfs
  -> 挂载真实 ext4 根盘
  -> BusyBox switch_root
  -> 静态 /sbin/init
  -> 读取 v2 策略；无效时使用安全默认值
  -> 设置 hard RLIMIT_CORE=0 和安全 sysctl
  -> 应用内存、AppArmor、USB、串口、SATA、CPU、swap 策略
  -> 回读状态；必需项失败则拒绝继续
  -> 生成本次启动认证令牌
  -> 启动回环 nginx
```

策略保存和策略执行分离：浏览器提交只原子保存“下次启动策略”，不会在 worker 进程中执行任意命令。PID 1 在下一次启动时通过固定接口应用并回读。

## 3. 浏览器控制面

### 3.1 可配置字段

表单使用固定 v2 序列化格式。除隐藏 `version` 外，所有字段都必须恰好出现一次；未列出的字段、重复字段和非规范数字都会被拒绝。

| 字段 | 允许值 | 实际接口与边界 |
| --- | --- | --- |
| `version` | 仅 `2` | 策略格式版本，旧 v1 不会误当成 v2 |
| `security_mode` | `baseline`、`hardened` | 影响固定安全 sysctl 组，例如 `perf_event_paranoid` 和用户命名空间 |
| `cpu_lock_khz` | `0` 或 `100000..10000000` | `0` 不锁频；非零值必须在 CPU 硬件 min/max 内，写入失败会尝试恢复旧值 |
| `swap_encryption` | `off`、`require` | 当前不会自动创建或启用加密 swap；启动时关闭未验证的活动 swap，`require` 因此失败关闭 |
| `compression` | 仅 `xz` | 下一次镜像使用 XZ/LZMA2；7z 不是可启动内核压缩格式 |
| `kptr_restrict` | `1`、`2` | `/proc/sys/kernel/kptr_restrict`，写入后回读 |
| `ip_forward` | `0`、`1` | IPv4 转发；仅确有路由业务时设为 1 |
| `thp_mode` | `never`、`madvise`、`always` | `/sys/kernel/mm/transparent_hugepage/enabled` |
| `hugepages_2m` | `0..1024` | `/proc/sys/vm/nr_hugepages`，要求回读数量完全一致 |
| `hugepages_1g` | `0..4` | 1GiB hstate；无对应接口时只接受 0，申请不足会失败 |
| `apparmor_nginx` | `disabled`、`enforce`、`complain` | 只管理 `lifox_nginx` 这一个 profile，不提供任意策略文本注入 |
| `usb_new_devices` | `enabled`、`disabled` | 逐 USB root hub 设置并回读 `authorized_default` |
| `serial_ports` | `enabled`、`disabled` | 8250 平台驱动 bind/unbind；活动 `ttyS*` 控制台共享驱动时拒绝关闭 |
| `sata_non_root` | `enabled`、`disabled` | 从稳定 PCI 设备目录筛选 AHCI，保留根盘祖先控制器，操作后回读驱动链接 |

基础页大小仍由架构固定：当前 x86_64 为 4KiB。浏览器不能把在线系统的基础页改成另一种大小；THP 和 hugetlb 是独立机制。

设备控制粒度必须准确理解：

- USB 是 **root-hub 新设备授权**，不是逐物理 USB 端口断电，也不会自动解绑已枚举设备；
- 串口是 **共享 8250 驱动** 的启停，不是任意单个 `ttyS*` 的独立电源管理；
- SATA 是 **非根 AHCI 控制器** 的 bind/unbind，不是逐 SATA 物理端口管理；
- 无对应硬件或接口时，部分操作可判定为 N/A，但必需的状态读取错误不会被伪装成成功。

### 3.2 AppArmor 粒度

`components/boot/lifox.nginx.apparmor` 只约束 `/lifox/bin/nginx`。规则允许其加载 libc、读取账号和 NSS 文件、操作 `/run/lifox` 与 `/etc/lifox`、使用回环 IPv4、切换 worker UID/GID，以及设置请求正文临时目录属主。其他文件和网络访问默认拒绝。

当前 QEMU 已验证 `disabled -> enforce` 的跨启动转换及 enforce 下真实 HTTP 读写；`complain` 使用同一 parser 的标准 `-C` 路径，但没有被写成已经完成独立跨启动认证。

### 3.3 认证、CSRF 与网络安全

- 默认只监听 `127.0.0.1:8080`，没有外部网卡监听；
- 每次启动使用 `getrandom()` 生成独立的 256 位 Basic 令牌和 256 位 CSRF 令牌；
- Basic 用户名固定为 `lifox`，令牌只打印到受保护的启动控制台，不写入 HTML；
- CSRF 令牌以隐藏字段嵌入页面，提交时先常量时间比较，再进入策略解析；
- CSRF 令牌不写入持久化策略，两个令牌均不会编译进二进制；
- 请求正文上限 4096 字节，Content-Type 必须严格为 `application/x-www-form-urlencoded`；
- HTML/CSS 编译进 nginx，无外部静态资源、无 JavaScript；
- 响应带 `default-src 'none'`、`no-store`、禁止 MIME 嗅探和 frame 的安全头；
- 当前管理通道是回环 HTTP，**没有 TLS**。不得直接改绑公网或不可信局域网；远程使用时应先建立受认证的本地端口转发或其他受保护通道。

## 4. 策略解析与持久化

`components/policy/` 是独立 C 实现，提供默认值、严格解析、规范化序列化和原子保存。

主要安全属性：

1. 固定 14 字段，缺字段、未知字段和重复字段全部拒绝；
2. 十进制解析拒绝前导零、超长输入和中间溢出，使用商／余数边界检查；
3. 页取整、容量增长等 ring0 数学接口使用 checked arithmetic；
4. 容量最多扩展两次，第三次请求返回范围错误；
5. 持久化文件固定 `0600`，写入临时文件后 `fsync`，原子替换并同步父目录；
6. 无效请求不会截断或部分覆盖上一版有效策略；
7. nginx 不接收任意路径、shell 命令或任意 sysctl 名称。

## 5. 协议与调试面裁剪

| 项目 | 当前状态 | 验证方式 |
| --- | --- | --- |
| ext2 / ext3 | 源实现与构建入口移除 | 文件系统注册缺席、挂载拒绝 |
| IPv6 | `net/ipv6/` 及上下游引用移除 | IPv6 socket 失败关闭，IPv4 保持可用 |
| X.25 / DECnet / IPX / AppleTalk | 遗留通路删除 | 配置和源码路径审计 |
| DCCP / RDS / TIPC | 指定协议删除 | 配置、源码路径和 TIPC 失败关闭审计 |
| debugfs | 默认关闭 | 客户机挂载拒绝 |
| `/proc/kcore` | 关闭 | 客户机节点缺席 |
| 模块签名 | RSA + SHA-512，强制签名 | 最终 staging 494 个 `.ko`，未签名计数 0 |

控制面 nginx 不链接 OpenSSL／libcrypto，也没有 HTTP SSL 模块。wolfSSL 当前仅作为 LinuxKM cryptonly 组件验证，**不表示内核已经形成完整 TLS 服务栈，也不表示所有用户态参考库中的弱协议源码都已清除**。

## 6. 构建

### 6.1 依赖

核心构建需要常见 Linux Kbuild 工具链、CMake、Python 3 和 C 编译器。运行不同验证还需要：

- QEMU x86_64、BusyBox、`mkfs.ext4`；
- AppArmor 用户态 `apparmor_parser`；
- nginx 源码检出，用于构建控制面；
- `lib_math`、`lib_security` 固定子模块，用于参考库和 wolfSSL 构建。

初始化主仓库：

```bash
git clone https://github.com/LoveFoxxo/lifox.git
cd lifox
git checkout lifox/alloy-standalone-20261130
git submodule update --init
```

可选控制面 nginx 源码放在仓库根目录的 `nginx/`。该目录以及 `mkcert/`、`lib_zip/` 是本地第三方检出，主仓库不重复 vendor 这些源码。本轮验证的 nginx revision 为 `e76b6746c92d8b1167f361977032d123f8f92393`：

```bash
git clone https://github.com/nginx/nginx.git nginx
git -C nginx checkout e76b6746c92d8b1167f361977032d123f8f92393
```

### 6.2 CMake + Kbuild

```bash
export LIFOX_BUILD="$PWD/../lifox-build"

cmake -S . -B "$LIFOX_BUILD"
cmake --build "$LIFOX_BUILD" --target lifox-config-audit
cmake --build "$LIFOX_BUILD" --target kernel -j2
ctest --test-dir "$LIFOX_BUILD" --output-on-failure
cmake --build "$LIFOX_BUILD" --target stage
```

输出位置：

```text
$LIFOX_BUILD/kbuild/arch/x86/boot/bzImage
$LIFOX_BUILD/kbuild/.config
$LIFOX_BUILD/stage/boot/
$LIFOX_BUILD/stage/lib/modules/
```

`stage` 只写构建目录，不运行宿主 `make install`，不改 bootloader，不替换当前运行内核。

CMake/`cmake-gui` 负责统一安全策略和可见 Kconfig 元数据，最终配置真值仍由内核自己的 Kconfig 与 `olddefconfig` 决定。当前显式 LSM 顺序不包含 SELinux，启用 AppArmor；THP 默认 MADVISE，USB 核心和 xHCI 内置以便控制面不依赖预载外部模块。

### 6.3 构建并测试 nginx

```bash
python3 scripts/lifox/build_policy_nginx.py \
  --source "$PWD" \
  --work-dir "$PWD/../lifox-nginx-work" \
  --output "$PWD/../lifox-nginx" \
  --jobs 4

python3 scripts/lifox/test_policy_nginx.py \
  --nginx "$PWD/../lifox-nginx/nginx" \
  --work-dir "$PWD/../lifox-nginx-test"
```

宿主回环测试会把测试目录和文件 chown 到 UID/GID 65534，因此当前测试命令需要相应权限。它不会开放外部监听，也不会读取或修改正式 `/etc/lifox/policy.conf`。

### 6.4 构建并验证 ring0 模块

```bash
python3 scripts/lifox/build_ring0.py \
  --source "$PWD" \
  --kbuild "$LIFOX_BUILD/kbuild" \
  --work-dir "$PWD/../lifox-ring0-work" \
  --output "$PWD/../lifox-ring0" \
  --jobs 4

python3 scripts/lifox/qemu_smoke.py \
  --kernel "$LIFOX_BUILD/kbuild/arch/x86/boot/bzImage" \
  --work-dir "$PWD/../lifox-qemu-ring0" \
  --qemu /usr/bin/qemu-system-x86_64 \
  --ring0-lib "$PWD/../lifox-ring0/libwolfssl.ko" \
  --ring0-selftest "$PWD/../lifox-ring0/lifox_wolfssl_selftest.ko" \
  --ring0-math-selftest "$PWD/../lifox-ring0/lifox_math_selftest.ko"
```

wolfSSL 从 `lib_security` 的 **Git HEAD 归档**构建；未提交的子模块工作树修改不会进入产物。wolfSSL 与 consumer 分开安装时，depmod 可能提示缺少 wolfSSL 符号，这是因为两个安装目录没有组成完整模块依赖树。最终判定以 QEMU 中按顺序加载后的真实符号解析和测试为准，不能忽略加载错误。

### 6.5 双次 `switch_root` 验证

```bash
python3 scripts/lifox/qemu_switch_root.py \
  --source "$PWD" \
  --kernel "$LIFOX_BUILD/kbuild/arch/x86/boot/bzImage" \
  --work-dir "$PWD/../lifox-switch-root" \
  --qemu /usr/bin/qemu-system-x86_64 \
  --nginx "$PWD/../lifox-nginx/nginx"
```

该脚本会：

1. 编译测试版和生产版 PID 1，确认生产版不含测试关机标记；
2. 制作 32MiB ext4 测试根盘；
3. 添加隔离 xHCI、非根 AHCI、VirtIO 根盘和活动串口控制台；
4. 第一次启动使用默认值，验证认证／CSRF 负向请求并提交 hardened v2 策略；
5. 第二次启动验证持久化、AppArmor enforce、THP／大页、USB、AHCI、串口和 sysctl 状态；
6. 生成 `switch-root-report.json` 和两次启动日志。

测试根盘中的 `/sbin/init` 是 **会主动关机的测试版**，不能直接部署。生产版目前进行静态编译和测试标记隔离检查；正式根盘打包、bootloader、升级和回滚仍需部署流程完成。

## 7. 验证结果

2026-11-30 当前工作树完成以下验证：

| 验证面 | 结果 | 范围说明 |
| --- | --- | --- |
| CMake/CTest | **4/4 PASS** | 配置审计、基线审计单元测试、宿主融合和融合报告审计 |
| v2 策略 | **PASS** | 有效值、18 个无效样本、10000 个有界模糊样本、持久化；ASan/UBSan |
| nginx 回环回归 | **38/38 PASS** | v2 页面、Basic、CSRF、方法、正文限制、无效输入、原子保存 |
| ring0 QEMU | **PASS，18 项检查** | 签名加载、wolfCrypt KAPI、SHA/HMAC/HKDF、内置数学边界、IPv4／IPv6、ext*、调试面 |
| 双次 switch_root | **两次均 PASS** | 真实 ext4 根盘、v2 持久化、enforce nginx 和设备状态 |
| 客户机 sysctl | **20 项回读 PASS，1 项 N/A** | 未启用接口的 `unprivileged_bpf_disabled` 缺席，不伪造 PASS |
| staging 模块 | **494 个，未签名 0** | 仅当前构建树统计 |
| 数学导出符号 | **3 个均属于 vmlinux** | `LIFOX_MATH` namespace，不是宿主测试替身 |

启动报告严格要求必需证据出现；没有 FAIL 但缺少指定 PASS 也会使脚本失败。可选 sysctl 只有明确出现“接口缺席”记录时才归为 N/A。

### 7.1 宿主融合验证面的 50% 是什么

`fusion_manifest.json` 固定 12 个候选接口。当前宿主验证器执行其中 6 个，报告为 **6/12，即声明验证面的 50.00%**：

- BoringSSL：SHA-256、SHA-512、ChaCha20-Poly1305；
- Armadillo 对照模型：页取整、容量增长、重试预算。

**该 50% 仅指预先声明的宿主验证面，不代表整个库或 ring0 融合比例，也不构成整体投产认证。** ring0 内置数学 API 和 wolfSSL LinuxKM 有独立构建与 QEMU 证据，但不能据此把整个 Armadillo、BoringSSL 或 lib_math／lib_security 宣称为已经融合完成。

### 7.2 基线与“等保”结论边界

运行只读审计：

```bash
python3 scripts/lifox/linux_baseline_audit.py \
  --kernel-config "$LIFOX_BUILD/kbuild/.config" \
  --kernel-source "$PWD" \
  --output "$LIFOX_BUILD/baseline.json"
```

审计器把证据分为 PASS、FAIL、MANUAL、N/A，未知路径不会假 PASS，TIPC 只有在未启用且源码树缺席时才判 PASS。

当前实验宿主的 57 项结果仍是：**PASS 16、FAIL 15、MANUAL 16、N/A 10**。这些 FAIL 主要涉及宿主 SSH、PAM、口令、审计服务和运行时 sysctl，**不是 Lifox 客户机测试成绩，也没有被洗绿**。目标内核配置、源码删除证据和最小客户机技术检查单独记录。

因此，当前只能说特定客户机技术控制得到验证，不能宣称已经完成法律或组织意义上的等保合规。账号归属、权限审批、集中日志、时间源、补丁基线、bootloader 保护、业务端口授权、测评机构证据等仍需实际部署和组织测评。

## 8. 安全运维注意事项

- 启动日志含本次 Basic 令牌，应视为敏感日志，不应提交 Git 或公开上传；
- 不把实验机地址、账号、密码、私钥、模块签名私钥或生产令牌写入仓库；
- 默认回环 HTTP 不应直接暴露到外部网络；
- `hugepages_1g` 非零配置可能因硬件或内存碎片无法满足，当前只验证了 0 值路径；
- `swap_encryption=require` 不会把普通 swap 自动变成加密 swap，而是保持失败关闭；
- 设备解绑可能导致业务中断，根盘和活动串口保护不等于覆盖所有管理通道；
- 策略无效时 PID 1 使用默认值，但必需接口应用失败会拒绝继续启动，应提前准备恢复介质；
- 测试镜像、测试模块和主动关机的 init 不得用于生产；
- 模块签名密钥当前仍是 Kbuild 自动生成的 RSA/SHA-512 密钥，正式环境必须独立保护、轮换和吊销。

## 9. 尚未完成的原始设计目标

以下项目没有被本轮浏览器／启动链验证覆盖，不能从“编译成功”推断完成：

- Intel、AMD、Arm、MIPS、RK3588 等全架构微码、指令集和统一接口矩阵；当前只验证 x86_64；
- 全局“反向增长”内存分配模型及新网络分配器；
- 完整 wolfSSL／BoringSSL TLS ring0 服务、惯用 SSL 接口系统改名和所有弱协议源码清理；
- 单 ELF 动作线程化、多叉进程信息块、自定义红黑树调度结构；
- 与传统内核完全不同的自定义模块签名密钥体系；
- 寄存器、栈、总线、L1/L2/L3 和内存访问原子性的底层重写及性能证明；
- 全量 KASAN／KCSAN／UBSAN 内核矩阵、并发压力、长稳、故障注入、性能和真实硬件验证；
- 正式生产根盘、Secure Boot、bootloader、升级回滚、灾备和独立安全审计；
- 组织管理等保测评及正式合规认证。

## 10. 参考库与许可证

| 主仓库路径 | 独立仓库 | 内容 |
| --- | --- | --- |
| `lib_math/` | [LoveFoxxo/lifox-lib-math](https://github.com/LoveFoxxo/lifox-lib-math) | Armadillo、Bandicoot、CARMA、cereal、ensmallen、MAGMA、mlpack 等参考源码 |
| `lib_security/` | [LoveFoxxo/lifox-lib-security](https://github.com/LoveFoxxo/lifox-lib-security) | BoringSSL、GmSSL、liboqs、Mbed TLS、OpenSSL、wolfSSL 等参考源码 |

两个仓库作为固定提交的子模块引用，版本来源见各自的 `UPSTREAMS.md`。第三方组件仍遵循原始许可证；主内核遵循 [`GPL-2.0-only`](./COPYING)。集成、测试或引用某个库不改变其许可证义务。

## 11. 审阅建议

1. 用 `git diff --check` 和配置审计检查每次修改；
2. 区分“源码不存在”“配置未启用”“运行时调用失败关闭”三类证据；
3. 区分宿主、目标 Kconfig、QEMU 客户机和真实硬件四个范围；
4. 不以 CTest、编译成功或单次 QEMU PASS 代替整体安全结论；
5. 部署前完成独立审计、压力测试、密钥管理、恢复演练和组织合规测评。

<div align="center">
<br>
<strong>Lifox — 让保留下来的每一条路径都明确、可测、可审阅。</strong>
</div>
