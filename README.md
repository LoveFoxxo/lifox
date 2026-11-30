<div align="center">

# LIFOX

### 面向 IPv4-only 场景的实验性 Linux 内核硬化分支

**删繁就简 · 失败关闭 · 模块签名 · 可复现验证**

[![Base](https://img.shields.io/badge/Base-Linux%207.4.0--rc4-1f6feb)](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git)
[![QEMU](https://img.shields.io/badge/QEMU%20Smoke-PASS-2ea44f)](#验证结果)
[![Platform](https://img.shields.io/badge/Verified-x86__64-8250df)](#验证结果)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-d97706)](./COPYING)

</div>

> [!WARNING]
> **Lifox 目前仍是研究、教学与安全实验版本，不是可直接投产的发行版。**
> 当前通过的是特定 x86_64 配置的 QEMU 冒烟测试，不等同于硬件兼容性验证、模糊测试、并发压力测试或完整安全审计。

## 项目概览

Lifox 基于上游 Linux 内核，围绕“减少遗留攻击面、保留明确需要的通路、让不支持的功能失败关闭”进行改造。

当前核心硬化提交以 `lifox-base-20261129` 为基线，共涉及 **249 个文件**，新增 **5,404 行**、删除 **142,954 行**。主要变化集中在文件系统、网络协议裁剪、构建配置和模块签名策略。

| 项目 | 当前状态 |
| --- | --- |
| 上游基线 | `lifox-base-20261129`（`4f069ab1ec24`） |
| 核心改造 | `600bebac5d57`（`lifox: build hardened IPv4-only modular kernel`） |
| 开发分支 | `lifox/hardened-20261129` |
| 已验证平台 | QEMU x86_64 |
| 内核标识 | `7.4.0-rc4-lifox-01055-g600bebac5d57` |

## 当前已落地

| 领域 | 实现内容 | 验证方式 |
| --- | --- | --- |
| ext2 | 删除 `fs/ext2/`，同步清理 `fs/Kconfig` 与 `fs/Makefile` | 文件系统未注册，挂载被拒绝 |
| ext3 | 移除 ext4 对 ext2/ext3 的兼容入口与挂载识别逻辑 | ext3 未注册，挂载被拒绝 |
| IPv4 / IPv6 | 保留 IPv4；删除 `net/ipv6/` 及上下游构建引用 | IPv6 缺席，VirtIO IPv4 连通 |
| 失败关闭 | 新增 `net/core/no_ipv6.c`，为仍引用 IPv6 ABI 的模块提供保守失败语义 | 模块链接与 QEMU 启动验证 |
| 遗留协议 | 删除 X.25、RDS、TIPC 源码、Kconfig/Makefile 引用及对应 RDS 自测 | 构建与配置检查 |
| 模块化 | 保留可卸载模块和按需加载基础，VirtIO 块设备与网络内置 | VirtIO ext4 与 IPv4 测试 |
| 模块签名 | 强制签名，采用 RSA + SHA-512；未签名模块拒绝加载 | 未签名拒绝、已签名接受 |
| 调试面收敛 | 关闭 `/proc/kcore`，`debugfs` 默认不允许访问 | QEMU 运行检查 |

核心配置见 [`linux-native-ai.config`](./linux-native-ai.config)，IPv6 失败关闭实现见 [`net/core/no_ipv6.c`](./net/core/no_ipv6.c)。

## 验证结果

2026-11-30 的 CMake 批次已完成独立目录全量构建、249 个模块签名标记核验、staging 安装及无网络 QEMU 启动；QEMU 覆盖 ext4、ext2/ext3 缺席、IPv4、IPv6 失败关闭、`debugfs` 和 `/proc/kcore` 共 11 项检查，全部通过。构建产物不自动安装到宿主机。

最终 QEMU 日志以 `TEST_RESULT=PASS` 结束，覆盖以下行为：

- ext4 正常注册，VirtIO ext4 可挂载、读取与卸载；
- ext2、ext3 均未注册，对应挂载请求被拒绝；
- IPv6 协议栈缺席，VirtIO IPv4 网络保持连通；
- `debugfs` 不可访问，`/proc/kcore` 未启用；
- 未签名模块被拒绝，已签名模块可加载；
- W+X 映射检查通过。

> 构建目录中的 `final-build.log` 保留了早期 IPv6 符号缺失记录；随后已完成修复、重新构建和模块安装。最终验证以当前提交对应的 `testfix.log` 与 `qemu.log` 为准。

## CMake / cmake-gui 构建入口

CMake 是 Lifox 的统一配置、审计、构建和 staging 安装入口；编译依赖图仍由上游 Kbuild 维护，避免复制内核构建规则。缓存变量均带说明，可在 `cmake-gui` 中查看。默认启用 XZ 内核镜像、强制模块签名并关闭 `debugfs` 与 `/proc/kcore`。

```bash
cmake -S . -B ../lifox-cmake-build -G Ninja
cmake --build ../lifox-cmake-build --target lifox-config-audit
cmake --build ../lifox-cmake-build -j2
ctest --test-dir ../lifox-cmake-build --output-on-failure
cmake --build ../lifox-cmake-build --target stage
```

深度 GUI 默认开启：`LIFOX_KCONFIG_*` 自动映射当前架构所有可见且有提示的 Kconfig 项，并携带原始 help、类型、依赖和源码位置。修改先在内存缓存中收集，再事务性写入 `.config`，经 `olddefconfig` 求值后回读；非法值或失败会拒绝并保留原配置。解析器路径由 `LIFOX_KCONFIGLIB` 指定，最终真值始终是内核自己的 Kconfig，而不是 GUI 元数据。已验证 3,181 个初始可见项、SMP 依赖联动和非法输入回滚。

## lib_security / lib_math 融合验证面

`fusion_manifest.json` 固定了 12 个内核安全相关的候选验证接口及唯一覆盖分母，避免用代码行数伪造融合比例。`lifox-fusion` 目标会构建并执行验证器，再由 `scripts/lifox/audit_fusion.py` 检查实际证据和最低覆盖率：

```bash
cmake --build ../lifox-cmake-build --target lifox-fusion -j2
```

当前完成 6/12，声明验证面覆盖率为 **50.00%**：BoringSSL 的 SHA-256、SHA-512、ChaCha20-Poly1305，以及 Armadillo 对照的页取整、容量增长、重试预算模型。测试包含标准已知答案、增量与一次性摘要一致性、AEAD 往返、篡改拒绝、输出缓冲区不足、算术上溢和第三次申请拒绝；新增验证器代码另经 ASan／UBSan 运行通过。`LIFOX_FUSION_MIN_COVERAGE` 默认要求 30%，提高门槛或出现失败、重复、未知接口及不完整报告都会使审计失败；`LIFOX_LIBRARY_FUSION=OFF` 可恢复不构建宿主验证器的最小配置。

这里集成的是**宿主用户态验证面**：BoringSSL 真实静态链接，Armadillo 以头文件模板实例化参与独立向量对照。它不表示这些库已进入 ring0，不表示内核分配器已被替换，也不表示整个库的 50% 或性能收益已经得到证明。构建报告位于构建目录的 `fusion/fusion-report.json`。

安装只写入构建目录下的 `stage/`，不会运行 `make install`、改写 bootloader 或替换当前内核。`lifox-menuconfig` 可调整未受 CMake 管理的 Kconfig 项；重新执行 CMake 配置时会重新应用安全策略。7z 是用户态归档容器，不是 Linux 可启动镜像格式；不能将“7z”伪装成一种内核压缩算法。

## 单镜像合体验证

`scripts/lifox/bundle_userspace.py` 可将源码构建出的程序、动态 ELF 依赖闭包和受控设备节点生成可复现 `newc` 归档；CMake 的 `LIFOX_INITRAMFS_SOURCE` 将其嵌入 `bzImage`。这只是 Linux 原生的 initramfs 聚合，用户态隔离边界不变，不等同于把程序变成 ring0 代码。

2026-11-30 已验证 XZ、mkcert 与裁剪 nginx 的合体镜像：不使用 QEMU 外挂 initrd，三个程序均在客户机内执行成功，连同原有内核检查共 14 项 PASS。产物为 `/tmp/lifox-components/bzImage-bundle-smoke`，其 `/init` 在测试后主动关机，**不得用于正常启动或投产**。浏览器参数界面、持久化启动策略和正式 `switch_root` 引导链尚未完成。

## 快速构建

准备常见的 Linux 内核构建依赖，然后使用独立输出目录，避免污染源码树：

```bash
git clone https://github.com/LoveFoxxo/lifox.git
cd lifox
git submodule update --init

export LIFOX_SRC="$PWD"
export LIFOX_BUILD="$PWD/../lifox-build"

mkdir -p "$LIFOX_BUILD"
cp "$LIFOX_SRC/linux-native-ai.config" "$LIFOX_BUILD/.config"

make O="$LIFOX_BUILD" olddefconfig
make O="$LIFOX_BUILD" -j"$(nproc)"
```

按需安装模块到指定 staging 目录：

```bash
export LIFOX_INSTALL="$PWD/../lifox-install"
mkdir -p "$LIFOX_INSTALL"
make O="$LIFOX_BUILD" modules_install INSTALL_MOD_PATH="$LIFOX_INSTALL"
```

常用检查：

```bash
git diff --check
./scripts/checkpatch.pl --no-tree --file net/core/no_ipv6.c
```

## 参考库子模块

| 主仓库路径 | 独立仓库 | 内容 |
| --- | --- | --- |
| `lib_math/` | [LoveFoxxo/lifox-lib-math](https://github.com/LoveFoxxo/lifox-lib-math) | Armadillo、Bandicoot、CARMA、cereal、ensmallen、MAGMA、mlpack |
| `lib_security/` | [LoveFoxxo/lifox-lib-security](https://github.com/LoveFoxxo/lifox-lib-security) | BoringSSL、GmSSL、liboqs、Mbed TLS、OpenSSL、wolfSSL |

两个仓库均保存为**固定提交的扁平化源码快照**，内部上游子仓库也已展开。因此，在主仓库根目录执行普通命令即可完整初始化：

```bash
git submodule update --init
```

各组件的上游 URL、提交号和许可证均予保留；版本来源分别见两个子模块中的 `UPSTREAMS.md`。固定提交保证主仓库可复现，不会因上游分支变化而自动漂移。

## 实验环境目录

下列目录属于服务器上的工作区布局，不会全部进入 Git 仓库：

| 路径 | 用途 | 是否作为源码推送 |
| --- | --- | --- |
| `/tmp/lifox` | **实际修改的 Linux 源码与 Git 仓库** | 是，仅跟踪文件 |
| `/tmp/lifox-baseline-20261129` | 设计文档、原始配置与校验值 | 否 |
| `/tmp/lifox-build` | `O=` 独立编译输出、日志和模块中间产物 | 否 |
| `/tmp/lifox-test` | initramfs、ext4 镜像、安装树与 QEMU 日志 | 否 |

`lib_math/` 和 `lib_security/` 现已作为独立 Git 子模块纳入主仓库，参考源码快照不会混入内核历史；`hd.docx` 与 `dh.docx` 仍是本地设计材料，并通过 `.git/info/exclude` 排除。参考库被纳入版本管理及宿主验证不表示其代码已经进入 ring0。

## 尚未完成的设计目标

以下目标仍需独立设计、实现和审计，当前提交没有宣称完成：

- Intel、AMD、Arm、MIPS、RK3588 等架构的微码与统一接口扩展；
- 反向增长的内存分配模型及新的网络内存分配器；
- wolfSSL / BoringSSL 原生接入、TLS 接口改名与弱协议套件系统清理；
- ELF 动作线程化、多叉进程信息块及自定义红黑树调度结构；
- 自定义模块签名密钥体系；当前仍使用内核标准 RSA/SHA-512 签名流程；
- 寄存器、栈、缓存与内存访问原子性的底层重构；
- 全架构构建矩阵、KASAN/KCSAN/UBSAN、模糊测试、长稳与性能回归测试。

## 开发与审阅

1. 以上游基线为参照审阅差异：`git diff lifox-base-20261129..HEAD`。
2. 将“协议不存在”与“协议调用失败关闭”分别验证，避免残留模块假成功。
3. 修改配置后同时检查依赖、链接符号、内置功能和可加载模块。
4. 在真实硬件或生产环境部署前，完成安全审计、恢复方案和回滚演练。
5. 遵循 Linux 内核编码风格、GPL-2.0-only 许可及上游开发流程。

## 许可证

Lifox 基于 Linux，内核源码遵循 [`GPL-2.0-only`](./COPYING)。参考子模块及其他第三方材料分别遵循其原始许可证；子模块中的组件许可证由对应独立仓库保存。

<div align="center">
<br>
<strong>Lifox — 让保留下来的每一条路径都明确、可测、可审阅。</strong>
</div>
