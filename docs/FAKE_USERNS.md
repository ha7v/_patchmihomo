# Fake User Namespace 设计与维护手册

`droid_lkm_misc.ko` 的 [userns](../src/misc/userns/) 为受控设备上的部分 Linux 沙盒提供兼容层。**不支持 Rootless 容器**，也不能用作不可信应用之间的多租户安全边界。

## 1. 适用范围

在 `CONFIG_USER_NS=n` 的 GKI 上，内核的 `get_user_ns()` / `put_user_ns()` 不维护引用，`current_user_ns()` 固定返回 `init_user_ns`，UID/GID 转换退化为恒等映射。模块可以为受管路径维护属主、能力检查和映射文件，无法让整个 VFS、进程凭证及权限检查都遵循容器 ID 映射。Podman、Buildah 等依赖多用户映射的 Rootless 运行方式需要原生内核支持。

原生 `CONFIG_USER_NS=y` 时模拟层不启用。无需这项兼容性时，可在加载 misc 时指定 `userns=0`，devtmpfs 与 xt 独立配置。启用后 procfs inode 可能长期持有模块操作表，模块需常驻，不能按 `0 live` 判断可卸载。

## 2. 验证范围与用法

[standard 构建 49267735694](https://github.com/ha7v/_patchmihomo/actions/runs/49267735694) 对应 `a5e8e8b`。下表记录官方 ARM64 GKI 在 QEMU TCG（`-cpu max`、`nokaslr`）中的结果。测试进程 UID 为 1000，浏览器为 Chromium 156 和 Firefox ESR 153。

| 目标 | 内核 | bwrap | Chromium | Firefox ESR | 结束时 userns |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `android13-5.15` | 5.15.223 | PASS | PASS | PASS | 0 live |
| `android14-5.15` | 5.15.216 | PASS | PASS | PASS | 0 live |
| `android14-6.1` | 6.1.182 | PASS | PASS | PASS | 0 live |
| `android15-6.6` | 6.6.143 | PASS | PASS | PASS | 0 live |
| `android16-6.12` | 6.12.97 | PASS | PASS | PASS | 0 live |

5.10 缺少本实现所需的 namespace 引用和属主基础设施，6.18 的 devtmpfs VFS 接口仍需适配。[Makefile](../Makefile) 对这两个版本均不构建 misc。上述结果限于所列 Guest 和软件版本，未覆盖 Android SELinux 策略、其他浏览器或 OEM 核上的浏览器。

在已启用所需模块的测试 Guest 中，以**普通用户、无有效能力**运行 [test-sandbox.py](../scripts/dev/test-sandbox.py)。需要 Python 3.9+、可读的 procfs、可用的回环接口，以及 PATH 中的 `bwrap`、`chromium` 和 `firefox-esr`。

```sh
python3 scripts/dev/test-sandbox.py --timeout 120
python3 scripts/dev/test-sandbox.py bwrap
python3 scripts/dev/test-sandbox.py chromium firefox
```

不指定测试名时运行全部三项。标准输出逐项报告 PASS、FAIL、SKIP，末行 JSON 含计数、命名空间和进程样本。全部通过返回 0，缺少程序返回 77，有失败时返回 1。验收要求没有跳过项。

- **bubblewrap** 使用 `--unshare-all --as-pid-1`。检查 user、pid、ipc、mnt、net、uts 与父进程不同，父进程前后不变。子进程须为 PID 1、UID 不变、两张映射非空、有效能力为零且 NNP 已置位。还要验证 `setuid(0)` 失败、只读绑定写入返回 `EROFS`、proc、dev 和 tmpfs 可用。
- **两个浏览器** 分别用新配置目录执行回环页面的随机算式，由 JS 回传 DOM 结果。脚本在新会话内采样运行中的内容进程，要求所有匹配样本都满足 `Seccomp=2`、`NoNewPrivs=1`、`CapEff=0`。禁止 `--no-sandbox`。Chromium renderer 要求 pid 和 net 隔离。Firefox Web Content 要求 user、ipc、net 隔离且根目录改变，本次 SandboxChroot 实测为 `/proc/<pid>/fdinfo`。证据来自 procfs，不依赖浏览器退出状态或截图。

## 3. Hook 清单与初始化顺序

以下按 `src/misc/userns/` 在上述五个目标、默认 `captrace=0` 下安装的 `ds_hook` 实例计数。包含 proc lookup 槽位，不含主模块、devtmpfs、原生 LSM 节点、pernet 和 nsops 回调。

| 位置 | 入口 | 数量 |
| :--- | :--- | ---: |
| `userns_owner.c` | `ida_free`、`copy_mnt_ns`、`copy_utsname`、`copy_cgroup_ns`、`copy_time_ns`、`fs_context_for_mount` | 6 |
| `userns_hooks.c` 权限 | `security_capable`（Full LTO 改为 `cap_capable`）、`capable_wrt_inode_uidgid`、`mount_capable` | 3 |
| ucounts | `inc_ucount`、`alloc_ucounts`、`set_cred_ucounts` | 3 |
| 文件操作 | `chown_common`、`__arm64_sys_chroot` | 2 |
| cred 记账回退 | `security_cred_free`、`prepare_creds`、`security_transfer_creds` | 0 或 3 |
| 创建入口 | `copy_creds`、`ksys_unshare` | 2 |
| `userns_proc.c` | `proc_tgid_base_lookup`、`proc_tid_base_lookup`，优先替换 inode operations 的 lookup 槽位 | 2 |

5.15、6.1 和 6.6 共 **18** 个，另由 `userns_lsm.c` 经 BTF 验证后注册 `cred_prepare`、`cred_free`、`cred_transfer`。6.12 使用 cred 回退，共 **21** 个。其他构建需核对安装日志。回退可使用 `__put_cred`，transfer、ucounts 辅助入口和 chroot 受符号及布局限制，chown 可退到 `__arm64_sys_fchownat` 和 `__arm64_sys_fchown`。非 Full LTO 启用 captrace 时可额外挂 `cap_capable`，Full LTO 复用权限入口。

`userns_core.c` 先注册 nsops 与跨模块引用回调，再安装 owner 回收和创建路径。权限检查、ucounts 和 cred 记账就绪后才安装两个创建入口。初始化和关闭用 `smp_store_release()` 发布 `droid_lkm_userns_ready`，创建入口用 `smp_load_acquire()` 读取。映射文件在此后安装，需单独检查 `userns id map files` 状态。

## 4. 创建与权限边界

- **clone** 在 `copy_creds` 为尚未运行的子任务安装凭证，拒绝 `CLONE_NEWUSER` 与 `CLONE_FS` 或 `CLONE_THREAD` 组合。主模块在 `create_new_namespaces` 处理 PID/IPC，不再拦截 clone、clone3 系统调用或改写用户参数页。
- **unshare** 先验证 flags 和线程约束。创建 userns 时预分配私有回滚凭证，再临时安装新凭证。组合创建其他命名空间时，显式传入 cred 调用内核的 `unshare_nsproxy_namespaces()`，已移除对该函数的 Hook。新建 mnt 时用 `copy_fs_struct()` 暂存 root/pwd。准备好 nsproxy 后才提交 files、fs、SEM_UNDO 等核心状态，最后切换命名空间并应用暂存路径。失败时释放未发布对象并按需恢复凭证。
- **受限凭证** 在五组能力中均去掉 `CAP_SETUID` 和 `CAP_SETGID`，权限入口再次检查。引用获取失败时先清空全部能力再回到 `init_user_ns`。已处于 chroot 或无法解析 `current_chrooted` 时拒绝创建。未验证 `task_struct.atomic_flags` 布局时拒绝创建或加入受限 userns。成功的 clone、unshare、setns 对受限任务设置不可逆的 `PFA_NO_NEW_PRIVS`。setns 还要求独占 fs，并检查当前及目标命名空间的 `CAP_SYS_ADMIN`。
- **chroot** 假 userns 不授予对宿主初始命名空间的能力。只有受控 chroot 调用中，任务及凭证匹配、持有有效 `CAP_SYS_CHROOT` 且具备特权或已设置 NNP 时，才将编译期固定的目标修正为凭证所属命名空间并交给原检查。两颗 Full LTO 5.15 会内联 `security_capable()`，因此在 commoncap 的 `cap_capable` 回调内处理，其他 LSM 仍由内核调度。
- **挂载** 同步挂载的 `fs_context` 借用凭证的 owner 引用。Full LTO 可能内联 `fs_context_for_mount()`，此时 `mount_capable` 只修正当前凭证新建、仍指向初始 userns 且文件系统允许 `FS_USERNS_MOUNT` 的挂载上下文。未验证直接使用 `fsopen()` 的新挂载 API。

## 5. 生命周期与并发

`userns_core.c` 用 `atomic_try_cmpxchg()` 预留全局 1024 个名额之一，失败路径退还名额。层级只读写 `uns.level`，无全局对象链表。最后一次 put 先解除假 PID 命名空间的借用，再退还名额。随后 `call_rcu()` 转交工作队列归还 proc inum、释放对象和父引用。**0 live 表示引用计数对应的名额已归还**，RCU 回调和工作队列仍可能在运行。

| 引用来源 | 获取与归还 |
| :--- | :--- |
| cred | 创建、复制及转移时记账，凭证销毁时释放。ucounts 统一归属 `init_user_ns`，避免延迟清理访问失效对象。 |
| mnt、uts、cgroup、time | 创建时预取引用，以动态 proc inum 减 `0xf0000000` 为键登记。仅在 `ida_free` 的分配器为 `proc_inum_ida` 时匹配，先摘绑定，再归还 ID，最后 put。回收不解引用正在销毁的 namespace。 |
| net | `register_pernet_subsys` 的 init/exit 配对。exit 以非初始常驻哨兵 `dead_uns` 替换 owner 再 put，保持 uevent 初始化和退出判断一致。 |
| IPC 与 PID | IPC 通过主模块 hold/drop 配对。已发布的假 PID 命名空间借用 owner，userns 最后一次 put 时将其重置为 `init_user_ns`。 |
| nsfs、proc 与父子关系 | user nsfs 的 get/put、映射文件的 open/release 分别持有引用。子 userns 持有父引用直到异步释放。 |

Full LTO 可内联各类析构函数。移植时应核对四类动态 inum 是否仍由同一 IDA 归还，并覆盖 nsfs fd 延迟关闭。若遇静态 inum，不登记绑定。字段已指向受管 owner 时保留引用并告警，避免悬垂指针。

`userns_map.c` 和 `userns_proc.c` 对每个 userns 使用一个 `seqcount_t`。默认映射已经有一个 extent，首次写入会替换它。写者在 proc mutex 下完成解析和权限检查，仅在复制 extent 和更新数量的短区间内用 `local_irq_save/restore` 包围写序列。ID 正反转换、父映射和 proc 文本读取均复制单张表并按序列重试。快照保证单张表一致，不保证 UID 和 GID 两次写入同时生效。

## 6. 回归检查

```sh
python3 scripts/dev/check-invariants.py --self-test
python3 scripts/dev/check-invariants.py --strict --include-misc
git diff --check
```

在一次性 Guest 中检查 `/proc/droid_lkm_misc/status` 的 userns、cred、ucounts、chroot、映射文件和 selftest 状态。以 root 运行 [test-namespaces.c](../scripts/dev/test-namespaces.c) 编译出的程序，再以普通用户运行沙盒测试。结束后等待 `userns objects` 回到基线，检查串口日志中的内核异常。

`CONFIG_PID_NS=n` 时，nsproxy 和 struct pid 可能持有未计数的 PID 命名空间引用。`main` 后端每次启动最多保留 4096 个已发布的 PID 命名空间，任务退出不退额度。达到上限后新建返回 `ENOSPC`。请另查 `/proc/droid_lkm/features` 的 `pidns objects`，勿将其与 userns 的 live 配额混用。
