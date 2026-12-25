# Droidspaces LKM · Android 15 / GKI 6.6

面向 ARM64、Clang CFI 和 `CONFIG_MODULE_SIG_PROTECT=y` 的三个外部模块。仅使用内核公开接口，不修改内核或厂商模块，不关闭 CFI、签名保护或 modpost 检查。

| 模块 | 功能与来源 |
| --- | --- |
| `snd-aloop.ko` | Linux v6.6 `sound/drivers/aloop.c`，ALSA 双向 PCM 回环，默认使用 jiffies 定时器。 |
| `v4l2loopback.ko` | [v4l2loopback v0.13.2](https://github.com/v4l2loopback/v4l2loopback/tree/v0.13.2)，含同版本格式表。用本地平面计算替换未导出的 `v4l2_fill_pixfmt_mp`；保留原有单平面视频队列，不新增多平面流接口。 |
| `droid_gpu_stats.ko` | 通过 `<trace/events/gpu_mem.h>` 的类型检查接口订阅 `gpu_mem_total`，在 `/proc/droid_gpu_stats` 输出进程显存。 |

## 构建和审计

在 `ghcr.io/ylarod/ddk-min:android15-6.6-20260313` 内，从仓库根目录执行：

```sh
make -j2 all
make check-kmi
```

优先使用 DDK 的 `KDIR`，否则从 `/kernel-*` 和 `/kernel` 查找带 `Module.symvers` 的构建树。可手动 `export KDIR=/path/to/prepared/kernel`。默认 `VER=android15-6.6`，仅用于选择输出目录和匹配同名树；实际内核版本、配置和 CRC 由 DDK 决定。三个模块及中间文件均在 `out/$VER/`，清理当前版本用 `make clean`。

无 DDK 时可单独审计已有产物，需要 Python 3 和 GNU `readelf` 或 `llvm-readelf`：

```sh
python3 scripts/check_kmi.py --allowlist tests/baselines/op13-gki66-kmi.txt out/android15-6.6/*.ko
```

基线为 OnePlus 13 `6.6.118-android15` 的 9,116 个内置导出名。`make check-kmi` 还传入 `--symvers "$KDIR/Module.symvers"`，要求每个有名的 ELF `UND`（包括弱引用）**同时**出现在快照与 DDK 的 `vmlinux` 导出中。缺符号返回 1，读取或解析失败返回 2。CI 在 push、PR 和手动触发时编译，拦截警告或错误，审计通过后上传三个 `.ko`。

导出名匹配是必要条件。它不能替代目标内核对未签名模块的访问许可、`MODVERSIONS` CRC、vermagic 和 KCFI 的实际检查。先在匹配的 EL2 Guest 中验证加载和卸载。

## GPU 统计接口

`/proc/droid_gpu_stats`（`0444`）前两行为版本与 TSV 列名：

```text
# version=1
pid	host_tgid	uid	gpu_id	mem_bytes	comm
```

- 事件中的宿主 TGID 在 `init_pid_ns` 中解析并持有对应 `struct pid` 引用。读取时用 `pid_vnr()` 投影到当前活跃 PID 命名空间，跳过不可见或已退出的进程。`uid` 是宿主真实 UID；`comm` 的反斜线、制表符和换行按八进制转义。
- **OP13 的原厂 6.6.118 配置未启用 `CONFIG_PID_NS`。** 共享宿主 PID 命名空间时得到宿主视图，不能依靠此文件实现容器隔离。外部 PID 虚拟化是否影响 `pid_vnr()` 需另验；确认前不要把该节点暴露给不受信任的容器。
- 只记录加载后收到的最新字节总量，不累加、不回填；PID 0 的全局事件忽略，零值删除。最多保存 1,024 个 `(host_tgid, gpu_id)`，满时替换最久未更新的记录。没有 GPU 事件的 Guest 只会显示表头。
- 未订阅 `gpu_work_period` 或私有驱动事件：目标基线没有对应的内置导出，无法仅凭事件名保证厂商回调签名与 KCFI 一致。这里不提供 UID 活跃时间，也不把缺失数据记为零。

上游版权和许可证保留在各源文件；GPL v2 文本见 [COPYING](COPYING)。
