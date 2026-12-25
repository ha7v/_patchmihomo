# mirage-kmod

**mirage-kmod** 是面向 Android GKI 6.6+ 的通用虚拟硬件与 GPU 遥测内核模块套件，提供音频回环、虚拟摄像头、虚拟显示和进程级显存统计。

**零 Hook、100% 纯 KMI**：四个模块只依赖公开的 KMI 接口，不修改内核或厂商模块，不关闭 CFI、签名保护或 modpost 检查。当前 CI 基线为 ARM64 Android 15 / GKI 6.6，启用 Clang CFI 和 `CONFIG_MODULE_SIG_PROTECT=y` 的目标内核仍需按版本验证。

| 模块 | 功能与来源 |
| --- | --- |
| `snd-aloop.ko` | Linux v6.6 `sound/drivers/aloop.c`，ALSA 双向 PCM 回环，默认使用 jiffies 定时器。 |
| `v4l2loopback.ko` | [v4l2loopback v0.13.2](https://github.com/v4l2loopback/v4l2loopback/tree/v0.13.2)，含同版本格式表。用本地平面计算替换未导出的 `v4l2_fill_pixfmt_mp`；保留原有单平面视频队列，不新增多平面流接口。 |
| `mirage_gpu_stats.ko` | 通过 `<trace/events/gpu_mem.h>` 的类型检查接口订阅 `gpu_mem_total`，在 `/proc/mirage_gpu_stats` 输出进程显存。 |
| `mirage_vdrm.ko` | 单输出虚拟 Atomic KMS 显示器，模拟 vblank，支持线性 RGB、DMA-HEAP、PRIME 双向共享与无头采集。 |

## 构建和审计

在 `ghcr.io/ylarod/ddk-min:android15-6.6-20260313` 内，从仓库根目录执行：

```sh
make -j2 all
make check-kmi
```

优先使用 DDK 的 `KDIR`，否则从 `/kernel-*` 和 `/kernel` 查找带 `Module.symvers` 的构建树。可手动 `export KDIR=/path/to/prepared/kernel`。默认 `VER=android15-6.6`，仅用于选择输出目录和匹配同名树；实际内核版本、配置和 CRC 由 DDK 决定。Kbuild 在源码树生成中间文件，四个模块复制到 `out/$VER/`，清理当前版本用 `make clean`。

无 DDK 时可单独审计已有产物，需要 Python 3 和 GNU `readelf` 或 `llvm-readelf`：

```sh
python3 scripts/check_kmi.py --allowlist tests/baselines/op13-gki66-kmi.txt out/android15-6.6/*.ko
```

基线为 OnePlus 13 `6.6.118-android15` 的 9,116 个内置导出名。`make check-kmi` 还传入 `--symvers "$KDIR/Module.symvers"`，要求每个有名的 ELF `UND`（包括弱引用）**同时**出现在快照与 DDK 的 `vmlinux` 导出中。缺符号返回 1，读取或解析失败返回 2。CI 在 push、PR 和手动触发时编译，拦截警告或错误，审计通过后上传四个 `.ko`。

导出名匹配是必要条件。它不能替代目标内核对未签名模块的访问许可、`MODVERSIONS` CRC、vermagic 和 KCFI 的实际检查。先在匹配的 EL2 Guest 中验证加载和卸载。

## 虚拟 KMS 与 PRIME

`mirage_vdrm` 提供一张 `/dev/dri/cardN`，一个始终连接的 Virtual 输出、一条 CRTC 和一个主平面。仅处理线性 `XRGB8888` / `ARGB8888`，不提供 GPU render node。默认首选 `1920×1080@60`，另有 `1920×1080@120`、`2560×1440@60`、`1280×720@60`。加载时可用 `width=1440 height=3120 refresh=120` 设置首选模式（宽高各 64–8192，刷新率 24–240 Hz），内置模式仍保留。模拟 vblank 随当前模式变化。

- `CREATE_DUMB` 仅接受 32 bpp，行距按 256 字节对齐。优先从 `system` DMA-HEAP 分配；OP13 上这个堆可由厂商模块提供，裸 GKI Guest 缺堆时自动改用 GEM SHMEM。两条路径均可通过 `MAP_DUMB` 映射、通过 PRIME 导出。
- 外部线性 DMA-BUF 可经 `PRIME_FD_TO_HANDLE` + `ADDFB2` 上屏；CPU 映射使用原始 DMA-BUF fd。Atomic helper 按共享的 `dma_resv` 和显式 fence 等待生产者。跨设备渲染、颜色转换及编码器是否另行拷贝仍需在对应硬件上验证。
- [共享 UAPI](mirage_vdrm/mirage_vdrm.h) 中的 `DRM_IOCTL_MIRAGE_VDRM_ACQUIRE_FB` 只输出数据，无需 DRM master。成功时通过 `struct mirage_vdrm_acquire_fb` 返回一个新 `CLOEXEC` fd、可见宽高、字节行距和起始偏移、fourcc，以及帧生效时的 vblank 序号 `seq`；无活动帧返回 `ENODATA`。用完关闭 fd。持有 fd 只保证内存仍在，不冻结像素，也不替代消费者的完成同步。

**仅把这张卡交给可信的采集端。** 能打开节点的客户端就能抓到桌面。ioctl 不修改显示状态，但共享的是原始 DMA-BUF，fd 沿用导出方的访问权限，不能当作强制只读副本。

### lab66 验收

在 ARM64 开发机上使用标准 Linux UAPI 头文件和静态 libc 编译，无需链接 libdrm：

```sh
gcc -static -O2 -Wall -Wextra -Werror tests/test_vdrm_kms.c -o /tmp/test_mirage_vdrm
```

将二进制和经审计的 `mirage_vdrm.ko` 放入空闲 Guest 的 `/work`。没有 devtmpfs 的 Guest 需按 sysfs 中的实际设备号建节点：

```sh
insmod /work/mirage_vdrm.ko
mkdir -p /dev/dri
for node in /sys/devices/platform/mirage_vdrm/drm/card*/dev; do
    [ -f "$node" ] || continue
    card=${node%/dev}; card=${card##*/}
    read -r dev < "$node"
    [ -e "/dev/dri/$card" ] || mknod -m 600 "/dev/dri/$card" c "${dev%:*}" "${dev#*:}"
done
/work/test_mirage_vdrm
rmmod mirage_vdrm
```

测试按驱动名找卡，检查模式、写入渐变、点亮显示，用独立的非 master 文件采集并比对 DMA-BUF 身份与像素，再跨文件导入第二帧、检查翻页事件及 60/120 Hz 节奏。关闭输出并清理成功后打印 `VDRM KMS TEST: PASS`。重复装卸时同时检查 `dmesg` 是否出现 WARN、超时或对象泄漏。

## GPU 统计接口

`/proc/mirage_gpu_stats`（`0444`）前两行为版本与 TSV 列名：

```text
# version=1
pid	host_tgid	uid	start_boottime_ns	gpu_id	mem_bytes	comm
```

- 事件中的宿主 TGID 在 `init_pid_ns` 中解析并持有对应 `struct pid` 引用。读取时用 `pid_vnr()` 投影到当前活跃 PID 命名空间，跳过不可见或已退出的进程。`uid` 是宿主真实 UID；`start_boottime_ns` 是进程启动时距系统开机的纳秒数，可与 `host_tgid` 一起区分复用的 PID；`comm` 的反斜线、制表符和换行按八进制转义。
- **OP13 的原厂 6.6.118 配置未启用 `CONFIG_PID_NS`。** 共享宿主 PID 命名空间时得到宿主视图，不能依靠此文件实现容器隔离。外部 PID 虚拟化是否影响 `pid_vnr()` 需另验；确认前不要把该节点暴露给不受信任的容器。
- 只记录加载后收到的最新字节总量，不累加、不回填；PID 0 的全局事件忽略，零值删除。最多保存 1,024 个 `(host_tgid, gpu_id)`，满时替换最久未更新的记录。没有 GPU 事件的 Guest 只会显示表头。
- 未订阅 `gpu_work_period` 或私有驱动事件：目标基线没有对应的内置导出，无法仅凭事件名保证厂商回调签名与 KCFI 一致。这里不提供 UID 活跃时间，也不把缺失数据记为零。

上游版权和许可证保留在各源文件；GPL v2 文本见 [COPYING](COPYING)。
