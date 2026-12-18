# Zepharo R10 — Redmi Note 12 4G (`tapas`) Modded Kernel

Custom **Linux 5.15.227** kernel source forked from [topnotchfreaks/kernel_msm-5.15 (`zepharo`)](https://github.com/topnotchfreaks/kernel_msm-5.15/tree/zepharo) (`ed9d1d06326b`) and merged with AOSP `android13-5.15-lts` (`cb2c70971551`) for **Redmi Note 12 4G (`tapas` / `SM6225-AD` Snapdragon 685 / Adreno 610)**, featuring integrated **BakaSU + SUSFS v2.4.0**, **BRENE & `ksud boot-info current-kmi` (`-android13-8`) support**, **Baseband Guard**, **GKI KMI parity + enforcing CFI/SELinux hardening**, **built-in CPU/GPU thermal throttling bypass & hard CPU ceiling locks**, and **Adreno 610 undervolt / overclock tuning**.

---

## ✨ Key Features

### 🔐 Root, Stealth & Security
- **BakaSU (`v4.2.0-rc3` / `35262`)** — Integrated inline under `drivers/kernelsu/` (`7b65bde0` base) with RCU-synchronized `backup_sepolicy` cleanup and SELinux hiding hooks.
- **SUSFS `v2.4.0`** — Full kernel-side stealth integration (`SUS_PATH`, `SUS_MOUNT`, `SUS_KSTAT`, `SPOOF_UNAME`, `HIDE_KSU_SUSFS_SYMBOLS`, `SPOOF_CMDLINE_OR_BOOTCONFIG`, `OPEN_REDIRECT`, `SUS_MAP`, FUSE dirent filtering, `getpriority`/`ioprio` UID filtering, and `selinux_hide` type isolation).
- **Baseband Guard (`CONFIG_BBG`)** — Enabled in the security LSM chain (`baseband_guard`) for partition/boot integrity protection.
- **GKI KMI & CFI Hardening**:
  - Verified **`15,543 / 15,543`** exported `vmlinux.symvers` CRC parity against stock GKI symbols.
  - Enforcing Clang CFI (`CONFIG_CFI_CLANG=y`, `CONFIG_CFI_CLANG_SHADOW=y`, `# CONFIG_CFI_PERMISSIVE is not set`) & ThinLTO symbol normalization in `kernel/kallsyms.c`, exported `find_vma`, `__nocfi` vendor hook guards (`alternative.c`, `stop_machine.c`, `bsearch.c`, `extable.c`, `keyslot-manager.c`, `dm-table.c`, `drm_modes.c`, `dcache.c`, `buffer.c`, `super.c`, `inline_crypt.c`), and TTBR0 uaccess guards.
  - **Plain-text Ramoops** in `khaje-stock_defconfig` (`CONFIG_PSTORE_DEFLATE_COMPRESS` disabled for readable crash logs).

### ⚡ Thermal Throttling Bypass (`tapas_oc`)
Built directly into kernel power QoS, cpufreq, thermal core, and arch topology (`kernel/power/qos.c`, `drivers/cpufreq/cpufreq.c`, `drivers/thermal/thermal_helpers.c`, `drivers/thermal/thermal_sysfs.c`, `drivers/base/arch_topology.c`):
- Controlled live via `/sys/kernel/tapas_oc/thermal_bypass` (`1` enabled by default, runtime toggleable `0`/`1`) and hard CPU cluster ceiling locks at `/sys/kernel/tapas_oc/cpu{0,4}_max_khz`.
- Bypasses thermal cooling caps across `freq_qos`, `cpufreq_set_policy` (including `msm_performance` / `cpu_limits` clamps), `thermal_cdev_update`, thermal `cur_state` writes (`cxip` CX iPeak cooling included), and `topology_set_thermal_pressure`.

### 🏎️ Kernel & Subsystem Performance Patch (v2)
- **Memory & Reclaim**: Enabled **MGLRU** (`CONFIG_LRU_GEN_ENABLED=y`), **Transparent Hugepages** (`CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS=y`, `madvise` defrag), **`vm.page-cluster=0`**, **`lz4` default ZRAM** (`CONFIG_ZRAM_DEF_COMP_LZ4=y`), and disabled default `init_on_alloc` page zeroing via `_init_on_alloc_enabled_early = false` in `mm/page_alloc.c` (`static_branch_disable(&init_on_alloc)`) while preserving full `15,543 / 15,543` GKI KMI CRC parity.
- **CPU / RCU Overhead Cut**: Disabled Spectre branch history software mitigation (`CONFIG_MITIGATE_SPECTRE_BRANCH_HISTORY` off) and exposed writable `0644` `/sys/module/rcutree/parameters/enable_rcu_lazy` in `kernel/rcu/tree.c` for runtime toggle.
- **Scheduler & I/O**: Built-in **`schedhorizon`** CPUFreq governor (`CONFIG_CPU_FREQ_GOV_SCHEDHORIZON=y`), **`ssg`** blk-mq I/O scheduler default (`CONFIG_MQ_IOSCHED_SSG=y`, `CONFIG_MQ_SSG_DEFAULT=y`), `iostats=0`, `add_random=0`, and `read_ahead_kb=128`.
- **Networking**: **TCP BBRv3** built-in default congestion control (`CONFIG_TCP_CONG_BBR3=y`, `CONFIG_DEFAULT_BBR3=y`) with `fq` qdisc.
- **Benchmark Performance Lock (`tapas_oc` v1.3 WebUI)**: One-tap reversible lock in `perf.sh` + `/proc/tapas_tune` (`gpu_perf 1`) pinning KGSL `min_pwrlevel=0`, `force_clk_on`/`force_rail_on`/`force_bus_on`, `kgsl-busmon` + DDR/LLCC/L3/UFS devfreq & Bus DCVS to max, `vm.swappiness=10`, `vfs_cache_pressure=50`, `dirty_background_ratio=20`, `dirty_ratio=40`, `enable_rcu_lazy=0`, `cpufreq` LMH `disable_limit=1` (with thermal bypass), `f2fs` `iostat_enable=0`, UFS `clkscale_enable`/`clkgate_enable`/`auto_hibern8` off, `performance` CPU governor, shallow-only CPU idle (`state[1-9]/disable=1`), `top-app`/`foreground` uclamp boosts, and `none` I/O scheduler — saving and restoring defaults cleanly when unlocked.

### 🚀 CPU / GPU Clocks, Safe Undervolt & OC (`tapas_tune` + KSU Module)
Out-of-tree kernel module source in `tapas_tune/` and ready-to-pack KernelSU boot module in `tapas_oc/`:
- **CPU Clocks (`SM6225-AD`)**:
  - **Gold Cluster (`policy4`)**: sustained `2803.2 MHz` (`2.80 GHz`)
  - **Silver Cluster (`policy0`)**: sustained `1900.8 MHz` (XPU OSM LUT hardware ceiling)
- **GPU (`5900000.qcom,kgsl-3d0` / Adreno 610)**:
  - **Safe `1260 MHz` Undervolt (Default)**: `GPU_MAX=1260000000`, `GPU_UV=384` (`TURBO` corner, down from stock `464` `SUPER_TURBO`); `416` (`TURBO_NO_CPR`) conservative step also supported.
  - **Verified OC Headroom**: rebuilds GPU RCG `freq_tbl`, `rate_max`, OPP, and KGSL `pwrlevel` entries cleanly up to `1324.8 MHz` / `1344.0 MHz` verified @ `464` (plus risk-gated extreme OC steps up to the `1800.0 MHz` PLL VCO ceiling in WebUI).
- **Runtime Control (`/proc/tapas_tune`)**:
  ```sh
  cat /proc/tapas_tune
  echo "uv 384" > /proc/tapas_tune          # Set 1260 MHz corner (384 / 416 / 464)
  echo "oc 1324800000" > /proc/tapas_tune   # Unlock GPU OC frequency (Hz)
  echo "bypass 1" > /proc/tapas_tune        # Toggle thermal QoS bypass hooks
  echo "gpu_perf 1" > /proc/tapas_tune      # Lock KGSL min_pwrlevel to max OPP
  echo "cpu_cap 300000 2400000" > /proc/tapas_tune # Cap Silver/Gold CPU max kHz (0 = unlock)
  ```

---

## 📦 Release Variants

| Release | Thermal Bypass | Contents |
|---------|----------------|----------|
| **`v1.0-thermal-bypass`** | Enabled (`/sys/kernel/tapas_oc/thermal_bypass=1`) | AnyKernel3 ZIP, AVB-signed `boot` image, raw `Image`, `tapas_oc-ksu-v1.3.zip` (WebUI, `1260 MHz @ 384` UV + `BYPASS=1`) |
| **`v1.0-no-thermal-bypass`** | Disabled (Stock thermal zones/limits active) | AnyKernel3 ZIP, AVB-signed `boot` image, raw `Image`, `tapas_oc-ksu-v1.3-no-thermal-bypass.zip` (WebUI, `1260 MHz @ 384` UV + `BYPASS=0`) |

---

## 📊 Verified Benchmarks (`Redmi Note 12 4G / tapas`)

Measured live on `5.15.227-android13-8-Zepharo-R10` with `gpu_stress` (768x768 Mandelbrot render, checksum `0xdc8235843c9be9db`):

| Profile | GPU Clock / Corner | Solo Render | Dual CPU+GPU Thermal Stress (450 frames) | Peak Temps |
|---------|-------------------|-------------|------------------------------------------|------------|
| **Stock Voltage** | `1260.0 MHz @ 464` | `32.65–32.80 ms` | — | — |
| **Safe UV (Conservative)** | `1260.0 MHz @ 416` | `32.55–32.72 ms` | — | — |
| **Safe UV (Default)** | `1260.0 MHz @ 384` | `32.70–32.80 ms` | **`31.64–31.66 ms`** (zero throttling) | `89.9°C` CPU / `77.6°C` GPU |
| **OC Step 1** | `1286.4 MHz @ 464` | `32.06 ms` | — | — |
| **OC Step 2** | `1305.6 MHz @ 464` | `31.64 ms` | — | — |
| **Verified Daily OC** | `1324.8 MHz @ 464` | `31.27 ms` | **`30.10–30.48 ms`** | `85.7°C` CPU / `76.4°C` GPU |
| **Max Verified OC** | `1344.0 MHz @ 464` | `30.79 ms` | — | — |
| **Bench Peak (SM6225-AD)** | `1478.4 MHz @ 464` | **527k AnTuTu** | Sustained peak (`31°C -> 27°C` external cooling) | `>=1593.6 MHz` shows shader errors/crashes; stay `<=1478.4 MHz` |

---

## 📁 Repository Layout

| Path | Description |
|------|-------------|
| `drivers/kernelsu/` | Inline BakaSU `v4.2.0-rc3` (`35262`) kernel driver with SUSFS & SELinux hardening |
| `fs/susfs.c`, `include/linux/susfs*.h` | SUSFS `v2.4.0` core & headers |
| `baseband-guard/` | Baseband Guard LSM integration |
| `kernel/power/qos.c`, `drivers/cpufreq/`, `drivers/thermal/`, `drivers/base/arch_topology.c` | `/sys/kernel/tapas_oc/{thermal_bypass,cpu0_max_khz,cpu4_max_khz}` core clamp & thermal bypass |
| `tapas_tune/` | Out-of-tree `tapas_tune.ko` source & `Makefile` |
| `.github/workflows/build-thermal-bypass.yml`, `build-no-thermal-bypass.yml`, `.github/actions/build-kernel/` | Separate per-variant GitHub Actions CI (`Build Thermal Bypass`, `Build No Thermal Bypass`) with Thin/Full LTO, `tapas_tune.ko`, AnyKernel3 & KSU zips |
| `tapas_oc/` | Persistent KernelSU boot module template (`Performance controller` v1.3 — Material 3 GPU & CPU sliders, `cpu{0,4}_max_khz` lock, `perf.sh`, `service.sh`, `webroot/index.html`) |
| `kernel.config` | Verified `5.15.227` `tapas` ThinLTO + enforcing CFI (`-android13-8` KMI) `.config` snapshot |

---

## 🛠️ Building Locally

### 1. Build Kernel `Image` (LLVM / Clang)
```bash
mkdir -p out
cp kernel.config out/.config

make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- olddefconfig
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- -j$(nproc) Image
```
*(Or start from `arch/arm64/configs/gki_defconfig` / `khaje-stock_defconfig` fragments if building a full GKI release with `LTO=full`.)*

### 2. Build `tapas_tune.ko` & Package `tapas_oc` KSU Module
```bash
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- M=$PWD/tapas_tune modules

cp tapas_tune/tapas_tune.ko tapas_oc/tapas_tune.ko
cd tapas_oc && zip -r9 ../tapas_oc_ksu.zip *
```
Edit `tapas_oc/config.conf` to switch between default `1260 MHz` undervolt (`GPU_MAX=1260000000`, `GPU_UV=384`, `BYPASS=1`) or `1324.8 MHz` OC (`GPU_MAX=1324800000`, `GPU_UV=464`, `BYPASS=1`).

---

## 🌿 Branches

- **`main`** *(default)* — Full modded `5.15.227-android13-8-Zepharo-R10` kernel source (`ed9d1d06326b` + `android13-5.15-lts`), `tapas_tune`, and `tapas_oc` `v1.3` module.
- **`zepharo`** — Upstream [`topnotchfreaks/kernel_msm-5.15` `zepharo`](https://github.com/topnotchfreaks/kernel_msm-5.15/tree/zepharo) branch.
- **`builder`** — Legacy upstream build branch synced to point cleanly to `main` CI.
- **`codelinaro` / `google` / `topnotchfreaks` / `zephyr`** — Forked upstream branches preserved intact.

## 🙏 Credits

- **[topnotchfreaks](https://github.com/topnotchfreaks/kernel_msm-5.15)** — `Zepharo R10` `5.15` kernel base + AOSP `android13-5.15-lts` (`5.15.227`)
- **BakaSU** (`v4.2.0-rc3`) & **KernelSU** contributors
- **simonpunk** — `SUSFS v2.4.0`
- **Baseband Guard** contributors
