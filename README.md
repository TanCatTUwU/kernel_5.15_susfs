# Neko / Inu Kernel — Redmi Note 12 4G (`tapas`)

<p align="left">
  <img src="https://img.shields.io/badge/Linux-5.15.227-1d4ed8?style=flat-square&logo=linux&logoColor=white" alt="Linux 5.15.227" />
  <img src="https://img.shields.io/badge/SoC-SM6225--AD%20(tapas)-334155?style=flat-square" alt="SM6225-AD" />
  <img src="https://img.shields.io/badge/CFI-Enforcing-047857?style=flat-square" alt="CFI Enforcing" />
  <img src="https://img.shields.io/badge/KSU-BakaSU%20v1.0.0%20%2B%20SUSFS%20v2.4.0-6d28d9?style=flat-square" alt="BakaSU & SUSFS" />
  <a href="https://github.com/TanCatTUwU/kernel_5.15_susfs/actions/workflows/build-thermal-bypass.yml"><img src="https://img.shields.io/github/actions/workflow/status/TanCatTUwU/kernel_5.15_susfs/build-thermal-bypass.yml?branch=main&style=flat-square&label=Build%20Neko" alt="Build Neko" /></a>
  <a href="https://github.com/TanCatTUwU/kernel_5.15_susfs/actions/workflows/build-no-thermal-bypass.yml"><img src="https://img.shields.io/github/actions/workflow/status/TanCatTUwU/kernel_5.15_susfs/build-no-thermal-bypass.yml?branch=main&style=flat-square&label=Build%20Inu" alt="Build Inu" /></a>
</p>

Custom **Linux 5.15.227** kernel for **Redmi Note 12 4G (`tapas` / SM6225-AD)**, derived from [`topnotchfreaks/kernel_msm-5.15` (`zepharo`)](https://github.com/topnotchfreaks/kernel_msm-5.15/tree/zepharo) and merged with AOSP `android13-5.15-lts`.

---

## Editions

| Edition | Thermal Policy | `LOCALVERSION` Tag | Intended Use |
| --- | --- | --- | --- |
| **Neko** | Bypass enabled (`thermal_bypass=1`, runtime toggleable) | `-android13-8-Neko` | Sustained peak CPU/GPU clocks & benchmarks |
| **Inu** | Stock thermal throttling (`NO_THERMAL_BYPASS`) | `-android13-8-Inu` | Daily use with stock thermal limits |

---

## Highlights

- **Root, Isolation & Integrity**: Inline **BakaSU `v1.0.0`** (`35348` / UAPI `7`), **SUSFS `v2.4.0`** (`PRIORITY_UID_FILTER`, `webview_zygote` / `app_zygote` overlay exemption, RCU-safe `backup_sepolicy`), **Baseband Guard**, and enforcing **`CONFIG_CFI_CLANG=y`**.
- **KMI & Module Compatibility**: Uses the `-android13-8` KMI (`android13-5.15` via `ksud boot-info current-kmi` / BRENE) while preserving `CONFIG_DEBUG_INFO_BTF_MODULES=y` for prebuilt vendor `.ko` compatibility.
- **CPU / GPU Control (`Neko` / `tapas_tune` + `tapas_oc` v1.3)**:
  - Built-in `/sys/kernel/tapas_oc/{thermal_bypass,cpu0_max_khz,cpu4_max_khz}` hooks (`2803.2 MHz` Gold / `1900.8 MHz` Silver) without hot-path kprobes.
  - Adreno 610 `1260 MHz @ 384` undervolt default and verified overclocking up to `1478.4 MHz` (`1800 MHz` PLL limit), managed through the `tapas_oc` Material 3 KernelSU WebUI.
- **Scheduler, Memory & Network Stack**: MGLRU (`CONFIG_LRU_GEN_ENABLED=y`), `THP=always`, `schedhorizon`, `ssg` I/O, `lz4` ZRAM with writeback support (`CONFIG_ZRAM_WRITEBACK=y`), built-in `ntfs3` (`LZX`/`XPRESS`) & `exfat`, `BBRv3` with default `fq` qdisc (`CONFIG_DEFAULT_FQ=y`), runtime `init_on_alloc` disabled, Spectre BHB off, and writable `rcutree.enable_rcu_lazy`.

---

## Configure

Toolchain & host tools: LLVM/Clang (`clang`, `ld.lld`), `aarch64-linux-gnu-` binutils, `pahole`, `bc`, `bison`, `flex`, `libssl-dev`, `libelf-dev`.

```bash
mkdir -p out
cp kernel.config out/.config

SHORT_SHA=$(git rev-parse --short=12 HEAD)
EDITION=Neko   # Set to "Inu" for stock thermal build

scripts/config --file out/.config \
  --disable LOCALVERSION_AUTO \
  --set-str LOCALVERSION "-android13-8-${EDITION}-g${SHORT_SHA}" \
  --disable CFI_PERMISSIVE
```

- **LTO selection**:
  ```bash
  # Release (Full LTO)
  scripts/config --file out/.config --disable LTO_CLANG_THIN --enable LTO_CLANG_FULL

  # Fast iteration (Thin LTO)
  scripts/config --file out/.config --disable LTO_CLANG_FULL --enable LTO_CLANG_THIN
  ```
- **Inu variant only**: set `bool tapas_thermal_bypass = false;` in `kernel/power/qos.c` (default is `true` for `Neko`).

```bash
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- olddefconfig
```

## Build

```bash
EXTRA_CFLAGS="-Wno-unknown-warning-option -Wno-unsequenced-volatile -Wno-default-const-init-unsafe -Wno-uninitialized-const-pointer -Wno-implicit-function-declaration -Wno-sometimes-uninitialized"

# 1. Kernel Image & in-tree modules
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- \
  KCFLAGS="$EXTRA_CFLAGS" -j"$(nproc)" Image modules

# 2. Out-of-tree tapas_tune.ko & KernelSU companion ZIP
make -C . O=out ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare
cp -f out/vmlinux.symvers out/Module.symvers

# Append -DNO_THERMAL_BYPASS to KCFLAGS when building Inu
make -C out M="$PWD/tapas_tune" ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- \
  KCFLAGS="$EXTRA_CFLAGS" modules

cp tapas_tune/tapas_tune.ko tapas_oc/tapas_tune.ko
(cd tapas_oc && zip -r9 ../tapas_oc_ksu.zip .)
```
