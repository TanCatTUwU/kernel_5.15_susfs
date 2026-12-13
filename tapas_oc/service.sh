#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/config.conf" 2>/dev/null

GPU_MAX=${GPU_MAX:-1260000000}
GPU_UV=${GPU_UV:-384}
BYPASS=${BYPASS:-1}
PERF_MODE=${PERF_MODE:-0}
CPU_GOV=${CPU_GOV:-auto}

i=0
while [ "$i" -lt 45 ]; do
  [ "$(getprop sys.boot_completed)" = "1" ] && [ -e /sys/class/kgsl/kgsl-3d0/gpuclk ] && break
  sleep 1
  i=$((i + 1))
done

if ! grep -q '^tapas_tune ' /proc/modules 2>/dev/null; then
  insmod "$MODDIR/tapas_tune.ko" init_bypass="$BYPASS" init_gpu_max="$GPU_MAX" init_uv="$GPU_UV" init_gpu_perf="$PERF_MODE"
fi

if [ -x "$MODDIR/perf.sh" ] || [ -f "$MODDIR/perf.sh" ]; then
  sh "$MODDIR/perf.sh" apply "$GPU_MAX" "$GPU_UV" "$BYPASS" "$PERF_MODE" "$CPU_GOV"
fi

head -n 6 /proc/tapas_tune > "$MODDIR/last_boot.log" 2>&1
