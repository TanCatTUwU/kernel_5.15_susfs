#!/system/bin/sh
MODDIR=${0%/*}

load_cfg() {
  GPU_MAX=
  GPU_UV=
  BYPASS=
  PERF_MODE=
  CPU_GOV=
  CPU0_MAX=
  CPU4_MAX=
  . "$MODDIR/config.conf" 2>/dev/null
  GPU_MAX=${GPU_MAX:-1260000000}
  GPU_UV=${GPU_UV:-384}
  BYPASS=${BYPASS:-1}
  PERF_MODE=${PERF_MODE:-0}
  CPU_GOV=${CPU_GOV:-auto}
  CPU0_MAX=${CPU0_MAX:-0}
  CPU4_MAX=${CPU4_MAX:-0}
}

i=0
while [ "$i" -lt 60 ]; do
  if [ "$(getprop sys.boot_completed)" = "1" ] && [ -e /sys/class/kgsl/kgsl-3d0/gpuclk ]; then
    [ "$(getprop vendor.post_boot.parsed)" = "1" ] && break
    [ "$i" -ge 50 ] && break
  fi
  sleep 1
  i=$((i + 1))
done

load_cfg

if ! grep -q '^tapas_tune ' /proc/modules 2>/dev/null; then
  insmod "$MODDIR/tapas_tune.ko" init_bypass="$BYPASS" init_gpu_max="$GPU_MAX" init_uv="$GPU_UV" init_gpu_perf="$PERF_MODE"
fi

if [ -x "$MODDIR/perf.sh" ] || [ -f "$MODDIR/perf.sh" ]; then
  sh "$MODDIR/perf.sh" apply "$GPU_MAX" "$GPU_UV" "$BYPASS" "$PERF_MODE" "$CPU_GOV" "$CPU0_MAX" "$CPU4_MAX"
  if [ "$PERF_MODE" = "1" ]; then
    sleep 4
    load_cfg
    sh "$MODDIR/perf.sh" apply "$GPU_MAX" "$GPU_UV" "$BYPASS" "$PERF_MODE" "$CPU_GOV" "$CPU0_MAX" "$CPU4_MAX"
  fi
fi

head -n 6 /proc/tapas_tune > "$MODDIR/last_boot.log" 2>&1
