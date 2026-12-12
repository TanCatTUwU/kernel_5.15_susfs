#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/config.conf" 2>/dev/null

GPU_MAX=${GPU_MAX:-1260000000}
GPU_UV=${GPU_UV:-384}
BYPASS=${BYPASS:-1}

i=0
while [ "$i" -lt 45 ]; do
  [ "$(getprop sys.boot_completed)" = "1" ] && [ -e /sys/class/kgsl/kgsl-3d0/gpuclk ] && break
  sleep 1
  i=$((i + 1))
done

if ! grep -q '^tapas_tune ' /proc/modules 2>/dev/null; then
  insmod "$MODDIR/tapas_tune.ko" init_bypass="$BYPASS" init_gpu_max="$GPU_MAX" init_uv="$GPU_UV"
else
  echo "bypass $BYPASS" > /proc/tapas_tune 2>/dev/null
  echo "uv $GPU_UV" > /proc/tapas_tune 2>/dev/null
  echo "oc $GPU_MAX" > /proc/tapas_tune 2>/dev/null
fi

if [ -w /sys/kernel/tapas_oc/thermal_bypass ]; then
  echo "$BYPASS" > /sys/kernel/tapas_oc/thermal_bypass 2>/dev/null
fi

head -n 6 /proc/tapas_tune > "$MODDIR/last_boot.log" 2>&1
