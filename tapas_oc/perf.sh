#!/system/bin/sh
MODDIR=${0%/*}
ACTION=${1:-apply}

if [ "$ACTION" = "apply" ] || [ "$ACTION" = "save" ]; then
  GPU_MAX=${2:-1260000000}
  GPU_UV=${3:-384}
  BYPASS=${4:-1}
  PERF_MODE=${5:-0}
  CPU_GOV=${6:-auto}
  CPU0_MAX=${7:-0}
  CPU4_MAX=${8:-0}
else
  . "$MODDIR/config.conf" 2>/dev/null
  GPU_MAX=${GPU_MAX:-1260000000}
  GPU_UV=${GPU_UV:-384}
  BYPASS=${BYPASS:-1}
  PERF_MODE=${PERF_MODE:-0}
  CPU_GOV=${CPU_GOV:-auto}
  CPU0_MAX=${CPU0_MAX:-0}
  CPU4_MAX=${CPU4_MAX:-0}
fi

if [ "$ACTION" = "save" ]; then
  printf 'GPU_MAX=%s\nGPU_UV=%s\nBYPASS=%s\nPERF_MODE=%s\nCPU_GOV=%s\nCPU0_MAX=%s\nCPU4_MAX=%s\n' \
    "$GPU_MAX" "$GPU_UV" "$BYPASS" "$PERF_MODE" "$CPU_GOV" "$CPU0_MAX" "$CPU4_MAX" > "$MODDIR/config.conf"
fi

w() {
  [ -w "$1" ] && printf '%s' "$2" > "$1" 2>/dev/null
}

w /sys/kernel/tapas_oc/thermal_bypass "$BYPASS"

if [ -w /proc/tapas_tune ]; then
  w /proc/tapas_tune "bypass $BYPASS"
  w /proc/tapas_tune "uv $GPU_UV"
  w /proc/tapas_tune "oc $GPU_MAX"
  w /proc/tapas_tune "gpu_perf $PERF_MODE"
fi

w /sys/kernel/mm/lru_gen/enabled 7
w /sys/kernel/mm/transparent_hugepage/enabled always
w /sys/kernel/mm/transparent_hugepage/defrag madvise
w /proc/sys/vm/page-cluster 0

if [ -r /proc/sys/net/ipv4/tcp_available_congestion_control ] && grep -qw bbr3 /proc/sys/net/ipv4/tcp_available_congestion_control; then
  w /proc/sys/net/core/default_qdisc fq
  w /proc/sys/net/ipv4/tcp_congestion_control bbr3
fi

pick_sched() {
  avail=$(cat "$1" 2>/dev/null)
  for s in $2; do
    if echo "$avail" | grep -qw "$s"; then
      printf '%s' "$s"
      return 0
    fi
  done
  return 1
}

if [ "$PERF_MODE" = "1" ]; then
  SCHED_ORDER="none ssg mq-deadline kyber"
else
  SCHED_ORDER="ssg mq-deadline kyber none"
fi

for q in /sys/block/sd*/queue /sys/block/mmcblk*/queue /sys/block/dm-*/queue; do
  [ -d "$q" ] || continue
  w "$q/iostats" 0
  w "$q/add_random" 0
  w "$q/rq_affinity" 2
  w "$q/read_ahead_kb" 128
  w "$q/nr_requests" 256
  if [ -w "$q/scheduler" ]; then
    target_sched=$(pick_sched "$q/scheduler" "$SCHED_ORDER")
    [ -n "$target_sched" ] && w "$q/scheduler" "$target_sched"
  fi
done

KGSL=/sys/class/kgsl/kgsl-3d0
if [ -d "$KGSL" ]; then
  if [ ! -f "$MODDIR/.saved_min_pwr" ] && [ -r "$KGSL/min_pwrlevel" ]; then
    cat "$KGSL/min_pwrlevel" > "$MODDIR/.saved_min_pwr" 2>/dev/null
  fi
  if [ "$PERF_MODE" = "1" ]; then
    w "$KGSL/force_clk_on" 1
    w "$KGSL/force_rail_on" 1
    w "$KGSL/force_bus_on" 1
    w "$KGSL/bus_split" 0
    w "$KGSL/throttling" 0
    w "$KGSL/idle_timer" 10000
    w "$KGSL/max_pwrlevel" 0
    w "$KGSL/min_pwrlevel" 0
    if [ -w "$KGSL/devfreq/governor" ] && grep -qw performance "$KGSL/devfreq/available_governors" 2>/dev/null; then
      w "$KGSL/devfreq/governor" performance
    fi
    w "$KGSL/devfreq/max_freq" "$GPU_MAX"
    w "$KGSL/devfreq/min_freq" "$GPU_MAX"
  else
    w "$KGSL/force_clk_on" 0
    w "$KGSL/force_rail_on" 0
    w "$KGSL/force_bus_on" 0
    w "$KGSL/bus_split" 1
    if [ "$BYPASS" = "1" ]; then
      w "$KGSL/throttling" 0
    else
      w "$KGSL/throttling" 1
    fi
    w "$KGSL/idle_timer" 80
    if [ -w "$KGSL/devfreq/governor" ] && grep -qw msm-adreno-tz "$KGSL/devfreq/available_governors" 2>/dev/null; then
      w "$KGSL/devfreq/governor" msm-adreno-tz
    fi
    min_gpu=$(tr ' ' '\n' < "$KGSL/gpu_available_frequencies" 2>/dev/null | awk 'NF && $1 > 0 { if (!m || $1 < m) m = $1 } END { print m }')
    [ -n "$min_gpu" ] && w "$KGSL/devfreq/min_freq" "$min_gpu"
    w "$KGSL/devfreq/max_freq" "$GPU_MAX"
    sav_mp=$(cat "$MODDIR/.saved_min_pwr" 2>/dev/null)
    if [ -n "$sav_mp" ]; then
      w "$KGSL/min_pwrlevel" "$sav_mp"
    else
      num_p=$(cat "$KGSL/num_pwrlevels" 2>/dev/null)
      if [ -n "$num_p" ] && [ "$num_p" -gt 1 ] 2>/dev/null; then
        w "$KGSL/min_pwrlevel" $((num_p - 1))
      fi
    fi
  fi
fi

EFF_C0=0
EFF_C4=0
if [ "$PERF_MODE" != "1" ]; then
  if [ "$CPU0_MAX" -gt 0 ] 2>/dev/null; then
    c0_max=$(cat /sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq 2>/dev/null)
    c0_min=$(cat /sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq 2>/dev/null)
    if [ -n "$c0_max" ] && [ "$CPU0_MAX" -lt "$c0_max" ] 2>/dev/null; then
      EFF_C0=$CPU0_MAX
      [ -n "$c0_min" ] && [ "$EFF_C0" -lt "$c0_min" ] 2>/dev/null && EFF_C0=$c0_min
    fi
  fi
  if [ "$CPU4_MAX" -gt 0 ] 2>/dev/null; then
    c4_max=$(cat /sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq 2>/dev/null)
    c4_min=$(cat /sys/devices/system/cpu/cpufreq/policy4/cpuinfo_min_freq 2>/dev/null)
    if [ -n "$c4_max" ] && [ "$CPU4_MAX" -lt "$c4_max" ] 2>/dev/null; then
      EFF_C4=$CPU4_MAX
      [ -n "$c4_min" ] && [ "$EFF_C4" -lt "$c4_min" ] 2>/dev/null && EFF_C4=$c4_min
    fi
  fi
fi

[ -w /proc/tapas_tune ] && w /proc/tapas_tune "cpu_cap $EFF_C0 $EFF_C4"
w /sys/kernel/tapas_oc/cpu0_max_khz "$EFF_C0"
w /sys/kernel/tapas_oc/cpu4_max_khz "$EFF_C4"

for pol in /sys/devices/system/cpu/cpufreq/policy*; do
  [ -d "$pol" ] || continue
  pname=${pol##*/}
  sav="$MODDIR/.saved_gov_${pname}"
  avail=$(cat "$pol/scaling_available_governors" 2>/dev/null)
  cur_gov=$(cat "$pol/scaling_governor" 2>/dev/null)
  if [ ! -f "$sav" ] && [ -n "$cur_gov" ] && [ "$cur_gov" != "performance" ]; then
    printf '%s' "$cur_gov" > "$sav" 2>/dev/null
  fi
  cmax=$(cat "$pol/cpuinfo_max_freq" 2>/dev/null)
  cmin=$(cat "$pol/cpuinfo_min_freq" 2>/dev/null)
  if [ "$PERF_MODE" = "1" ]; then
    if echo "$avail" | grep -qw performance; then
      w "$pol/scaling_governor" performance
    fi
    [ -n "$cmax" ] && w "$pol/scaling_max_freq" "$cmax"
    [ -n "$cmax" ] && w "$pol/scaling_min_freq" "$cmax"
  else
    tgt="$CPU_GOV"
    if [ -z "$tgt" ] || [ "$tgt" = "auto" ]; then
      tgt=$(cat "$sav" 2>/dev/null)
      [ -z "$tgt" ] && tgt=walt
    fi
    if ! echo "$avail" | grep -qw "$tgt"; then
      for g in walt schedhorizon schedutil conservative; do
        if echo "$avail" | grep -qw "$g"; then
          tgt=$g
          break
        fi
      done
    fi
    [ -n "$tgt" ] && w "$pol/scaling_governor" "$tgt"
    tgt_cap="$cmax"
    if [ "$pname" = "policy0" ] && [ "$EFF_C0" -gt 0 ] 2>/dev/null; then
      tgt_cap="$EFF_C0"
    elif [ "$pname" != "policy0" ] && [ "$EFF_C4" -gt 0 ] 2>/dev/null; then
      tgt_cap="$EFF_C4"
    fi
    [ -n "$cmin" ] && [ -n "$tgt_cap" ] && [ "$tgt_cap" -lt "$cmin" ] 2>/dev/null && tgt_cap="$cmin"
    [ -n "$cmin" ] && w "$pol/scaling_min_freq" "$cmin"
    [ -n "$tgt_cap" ] && w "$pol/scaling_max_freq" "$tgt_cap"
  fi
done

if [ ! -f "$MODDIR/.saved_uclamp_top" ] && [ -r /dev/cpuctl/top-app/cpu.uclamp.min ]; then
  cat /dev/cpuctl/top-app/cpu.uclamp.min > "$MODDIR/.saved_uclamp_top" 2>/dev/null
fi
if [ ! -f "$MODDIR/.saved_uclamp_fg" ] && [ -r /dev/cpuctl/foreground/cpu.uclamp.min ]; then
  cat /dev/cpuctl/foreground/cpu.uclamp.min > "$MODDIR/.saved_uclamp_fg" 2>/dev/null
fi

if [ "$PERF_MODE" = "1" ]; then
  w /proc/sys/kernel/sched_boost 1
  w /dev/cpuctl/top-app/cpu.uclamp.latency_sensitive 1
  if [ -w /dev/cpuctl/top-app/cpu.uclamp.min ]; then
    printf 'max' > /dev/cpuctl/top-app/cpu.uclamp.min 2>/dev/null || w /dev/cpuctl/top-app/cpu.uclamp.min 100
  fi
  w /dev/cpuctl/foreground/cpu.uclamp.min 50
else
  w /proc/sys/kernel/sched_boost 0
  w /dev/cpuctl/top-app/cpu.uclamp.min "$(cat "$MODDIR/.saved_uclamp_top" 2>/dev/null || echo 10)"
  w /dev/cpuctl/foreground/cpu.uclamp.min "$(cat "$MODDIR/.saved_uclamp_fg" 2>/dev/null || echo 0)"
fi

for ufs_dir in /sys/devices/platform/soc/*.ufshc /sys/bus/platform/drivers/ufshcd-qcom/*; do
  [ -d "$ufs_dir" ] || continue
  [ -w "$ufs_dir/clkscale_enable" ] && {
    if [ "$PERF_MODE" = "1" ]; then
      w "$ufs_dir/clkscale_enable" 0
    else
      w "$ufs_dir/clkscale_enable" 1
    fi
  }
  [ -w "$ufs_dir/clkgate_enable" ] && {
    sav_cg="$MODDIR/.saved_ufs_clkgate"
    [ ! -f "$sav_cg" ] && [ -r "$ufs_dir/clkgate_enable" ] && cat "$ufs_dir/clkgate_enable" > "$sav_cg" 2>/dev/null
    if [ "$PERF_MODE" = "1" ]; then
      w "$ufs_dir/clkgate_enable" 0
    else
      w "$ufs_dir/clkgate_enable" "$(cat "$sav_cg" 2>/dev/null || echo 1)"
    fi
  }
  [ -w "$ufs_dir/auto_hibern8" ] && {
    sav_ah="$MODDIR/.saved_ufs_hibern8"
    [ ! -f "$sav_ah" ] && [ -r "$ufs_dir/auto_hibern8" ] && cat "$ufs_dir/auto_hibern8" > "$sav_ah" 2>/dev/null
    if [ "$PERF_MODE" = "1" ]; then
      w "$ufs_dir/auto_hibern8" 0
    else
      ah_val=$(cat "$sav_ah" 2>/dev/null)
      [ -n "$ah_val" ] && w "$ufs_dir/auto_hibern8" "$ah_val"
    fi
  }
done

save_and_set() {
  node="$1"
  sav="$2"
  perf_val="$3"
  [ -w "$node" ] || return 0
  if [ ! -f "$sav" ] && [ -r "$node" ]; then
    cat "$node" > "$sav" 2>/dev/null
  fi
  if [ "$PERF_MODE" = "1" ]; then
    w "$node" "$perf_val"
  else
    orig=$(cat "$sav" 2>/dev/null)
    [ -n "$orig" ] && w "$node" "$orig"
  fi
}

save_and_set /proc/sys/vm/swappiness "$MODDIR/.saved_swappiness" 10
save_and_set /proc/sys/vm/vfs_cache_pressure "$MODDIR/.saved_vfs_cache" 50
save_and_set /proc/sys/vm/dirty_background_ratio "$MODDIR/.saved_dirty_bg" 20
save_and_set /proc/sys/vm/dirty_ratio "$MODDIR/.saved_dirty_ratio" 40
save_and_set /sys/module/rcutree/parameters/enable_rcu_lazy "$MODDIR/.saved_rcu_lazy" 0

for fs in /sys/fs/f2fs/*/iostat_enable; do
  [ -w "$fs" ] || continue
  fname=${fs#/sys/fs/f2fs/}
  fname=${fname%/iostat_enable}
  save_and_set "$fs" "$MODDIR/.saved_f2fs_${fname}" 0
done

for dl in /sys/devices/system/cpu/cpu*/disable_limit; do
  [ -w "$dl" ] || continue
  dlcpu=${dl#/sys/devices/system/cpu/}
  dlcpu=${dlcpu%/disable_limit}
  sav_dl="$MODDIR/.saved_dlim_${dlcpu}"
  [ ! -f "$sav_dl" ] && [ -r "$dl" ] && cat "$dl" > "$sav_dl" 2>/dev/null
  if [ "$PERF_MODE" = "1" ] && [ "$BYPASS" = "1" ]; then
    w "$dl" 1
  else
    w "$dl" "$(cat "$sav_dl" 2>/dev/null || echo 0)"
  fi
done

for bus in /sys/devices/system/cpu/bus_dcvs/*; do
  [ -d "$bus" ] || continue
  hmax=$(cat "$bus/hw_max_freq" 2>/dev/null)
  if [ -z "$hmax" ] && [ -r "$bus/available_frequencies" ]; then
    hmax=$(tr ' ' '\n' < "$bus/available_frequencies" 2>/dev/null | awk 'NF && $1 > 0 { if ($1 > m) m = $1 } END { print m }')
  fi
  if [ "$PERF_MODE" = "1" ]; then
    [ -n "$hmax" ] && w "$bus/boost_freq" "$hmax"
    for mf in "$bus"/*/min_freq; do
      [ -w "$mf" ] && [ -n "$hmax" ] && w "$mf" "$hmax"
    done
  else
    w "$bus/boost_freq" 0
    for mf in "$bus"/*/min_freq; do
      [ -w "$mf" ] && w "$mf" 0
    done
  fi
done

for df in /sys/class/devfreq/*ddr* /sys/class/devfreq/*llcc* /sys/class/devfreq/*l3* /sys/class/devfreq/*ufshc* /sys/class/devfreq/*kgsl-busmon*; do
  [ -d "$df" ] || continue
  [ -w "$df/min_freq" ] || continue
  dfname=${df##*/}
  dfsav="$MODDIR/.saved_df_${dfname}"
  if [ ! -f "$dfsav" ] && [ -r "$df/min_freq" ]; then
    cat "$df/min_freq" > "$dfsav" 2>/dev/null
  fi
  if [ "$PERF_MODE" = "1" ]; then
    dmax=$(cat "$df/max_freq" 2>/dev/null)
    if [ -z "$dmax" ] && [ -r "$df/available_frequencies" ]; then
      dmax=$(tr ' ' '\n' < "$df/available_frequencies" 2>/dev/null | awk 'NF && $1 > 0 { if ($1 > m) m = $1 } END { print m }')
    fi
    [ -n "$dmax" ] && w "$df/min_freq" "$dmax"
  else
    dmin=$(cat "$dfsav" 2>/dev/null)
    if [ -z "$dmin" ]; then
      dmin=$(tr ' ' '\n' < "$df/available_frequencies" 2>/dev/null | awk 'NF && $1 > 0 { if (!m || $1 < m) m = $1 } END { print m }')
    fi
    w "$df/min_freq" "${dmin:-0}"
  fi
done

for st in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]/disable; do
  [ -w "$st" ] || continue
  if [ "$PERF_MODE" = "1" ]; then
    w "$st" 1
  else
    w "$st" 0
  fi
done
