#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/clk.h>
#include <linux/clk-provider.h>
#include <linux/cpufreq.h>
#include <linux/device.h>
#include <linux/platform_device.h>
#include <linux/devfreq.h>
#include <linux/pm_opp.h>
#include <linux/pm_qos.h>
#include <linux/regulator/consumer.h>
#include <linux/thermal.h>
#include "thermal_core.h"
#include "clk-rcg.h"
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>

#define STOCK_NUM_FTBL 10
static const struct freq_tbl stock_ftbl[STOCK_NUM_FTBL + 1] = {
	F(320000000UL,  4, 1, 0, 0),
	F(465000000UL,  4, 1, 0, 0),
	F(600000000UL,  4, 1, 0, 0),
	F(785000000UL,  4, 1, 0, 0),
	F(820000000UL,  4, 1, 0, 0),
	F(980000000UL,  4, 1, 0, 0),
	F(1025000000UL, 4, 1, 0, 0),
	F(1100000000UL, 4, 1, 0, 0),
	F(1114800000UL, 4, 1, 0, 0),
	F(1260000000UL, 4, 1, 0, 0),
	{ }
};

static struct freq_tbl oc_ftbl[16];

static struct device *kgsl_dev;
static u8 *kd;
static struct devfreq *kgsl_df;
static struct clk_rcg2 *gfx_rcg;
static const struct freq_tbl *orig_ftbl;
static unsigned long orig_rate_max[10];
static u32 orig_pwr0_freq;
static u32 orig_pwr0_vdd;
static u32 orig_pwr1_vdd;
static u32 orig_min_pwr;
static unsigned long orig_min_freq = 320000000UL;

static struct freq_constraints *cpu0_qos;
static struct freq_constraints *cpu4_qos;
static struct freq_qos_request *cpu0_user_max_req;
static struct freq_qos_request *cpu4_user_max_req;
static struct freq_constraints *gpu_qos;
static u32 cpu0_max_khz = 1900800U;
static u32 cpu4_max_khz = 2803200U;
static u32 user_cpu0_cap_khz;
static u32 user_cpu4_cap_khz;

static u32 active_max_hz = 1260000000U;
static u32 active_uv_corner = 464U;
static bool thermal_bypass_on;
static bool gpu_perf_lock;
static bool kprobes_active;
static bool builtin_hooks;
static bool in_apply_gpu_cfg;
static atomic_t hits_qos_upd = ATOMIC_INIT(0);
static atomic_t hits_qos_app = ATOMIC_INIT(0);
static atomic_t hits_cdev = ATOMIC_INIT(0);
static atomic_t hits_press = ATOMIC_INIT(0);
static DEFINE_MUTEX(tune_lock);

static unsigned int init_gpu_max = 1260000000U;
module_param(init_gpu_max, uint, 0444);
static unsigned int init_uv = 464U;
module_param(init_uv, uint, 0444);
static bool init_bypass;
module_param(init_bypass, bool, 0444);
static bool init_gpu_perf;
module_param(init_gpu_perf, bool, 0444);

static int find_kgsl(struct device *dev, const void *data)
{
	const char *name = dev_name(dev);
	if (name && strstr(name, "kgsl-3d0")) {
		*(struct device **)data = dev;
		return 1;
	}
	return 0;
}

#ifndef NO_THERMAL_BYPASS
#define BYPASS_SUPPORTED 1

static bool is_cpu_gpu_cdev(const char *type)
{
	if (!type)
		return false;
	if (!strcmp(type, "gpu") ||
	    !strncmp(type, "devfreq-5900000", 15) ||
	    !strncmp(type, "cpufreq-cpu", 11) ||
	    !strncmp(type, "cpu", 3) ||
	    !strncmp(type, "pause-cpu", 9) ||
	    !strncmp(type, "thermal-pause", 13) ||
	    !strncmp(type, "lmh-cpu-vdd", 11) ||
	    !strncmp(type, "cxip", 4) ||
	    !strncmp(type, "cx-cdev-lvl", 11) ||
	    !strncmp(type, "mx-cdev-lvl", 11))
		return true;
	return false;
}

static bool clamp_cpu_qos_val(struct freq_qos_request *req, s32 val,
			      struct freq_constraints *qos,
			      struct freq_qos_request *user_req,
			      u32 cap_khz, u32 hw_max_khz, s32 *out)
{
	if (!qos || req->qos != qos)
		return false;
	if (req == user_req) {
		if (cap_khz && (val < 0 || val > (s32)cap_khz)) {
			*out = (s32)cap_khz;
			return true;
		}
		return false;
	}
	if (READ_ONCE(thermal_bypass_on) && val >= 0 && val < (s32)hw_max_khz) {
		*out = cap_khz ? (s32)cap_khz : FREQ_QOS_MAX_DEFAULT_VALUE;
		return true;
	}
	return false;
}

static bool clamp_freq_qos_val(struct freq_qos_request *req, s32 val, s32 *out)
{
	s32 tgt_gpu;
	u32 c0_cap = READ_ONCE(user_cpu0_cap_khz);
	u32 c4_cap = READ_ONCE(user_cpu4_cap_khz);

	if (!req || req->type != FREQ_QOS_MAX)
		return false;

	if (clamp_cpu_qos_val(req, val, cpu0_qos, cpu0_user_max_req,
			      c0_cap, cpu0_max_khz, out))
		return true;
	if (clamp_cpu_qos_val(req, val, cpu4_qos, cpu4_user_max_req,
			      c4_cap, cpu4_max_khz, out))
		return true;
	if (READ_ONCE(thermal_bypass_on) && gpu_qos && req->qos == gpu_qos &&
	    !READ_ONCE(in_apply_gpu_cfg)) {
		struct dev_pm_qos_request *kqos =
			kd ? (struct dev_pm_qos_request *)(kd + 0x8b8) : NULL;
		bool is_own = (kqos && req == &kqos->data.freq) ||
			      (kgsl_df && req == &kgsl_df->user_max_freq_req.data.freq);
		if (!is_own) {
			if (val >= 0 && val < PM_QOS_MAX_FREQUENCY_DEFAULT_VALUE) {
				*out = PM_QOS_MAX_FREQUENCY_DEFAULT_VALUE;
				return true;
			}
			return false;
		}
		tgt_gpu = (s32)(READ_ONCE(active_max_hz) / 1000U);
		if (val >= 0 && val < tgt_gpu) {
			*out = tgt_gpu;
			return true;
		}
		return false;
	}
	return false;
}

static int kp_freq_qos_upd_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct freq_qos_request *req;
	s32 val, repl;

	if (!READ_ONCE(thermal_bypass_on) &&
	    !READ_ONCE(user_cpu0_cap_khz) &&
	    !READ_ONCE(user_cpu4_cap_khz))
		return 0;

	req = (struct freq_qos_request *)regs->regs[0];
	val = (s32)regs->regs[1];
	if (clamp_freq_qos_val(req, val, &repl)) {
		regs->regs[1] = (u64)(unsigned int)repl;
		atomic_inc(&hits_qos_upd);
	}
	return 0;
}

static int kp_freq_qos_app_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct freq_qos_request *req;
	enum pm_qos_req_action act;
	s32 val, repl;

	if (!READ_ONCE(thermal_bypass_on) &&
	    !READ_ONCE(user_cpu0_cap_khz) &&
	    !READ_ONCE(user_cpu4_cap_khz))
		return 0;

	req = (struct freq_qos_request *)regs->regs[0];
	act = (enum pm_qos_req_action)regs->regs[1];
	val = (s32)regs->regs[2];
	if (act == PM_QOS_REMOVE_REQ)
		return 0;

	if (clamp_freq_qos_val(req, val, &repl)) {
		regs->regs[2] = (u64)(unsigned int)repl;
		atomic_inc(&hits_qos_app);
	}
	return 0;
}

static int kp_dev_pm_qos_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct dev_pm_qos_request *req;
	s32 val, repl;

	if (!READ_ONCE(thermal_bypass_on) || READ_ONCE(in_apply_gpu_cfg))
		return 0;

	req = (struct dev_pm_qos_request *)regs->regs[0];
	val = (s32)regs->regs[1];
	if (req && req->dev == kgsl_dev &&
	    req->type == DEV_PM_QOS_MAX_FREQUENCY &&
	    clamp_freq_qos_val(&req->data.freq, val, &repl)) {
		regs->regs[1] = (u64)(unsigned int)repl;
		atomic_inc(&hits_qos_upd);
	}
	return 0;
}

static int kp_thermal_cdev_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct thermal_cooling_device *cdev;
	struct thermal_instance *inst;

	if (!READ_ONCE(thermal_bypass_on))
		return 0;

	cdev = (struct thermal_cooling_device *)regs->regs[0];
	if (!cdev || !is_cpu_gpu_cdev(cdev->type))
		return 0;

	list_for_each_entry(inst, &cdev->thermal_instances, cdev_node) {
		if (inst->target != THERMAL_NO_TARGET && inst->target > 0) {
			inst->target = 0;
			atomic_inc(&hits_cdev);
		}
	}
	return 0;
}

static int kp_thermal_pressure_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (READ_ONCE(thermal_bypass_on) && regs->regs[1] != 0) {
		regs->regs[1] = 0;
		atomic_inc(&hits_press);
	}
	return 0;
}

static struct kprobe kp_freq_qos_upd = {
	.symbol_name = "freq_qos_update_request",
	.pre_handler = kp_freq_qos_upd_pre,
};
static struct kprobe kp_freq_qos_app = {
	.symbol_name = "freq_qos_apply",
	.pre_handler = kp_freq_qos_app_pre,
};
static struct kprobe kp_dev_qos = {
	.symbol_name = "dev_pm_qos_update_request",
	.pre_handler = kp_dev_pm_qos_pre,
};
static struct kprobe kp_cdev_upd = {
	.symbol_name = "thermal_cdev_update",
	.pre_handler = kp_thermal_cdev_pre,
};
static struct kprobe kp_th_press = {
	.symbol_name = "topology_set_thermal_pressure",
	.pre_handler = kp_thermal_pressure_pre,
};

static void unregister_kprobe_safe(struct kprobe *kp)
{
	if (kp->addr) {
		unregister_kprobe(kp);
		kp->addr = NULL;
	}
}

static void unregister_all_kprobes(void)
{
	unregister_kprobe_safe(&kp_freq_qos_upd);
	unregister_kprobe_safe(&kp_freq_qos_app);
	unregister_kprobe_safe(&kp_dev_qos);
	unregister_kprobe_safe(&kp_cdev_upd);
	unregister_kprobe_safe(&kp_th_press);
}

static void enable_kprobes(bool enable)
{
	int r, r1, r2, r3, r4, r5;

	if (enable && !kprobes_active) {
		if (builtin_hooks) {
			r = register_kprobe(&kp_dev_qos);
			pr_info("tapas_tune: kprobes reg (builtin_hooks=1): %d\n", r);
			if (!r)
				kprobes_active = true;
			else
				kp_dev_qos.addr = NULL;
			return;
		}
		r1 = register_kprobe(&kp_freq_qos_upd);
		r2 = register_kprobe(&kp_freq_qos_app);
		r3 = register_kprobe(&kp_dev_qos);
		r4 = register_kprobe(&kp_cdev_upd);
		r5 = register_kprobe(&kp_th_press);
		pr_info("tapas_tune: kprobes reg: %d %d %d %d %d\n", r1, r2, r3, r4, r5);
		if (!r1 && !r2 && !r3 && !r4 && !r5) {
			kprobes_active = true;
		} else {
			if (!r1)
				unregister_kprobe(&kp_freq_qos_upd);
			if (!r2)
				unregister_kprobe(&kp_freq_qos_app);
			if (!r3)
				unregister_kprobe(&kp_dev_qos);
			if (!r4)
				unregister_kprobe(&kp_cdev_upd);
			if (!r5)
				unregister_kprobe(&kp_th_press);
			kp_freq_qos_upd.addr = NULL;
			kp_freq_qos_app.addr = NULL;
			kp_dev_qos.addr = NULL;
			kp_cdev_upd.addr = NULL;
			kp_th_press.addr = NULL;
		}
	} else if (!enable && kprobes_active) {
		unregister_all_kprobes();
		kprobes_active = false;
	}
}
#else
#define BYPASS_SUPPORTED 0
static void enable_kprobes(bool enable)
{
	(void)enable;
	(void)builtin_hooks;
	kprobes_active = false;
}
#endif

static void apply_gpu_cfg(u32 max_hz, u32 uv_corner)
{
	unsigned long *rate_max;
	struct mutex *kgsl_mtx;
	int i, j;
	struct dev_pm_opp *opp;
	unsigned long check_hz;
	struct dev_pm_qos_request *kgsl_qos;
	u32 khz, min_khz, bounce_khz;

	if (!gfx_rcg || !kd || !kgsl_df)
		return;

	khz = max_hz / 1000U;
	min_khz = (u32)(orig_min_freq / 1000UL);
	if (!min_khz)
		min_khz = 320000U;
	bounce_khz = (khz > min_khz) ? min_khz : 465000U;
	kgsl_qos = (struct dev_pm_qos_request *)(kd + 0x8b8);

	WRITE_ONCE(in_apply_gpu_cfg, true);
	mutex_lock(&kgsl_df->lock);
	kgsl_df->scaling_min_freq = (unsigned long)bounce_khz * 1000UL;
	kgsl_df->scaling_max_freq = max((unsigned long)orig_pwr0_freq, (unsigned long)max_hz);
	mutex_unlock(&kgsl_df->lock);

	if (dev_pm_qos_request_active(&kgsl_df->user_min_freq_req))
		dev_pm_qos_update_request(&kgsl_df->user_min_freq_req, bounce_khz);
	if (dev_pm_qos_request_active(&kgsl_df->user_max_freq_req))
		dev_pm_qos_update_request(&kgsl_df->user_max_freq_req, bounce_khz);
	if (dev_pm_qos_request_active(kgsl_qos))
		dev_pm_qos_update_request(kgsl_qos, bounce_khz);

	mutex_lock(&kgsl_df->lock);
	update_devfreq(kgsl_df);
	mutex_unlock(&kgsl_df->lock);

	j = 0;
	for (i = 0; i < STOCK_NUM_FTBL && j < ARRAY_SIZE(oc_ftbl) - 2; i++) {
		if (stock_ftbl[i].freq < max_hz)
			oc_ftbl[j++] = stock_ftbl[i];
		else
			break;
	}
	oc_ftbl[j] = stock_ftbl[STOCK_NUM_FTBL - 1];
	oc_ftbl[j].freq = max_hz;
	oc_ftbl[j + 1].freq = 0;

	gfx_rcg->freq_tbl = oc_ftbl;

	rate_max = gfx_rcg->clkr.vdd_data.rate_max;
	for (i = 0; i < 10; i++)
		rate_max[i] = orig_rate_max[i];

	if (uv_corner <= 320) {
		rate_max[6] = 1260000000UL;
		rate_max[7] = 1260000000UL;
		rate_max[8] = 1260000000UL;
	} else if (uv_corner <= 384) {
		rate_max[7] = 1260000000UL;
		rate_max[8] = 1260000000UL;
	} else if (uv_corner <= 416) {
		rate_max[8] = 1260000000UL;
	}
	rate_max[9] = max(1260000000UL, (unsigned long)max_hz);

	check_hz = max_hz;
	opp = dev_pm_opp_find_freq_exact(kgsl_dev, check_hz, true);
	if (IS_ERR(opp)) {
		dev_pm_opp_add(kgsl_dev, check_hz, 0);
	} else {
		dev_pm_opp_put(opp);
	}

	kgsl_mtx = (struct mutex *)(kd + 0x9c0);
	mutex_lock(kgsl_mtx);
	*(u32 *)(kd + 0x580) = max_hz;
	if (max_hz > 1260000000U) {
		*(u32 *)(kd + 0x580 + 0x18) = 464;
		*(u32 *)(kd + 0x580 + 0x1c + 0x18) = uv_corner <= 384 ? 384 : orig_pwr1_vdd;
	} else if (uv_corner <= 320) {
		*(u32 *)(kd + 0x580 + 0x18) = 320;
		*(u32 *)(kd + 0x580 + 0x1c + 0x18) = 320;
	} else if (uv_corner <= 384) {
		*(u32 *)(kd + 0x580 + 0x18) = 384;
		*(u32 *)(kd + 0x580 + 0x1c + 0x18) = 384;
	} else {
		*(u32 *)(kd + 0x580 + 0x18) = uv_corner <= 416 ? 416 : 464;
		*(u32 *)(kd + 0x580 + 0x1c + 0x18) = orig_pwr1_vdd;
	}
	kgsl_df->profile->freq_table[0] = max_hz;
	if (READ_ONCE(gpu_perf_lock)) {
		*(u32 *)(kd + 0x75c) = 0;
		*(u32 *)(kd + 0x758) = 0;
	}
	WRITE_ONCE(active_max_hz, max_hz);
	WRITE_ONCE(active_uv_corner, uv_corner);
	mutex_unlock(kgsl_mtx);

	mutex_lock(&kgsl_df->lock);
	kgsl_df->scaling_max_freq = max_hz;
	kgsl_df->scaling_min_freq = READ_ONCE(gpu_perf_lock) ? max_hz : orig_min_freq;
	mutex_unlock(&kgsl_df->lock);

	if (dev_pm_qos_request_active(&kgsl_df->user_max_freq_req))
		dev_pm_qos_update_request(&kgsl_df->user_max_freq_req, khz);
	if (dev_pm_qos_request_active(kgsl_qos))
		dev_pm_qos_update_request(kgsl_qos, khz);
	if (dev_pm_qos_request_active(&kgsl_df->user_min_freq_req))
		dev_pm_qos_update_request(&kgsl_df->user_min_freq_req,
					  READ_ONCE(gpu_perf_lock) ? khz : min_khz);
	*(u32 *)(kd + 0x748) = 0;
	WRITE_ONCE(in_apply_gpu_cfg, false);

	mutex_lock(&kgsl_df->lock);
	update_devfreq(kgsl_df);
	mutex_unlock(&kgsl_df->lock);
}

static void apply_gpu_perf(bool lock)
{
	struct mutex *kgsl_mtx;
	u32 min_khz;

	WRITE_ONCE(gpu_perf_lock, lock);
	if (!kd || !kgsl_df)
		return;

	kgsl_mtx = (struct mutex *)(kd + 0x9c0);
	mutex_lock(kgsl_mtx);
	if (lock) {
		*(u32 *)(kd + 0x75c) = 0;
		*(u32 *)(kd + 0x758) = 0;
		*(u32 *)(kd + 0x748) = 0;
	} else {
		*(u32 *)(kd + 0x75c) = orig_min_pwr;
	}
	mutex_unlock(kgsl_mtx);

	mutex_lock(&kgsl_df->lock);
	kgsl_df->scaling_min_freq = lock ? READ_ONCE(active_max_hz) : orig_min_freq;
	mutex_unlock(&kgsl_df->lock);

	min_khz = (lock ? READ_ONCE(active_max_hz) : (u32)orig_min_freq) / 1000U;
	if (dev_pm_qos_request_active(&kgsl_df->user_min_freq_req))
		dev_pm_qos_update_request(&kgsl_df->user_min_freq_req, min_khz);

	mutex_lock(&kgsl_df->lock);
	update_devfreq(kgsl_df);
	mutex_unlock(&kgsl_df->lock);
}

static int tapas_tune_show(struct seq_file *m, void *v)
{
	struct clk *core_clk;
	void __iomem *gpucc;
	unsigned long *rate_max;
	struct cpufreq_policy *pol0, *pol4;
	struct clk_vdd_class *vc;
	int i, vdd_lvl, reg_uv = -1, cur_lvl = -1, corner_uv = -1;

	mutex_lock(&tune_lock);
	seq_printf(m, "tapas_tune: gpu_max=%u vdd_cx_target=%u thermal_bypass=%d bypass_supported=%d gpu_perf=%d kprobes=%d hits(upd=%d app=%d cdev=%d press=%d) cpu0_cap=%u cpu4_cap=%u\n",
		   active_max_hz, active_uv_corner, thermal_bypass_on, BYPASS_SUPPORTED, gpu_perf_lock, kprobes_active,
		   atomic_read(&hits_qos_upd), atomic_read(&hits_qos_app),
		   atomic_read(&hits_cdev), atomic_read(&hits_press),
		   READ_ONCE(user_cpu0_cap_khz), READ_ONCE(user_cpu4_cap_khz));

	core_clk = clk_get(kgsl_dev, "core_clk");
	if (!IS_ERR(core_clk)) {
		seq_printf(m, "  core_clk=%lu round(active_max)=%ld round(1350M)=%ld\n",
			   clk_get_rate(core_clk),
			   clk_round_rate(core_clk, active_max_hz),
			   clk_round_rate(core_clk, 1350000000UL));
		clk_put(core_clk);
	}

	if (gfx_rcg) {
		vc = gfx_rcg->clkr.vdd_data.vdd_class;
		rate_max = gfx_rcg->clkr.vdd_data.rate_max;
		vdd_lvl = gfx_rcg->clkr.vdd_data.vdd_level;
		if (vc) {
			cur_lvl = vc->cur_level;
			if (vc->vdd_uv && cur_lvl >= 0 && cur_lvl < vc->num_levels)
				corner_uv = vc->vdd_uv[cur_lvl];
			if (vc->regulator && vc->num_regulators > 0 && vc->regulator[0])
				reg_uv = regulator_get_voltage(vc->regulator[0]);
		}
		seq_puts(m, "  rate_max[6..9]:");
		for (i = 6; i < 10; i++)
			seq_printf(m, " [%d]=%lu", i, rate_max[i]);
		seq_printf(m, " | vdd_lvl=%d cur_lvl=%d uv=%d reg=%d\n",
			   vdd_lvl, cur_lvl, corner_uv, reg_uv);
	}

	if (kd) {
		u32 num_p = *(u32 *)(kd + 0x760);
		seq_printf(m, "  kgsl: active=%u therm=%u max_p=%u min_p=%u num=%u\n",
			   *(u32 *)(kd + 0x740), *(u32 *)(kd + 0x748),
			   *(u32 *)(kd + 0x758), *(u32 *)(kd + 0x75c), num_p);
		for (i = 0; i < 3 && i < num_p; i++) {
			u8 *p = kd + 0x580 + i * 0x1c;
			seq_printf(m, "  pwr[%d]: freq=%u vdd=%u bus=%u\n",
				   i, *(u32 *)p, *(u32 *)(p + 0x18), *(u32 *)(p + 0x04));
		}
		if (kgsl_df)
			seq_printf(m, "  devfreq: scaling_min=%lu scaling_max=%lu prev=%lu\n",
				   kgsl_df->scaling_min_freq, kgsl_df->scaling_max_freq,
				   kgsl_df->previous_freq);
	}

	gpucc = ioremap(0x5990000, 0x1100);
	if (gpucc) {
		seq_printf(m, "  gpu_cc_pll0: MODE=0x%x L=0x%x ALPHA=0x%x OPMODE=0x%x STATUS=0x%x CMD_RCGR=0x%x CFG=0x%x\n",
			   readl_relaxed(gpucc + 0x00),
			   readl_relaxed(gpucc + 0x04),
			   readl_relaxed(gpucc + 0x08),
			   readl_relaxed(gpucc + 0x2c),
			   readl_relaxed(gpucc + 0x38),
			   readl_relaxed(gpucc + 0x101c),
			   readl_relaxed(gpucc + 0x1020));
		iounmap(gpucc);
	}

	pol0 = cpufreq_cpu_get(0);
	if (pol0) {
		seq_printf(m, "  cpu0: cur=%u min=%u max=%u cpuinfo_max=%u\n",
			   pol0->cur, pol0->min, pol0->max, pol0->cpuinfo.max_freq);
		cpufreq_cpu_put(pol0);
	}
	pol4 = cpufreq_cpu_get(4);
	if (pol4) {
		seq_printf(m, "  cpu4: cur=%u min=%u max=%u cpuinfo_max=%u\n",
			   pol4->cur, pol4->min, pol4->max, pol4->cpuinfo.max_freq);
		cpufreq_cpu_put(pol4);
	}

	mutex_unlock(&tune_lock);
	return 0;
}

static ssize_t tapas_tune_write(struct file *file, const char __user *ubuf,
				size_t count, loff_t *ppos)
{
	char buf[64];
	size_t len = min(count, sizeof(buf) - 1);
	unsigned int val, c0, c4;

	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	mutex_lock(&tune_lock);
	if (sscanf(buf, "uv %u", &val) == 1) {
		apply_gpu_cfg(active_max_hz, val);
	} else if (sscanf(buf, "oc %u", &val) == 1) {
		if (val >= 320000000U && val <= 1800000000U)
			apply_gpu_cfg(val, active_uv_corner);
	} else if (sscanf(buf, "gpu_perf %u", &val) == 1) {
		apply_gpu_perf(val != 0);
	} else if (sscanf(buf, "cpu_cap %u %u", &c0, &c4) == 2) {
		WRITE_ONCE(user_cpu0_cap_khz, (c0 && c0 < cpu0_max_khz) ? c0 : 0);
		WRITE_ONCE(user_cpu4_cap_khz, (c4 && c4 < cpu4_max_khz) ? c4 : 0);
		if (cpu0_qos) {
			if (cpu0_user_max_req && freq_qos_request_active(cpu0_user_max_req))
				freq_qos_update_request(cpu0_user_max_req,
					user_cpu0_cap_khz ? (s32)user_cpu0_cap_khz : (s32)cpu0_max_khz);
			cpufreq_update_policy(0);
		}
		if (cpu4_qos) {
			if (cpu4_user_max_req && freq_qos_request_active(cpu4_user_max_req))
				freq_qos_update_request(cpu4_user_max_req,
					user_cpu4_cap_khz ? (s32)user_cpu4_cap_khz : (s32)cpu4_max_khz);
			cpufreq_update_policy(4);
		}
	} else if (sscanf(buf, "bypass %u", &val) == 1) {
#ifdef NO_THERMAL_BYPASS
		WRITE_ONCE(thermal_bypass_on, false);
		(void)val;
#else
		WRITE_ONCE(thermal_bypass_on, val != 0);
		if (val) {
			if (!kprobes_active)
				enable_kprobes(true);
			if (kd) {
				struct dev_pm_qos_request *kqos = (struct dev_pm_qos_request *)(kd + 0x8b8);
				*(u32 *)(kd + 0x748) = 0;
				if (dev_pm_qos_request_active(kqos))
					dev_pm_qos_update_request(kqos, active_max_hz / 1000U);
			}
			if (kgsl_df && dev_pm_qos_request_active(&kgsl_df->user_max_freq_req))
				dev_pm_qos_update_request(&kgsl_df->user_max_freq_req,
							  active_max_hz / 1000U);
			if (cpu0_qos)
				cpufreq_update_policy(0);
			if (cpu4_qos)
				cpufreq_update_policy(4);
		}
#endif
	}
	mutex_unlock(&tune_lock);
	return count;
}

static int tapas_tune_open(struct inode *inode, struct file *file)
{
	return single_open(file, tapas_tune_show, NULL);
}

static const struct proc_ops tapas_tune_fops = {
	.proc_open    = tapas_tune_open,
	.proc_read    = seq_read,
	.proc_write   = tapas_tune_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int __init tapas_tune_init(void)
{
	struct clk *core_clk;
	struct clk_hw *hw, *rcg_hw;
	struct cpufreq_policy *pol;
	unsigned long *rm;
	int i;

	bus_find_device(&platform_bus_type, NULL, &kgsl_dev, find_kgsl);
	if (!kgsl_dev)
		return -ENODEV;

	kd = dev_get_drvdata(kgsl_dev);
	if (!kd)
		return -ENODEV;

	kgsl_df = *(struct devfreq **)(kd + 0xb10);
	orig_pwr0_freq = *(u32 *)(kd + 0x580);
	orig_pwr0_vdd = *(u32 *)(kd + 0x580 + 0x18);
	orig_pwr1_vdd = *(u32 *)(kd + 0x580 + 0x1c + 0x18);
	orig_min_pwr = *(u32 *)(kd + 0x75c);
	if (kgsl_df && kgsl_df->scaling_min_freq)
		orig_min_freq = kgsl_df->scaling_min_freq;

	if (kgsl_dev->power.qos)
		gpu_qos = &kgsl_dev->power.qos->freq;
	else if (kgsl_df && dev_pm_qos_request_active(&kgsl_df->user_max_freq_req))
		gpu_qos = kgsl_df->user_max_freq_req.data.freq.qos;

	pol = cpufreq_cpu_get(0);
	if (pol) {
		cpu0_qos = &pol->constraints;
		cpu0_max_khz = pol->cpuinfo.max_freq;
		cpu0_user_max_req = pol->max_freq_req;
		cpufreq_cpu_put(pol);
	}
	pol = cpufreq_cpu_get(4);
	if (pol) {
		cpu4_qos = &pol->constraints;
		cpu4_max_khz = pol->cpuinfo.max_freq;
		cpu4_user_max_req = pol->max_freq_req;
		cpufreq_cpu_put(pol);
	}

	core_clk = clk_get(kgsl_dev, "core_clk");
	if (IS_ERR(core_clk)) {
		put_device(kgsl_dev);
		return PTR_ERR(core_clk);
	}
	hw = __clk_get_hw(core_clk);
	rcg_hw = clk_hw_get_parent(hw);
	gfx_rcg = container_of(rcg_hw, struct clk_rcg2, clkr.hw);
	orig_ftbl = gfx_rcg->freq_tbl;
	rm = gfx_rcg->clkr.vdd_data.rate_max;
	for (i = 0; i < 10; i++)
		orig_rate_max[i] = rm[i];
	clk_put(core_clk);

	proc_create("tapas_tune", 0644, NULL, &tapas_tune_fops);

	{
		struct kernfs_node *kn;
		if (kernel_kobj && kernel_kobj->sd) {
			kn = sysfs_get_dirent(kernel_kobj->sd, "tapas_oc");
			if (kn) {
				sysfs_put(kn);
				builtin_hooks = true;
			}
		}
	}

	mutex_lock(&tune_lock);
#ifndef NO_THERMAL_BYPASS
	if (init_bypass) {
		WRITE_ONCE(thermal_bypass_on, true);
		enable_kprobes(true);
	}
#else
	WRITE_ONCE(thermal_bypass_on, false);
#endif
	if (init_gpu_max >= 320000000U && init_gpu_max <= 1800000000U &&
	    (init_gpu_max != 1260000000U || init_uv != 464U)) {
		apply_gpu_cfg(init_gpu_max, init_uv);
	}
	if (init_gpu_perf)
		apply_gpu_perf(true);
	mutex_unlock(&tune_lock);
	return 0;
}

static void __exit tapas_tune_exit(void)
{
	struct mutex *kgsl_mtx;
	unsigned long *rm;
	int i;

	remove_proc_entry("tapas_tune", NULL);
	mutex_lock(&tune_lock);
	WRITE_ONCE(thermal_bypass_on, false);
	WRITE_ONCE(gpu_perf_lock, false);
	WRITE_ONCE(user_cpu0_cap_khz, 0);
	WRITE_ONCE(user_cpu4_cap_khz, 0);
	if (cpu0_user_max_req && freq_qos_request_active(cpu0_user_max_req))
		freq_qos_update_request(cpu0_user_max_req, (s32)cpu0_max_khz);
	if (cpu4_user_max_req && freq_qos_request_active(cpu4_user_max_req))
		freq_qos_update_request(cpu4_user_max_req, (s32)cpu4_max_khz);
	enable_kprobes(false);

	if (gfx_rcg && kd && kgsl_df) {
		gfx_rcg->freq_tbl = orig_ftbl;
		rm = gfx_rcg->clkr.vdd_data.rate_max;
		for (i = 0; i < 10; i++)
			rm[i] = orig_rate_max[i];

		kgsl_mtx = (struct mutex *)(kd + 0x9c0);
		mutex_lock(kgsl_mtx);
		*(u32 *)(kd + 0x580) = orig_pwr0_freq;
		*(u32 *)(kd + 0x580 + 0x18) = orig_pwr0_vdd;
		*(u32 *)(kd + 0x580 + 0x1c + 0x18) = orig_pwr1_vdd;
		*(u32 *)(kd + 0x75c) = orig_min_pwr;
		kgsl_df->profile->freq_table[0] = orig_pwr0_freq;
		mutex_unlock(kgsl_mtx);

		mutex_lock(&kgsl_df->lock);
		kgsl_df->scaling_min_freq = orig_min_freq;
		mutex_unlock(&kgsl_df->lock);

		if (dev_pm_qos_request_active(&kgsl_df->user_min_freq_req))
			dev_pm_qos_update_request(&kgsl_df->user_min_freq_req,
						  orig_min_freq / 1000U);

		if (dev_pm_qos_request_active((struct dev_pm_qos_request *)(kd + 0x8b8)))
			dev_pm_qos_update_request((struct dev_pm_qos_request *)(kd + 0x8b8),
						  orig_pwr0_freq / 1000U);
		if (dev_pm_qos_request_active(&kgsl_df->user_max_freq_req))
			dev_pm_qos_update_request(&kgsl_df->user_max_freq_req,
						  orig_pwr0_freq / 1000U);

		mutex_lock(&kgsl_df->lock);
		update_devfreq(kgsl_df);
		mutex_unlock(&kgsl_df->lock);
	}
	if (kgsl_dev)
		put_device(kgsl_dev);
	mutex_unlock(&tune_lock);
}

module_init(tapas_tune_init);
module_exit(tapas_tune_exit);
MODULE_LICENSE("GPL v2");
