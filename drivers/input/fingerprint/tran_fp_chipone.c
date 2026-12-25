// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 snap24 <snap24@users.noreply.github.com>
 *
 * Reverse-engineered Chipone fingerprint wrapper driver (tran_fp / fpsensor)
 * for interoperability on Infinix X6815D (MT6877, ICNF7319).
 *
 * Implements only the kernel-side hardware wrapper (regulator, pinctrl, GPIOs,
 * SPI clock toggle, IRQ/poll/wakeup signaling, sysfs, proc, and /dev/fpsensor
 * miscdevice with the FPSENSOR_IOC_* ioctl contract).
 * Fingerprint matching runs inside Trustonic TEE + vendor HAL.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/gpio.h>
#include <linux/of.h>
#include <linux/of_gpio.h>
#include <linux/of_irq.h>
#include <linux/pinctrl/consumer.h>
#include <linux/regulator/consumer.h>
#include <linux/spi/spi.h>
#include <linux/fb.h>
#include <linux/notifier.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/pm_wakeup.h>
#include <linux/delay.h>
#include <linux/compat.h>

extern void mt_spi_enable_master_clk(struct spi_device *spidev);
extern void mt_spi_disable_master_clk(struct spi_device *spidev);

#define TRAN_FP_NAME		"tran_fp"
#define FPSENSOR_DEV_NAME	"fpsensor"
#define FPSENSOR_VENDOR_NAME	"chipone_tee"
#define FPSENSOR_DEFAULT_IC	"ICNF7319AL"
#define FPSENSOR_SPI_MAX_SPEED	4000000U
#define FPSENSOR_WS_TIMEOUT_MS	250

/* Chipone fpsensor ioctl ABI (magic 0xf0, _IOWR(0xf0, nr, u32)) */
#define FPSENSOR_IOC_MAGIC		0xf0
#define FPSENSOR_IOC_INIT		_IOWR(FPSENSOR_IOC_MAGIC, 0, u32)
#define FPSENSOR_IOC_EXIT		_IOWR(FPSENSOR_IOC_MAGIC, 1, u32)
#define FPSENSOR_IOC_RESET		_IOWR(FPSENSOR_IOC_MAGIC, 2, u32)
#define FPSENSOR_IOC_ENABLE_IRQ		_IOWR(FPSENSOR_IOC_MAGIC, 3, u32)
#define FPSENSOR_IOC_DISABLE_IRQ	_IOWR(FPSENSOR_IOC_MAGIC, 4, u32)
#define FPSENSOR_IOC_GET_INT_VAL	_IOWR(FPSENSOR_IOC_MAGIC, 5, u32)
#define FPSENSOR_IOC_DISABLE_SPI_CLK	_IOWR(FPSENSOR_IOC_MAGIC, 6, u32)
#define FPSENSOR_IOC_ENABLE_SPI_CLK	_IOWR(FPSENSOR_IOC_MAGIC, 7, u32)
#define FPSENSOR_IOC_ENABLE_POWER	_IOWR(FPSENSOR_IOC_MAGIC, 8, u32)
#define FPSENSOR_IOC_DISABLE_POWER	_IOWR(FPSENSOR_IOC_MAGIC, 9, u32)
#define FPSENSOR_IOC_REMOVE		_IOWR(FPSENSOR_IOC_MAGIC, 12, u32)
#define FPSENSOR_IOC_CANCEL_WAIT	_IOWR(FPSENSOR_IOC_MAGIC, 13, u32)
#define FPSENSOR_IOC_GET_FP_STATUS	_IOWR(FPSENSOR_IOC_MAGIC, 19, u32)
#define FPSENSOR_IOC_ENABLE_REPORT_BLANKON \
					_IOWR(FPSENSOR_IOC_MAGIC, 21, u32)
#define FPSENSOR_IOC_NOOP_22		_IOWR(FPSENSOR_IOC_MAGIC, 22, u32)

struct tran_fp_data {
	struct spi_device *spi;
	struct device_node *of_node;

	/* Regulator (strictly bounded by DTB min/max microvolt) */
	struct regulator *vdd;
	u32 vdd_min_uv;
	u32 vdd_max_uv;
	bool vdd_always_on;
	bool vdd_inited;
	bool power_on;

	/* Pinctrl */
	struct pinctrl *pinctrl;
	struct pinctrl_state *pin_irq;
	struct pinctrl_state *pin_rst_high;
	struct pinctrl_state *pin_rst_low;
	struct pinctrl_state *pin_spi_default;
	struct pinctrl_state *pin_spi_gpio;

	/* GPIOs & IRQ */
	int reset_gpio;
	int irq_gpio;
	int irq;
	bool irq_enabled;
	bool irq_requested;
	int irq_flag;		/* 0=none, 1=irq, 2=blankon */
	int cancel_wait;
	int report_blankon;
	u8 fp_status;		/* 1=screen on, 0=screen off */

	/* Clocks */
	bool clk_enabled;

	/* Sync */
	struct mutex buf_lock;
	struct mutex sysfs_lock;
	int users;
	wait_queue_head_t wq_irq_return;
	struct fasync_struct *async_queue;
	struct wakeup_source *ws_irq;

	/* Display notifier */
	struct notifier_block fb_notifier;
	bool fb_registered;

	/* Miscdev, sysfs, proc */
	struct miscdevice miscdev;
	struct kobject *kobj;
	struct proc_dir_entry *proc_entry;
	char vendor_name[32];
	char ic_name[32];
};

static struct tran_fp_data *g_fp;
static DEFINE_MUTEX(g_fp_list_lock);

/* ---------- Regulator / power helpers ---------- */

static int tran_fp_power_init(struct tran_fp_data *fp, bool enable)
{
	struct device_node *reg_np;
	int ret = 0;

	if (!fp || !fp->spi)
		return -EINVAL;

	if (enable) {
		if (fp->vdd_inited)
			return 0;

		fp->vdd = regulator_get(&fp->spi->dev, "vmch");
		if (IS_ERR_OR_NULL(fp->vdd)) {
			ret = fp->vdd ? PTR_ERR(fp->vdd) : -ENODEV;
			pr_err("tran_fp: regulator_get(vmch) failed: %d\n", ret);
			fp->vdd = NULL;
			return ret;
		}

		fp->vdd_min_uv = 0;
		fp->vdd_max_uv = 0;
		fp->vdd_always_on = false;

		reg_np = of_parse_phandle(fp->spi->dev.of_node, "vmch-supply", 0);
		if (reg_np) {
			of_property_read_u32(reg_np, "regulator-min-microvolt",
					     &fp->vdd_min_uv);
			of_property_read_u32(reg_np, "regulator-max-microvolt",
					     &fp->vdd_max_uv);
			fp->vdd_always_on = of_property_read_bool(reg_np,
								  "regulator-always-on");
			of_node_put(reg_np);
		}

		pr_info("tran_fp: vmch DTB bounds [%u, %u] uV always_on=%d\n",
			fp->vdd_min_uv, fp->vdd_max_uv, fp->vdd_always_on);

		/*
		 * Match orig_Image behavior strictly within DTB bounds:
		 * set regulator voltage to DTB regulator-max-microvolt (3.3V
		 * on X6815D's dedicated VFP LDO) only when programmable and
		 * valid DTB bounds are present.
		 */
		if (regulator_count_voltages(fp->vdd) > 0 &&
		    fp->vdd_min_uv > 0 && fp->vdd_max_uv >= fp->vdd_min_uv) {
			ret = regulator_set_voltage(fp->vdd,
						    fp->vdd_max_uv,
						    fp->vdd_max_uv);
			if (ret)
				pr_warn("tran_fp: set_voltage(%u) failed: %d\n",
					fp->vdd_max_uv, ret);
		}

		pr_info("tran_fp: vmch current voltage=%d uV\n",
			regulator_get_voltage(fp->vdd));
		fp->vdd_inited = true;
		return 0;
	}

	if (!fp->vdd_inited)
		return 0;

	if (fp->vdd) {
		if (fp->power_on) {
			regulator_disable(fp->vdd);
			fp->power_on = false;
		}
		regulator_put(fp->vdd);
		fp->vdd = NULL;
	}
	fp->vdd_inited = false;
	return 0;
}

static int tran_fp_power_onoff(struct tran_fp_data *fp, bool on)
{
	int ret = 0;

	if (!fp || !fp->vdd_inited || !fp->vdd)
		return 0;

	if (on && !fp->power_on) {
		ret = regulator_enable(fp->vdd);
		if (ret)
			pr_err("tran_fp: regulator_enable failed: %d\n", ret);
		else
			fp->power_on = true;
	} else if (!on && fp->power_on) {
		ret = regulator_disable(fp->vdd);
		if (ret)
			pr_err("tran_fp: regulator_disable failed: %d\n", ret);
		else
			fp->power_on = false;
	}

	return ret;
}

/* ---------- Clock & reset helpers ---------- */

static void tran_fp_open_clock(struct tran_fp_data *fp)
{
	if (!fp || !fp->spi || fp->clk_enabled)
		return;

	mt_spi_enable_master_clk(fp->spi);
	fp->clk_enabled = true;
}

static void tran_fp_close_clock(struct tran_fp_data *fp)
{
	if (!fp || !fp->spi || !fp->clk_enabled)
		return;

	mt_spi_disable_master_clk(fp->spi);
	fp->clk_enabled = false;
}

static void tran_fp_select_reset(struct tran_fp_data *fp, bool high)
{
	struct pinctrl_state *st;

	if (!fp || !fp->pinctrl)
		return;

	st = high ? fp->pin_rst_high : fp->pin_rst_low;
	if (!IS_ERR_OR_NULL(st))
		pinctrl_select_state(fp->pinctrl, st);
}

static int tran_fp_reset_sensor(struct tran_fp_data *fp, u32 low_us, u32 high_us)
{
	if (!fp)
		return -EINVAL;

	tran_fp_select_reset(fp, false);
	if (low_us)
		udelay(low_us);

	tran_fp_select_reset(fp, true);
	if (high_us)
		udelay(high_us);

	return 0;
}

/* ---------- IRQ helpers ---------- */

static void tran_fp_enable_irq(struct tran_fp_data *fp)
{
	if (!fp || !fp->irq_requested || fp->irq <= 0)
		return;

	WRITE_ONCE(fp->irq_flag, 0);
	/*
	 * Clear any stale cancel_wait left over from back-to-back
	 * FPSENSOR_IOC_CANCEL_WAIT calls before a new wait (e.g. enroll)
	 * starts, so the upcoming poll() does not abort immediately with
	 * POLLERR.
	 */
	WRITE_ONCE(fp->cancel_wait, 0);
	smp_wmb();
	if (!fp->irq_enabled) {
		enable_irq(fp->irq);
		fp->irq_enabled = true;
	}
}

static void tran_fp_disable_irq(struct tran_fp_data *fp)
{
	if (!fp || !fp->irq_requested || fp->irq <= 0)
		return;

	if (fp->irq_enabled) {
		disable_irq_nosync(fp->irq);
		fp->irq_enabled = false;
	}
	fp->irq_flag = 0;
}

static irqreturn_t fpsensor_irq(int irq, void *dev_id)
{
	struct tran_fp_data *fp = dev_id;

	if (!fp)
		return IRQ_HANDLED;

	smp_rmb();
	if (fp->ws_irq)
		__pm_wakeup_event(fp->ws_irq, FPSENSOR_WS_TIMEOUT_MS);

	WRITE_ONCE(fp->irq_flag, 1);
	smp_wmb();
	wake_up_interruptible(&fp->wq_irq_return);
	return IRQ_HANDLED;
}

/* ---------- Display notifier ---------- */

static int cf_fb_notifier_callback(struct notifier_block *nb,
				   unsigned long event, void *data)
{
	struct tran_fp_data *fp = container_of(nb, struct tran_fp_data, fb_notifier);
	struct fb_event *evdata = data;
	int blank;

	if (event != FB_EVENT_BLANK || !evdata || !evdata->data)
		return 0;

	blank = *(int *)evdata->data;
	if (blank == FB_BLANK_UNBLANK) {
		WRITE_ONCE(fp->fp_status, 1);
		if (READ_ONCE(fp->report_blankon)) {
			WRITE_ONCE(fp->irq_flag, 2);
			smp_wmb();
			wake_up_interruptible(&fp->wq_irq_return);
		}
	} else if (blank == FB_BLANK_POWERDOWN) {
		WRITE_ONCE(fp->fp_status, 0);
	}

	return 0;
}

/* ---------- Chipone SPI probe ---------- */

static int cf_spi_xfer_one(struct spi_device *spi, const u8 *tx, u8 *rx, size_t len)
{
	struct spi_transfer xfer = {
		.tx_buf = tx,
		.rx_buf = rx,
		.len = len,
		.bits_per_word = 8,
		.speed_hz = FPSENSOR_SPI_MAX_SPEED,
	};
	struct spi_message msg;

	spi_message_init(&msg);
	spi_message_add_tail(&xfer, &msg);
	return spi_sync(spi, &msg);
}

static int cf_read_chip_id(struct tran_fp_data *fp, u8 *id_hi, u8 *id_lo)
{
	static const u8 cmd1[6] = { 0x08, 0x55, 0x00, 0x00, 0x00, 0x00 };
	u8 *tx1, *tx2, *rx;
	int tries, ret = -ENODEV;

	tx1 = kmemdup(cmd1, sizeof(cmd1), GFP_KERNEL);
	tx2 = kzalloc(7, GFP_KERNEL);
	rx = kzalloc(16, GFP_KERNEL);
	if (!tx1 || !tx2 || !rx) {
		ret = -ENOMEM;
		goto out;
	}

	tran_fp_reset_sensor(fp, 2000, 5000);

	for (tries = 4; tries >= 0; tries--) {
		memset(rx, 0, 16);
		ret = cf_spi_xfer_one(fp->spi, tx1, rx, sizeof(cmd1));
		if (ret) {
			pr_err("tran_fp: chipone tx1 failed: %d\n", ret);
			continue;
		}

		memset(rx, 0, 16);
		ret = cf_spi_xfer_one(fp->spi, tx2, rx, 7);
		if (ret) {
			pr_err("tran_fp: chipone tx2 failed: %d\n", ret);
			continue;
		}

		pr_info("tran_fp: chipone chip_id=ICNT%02x%02x try=%d\n",
			rx[1], rx[2], tries);

		if (rx[1] >= 0x71 && rx[1] <= 0x73) {
			*id_hi = rx[1];
			*id_lo = rx[2];
			ret = 0;
			goto out;
		}
	}

	ret = -ENODEV;
out:
	kfree(rx);
	kfree(tx2);
	kfree(tx1);
	return ret;
}

/* ---------- /proc/fpsensor ---------- */

static int fpsensordevinfo_proc_show(struct seq_file *m, void *v)
{
	if (g_fp)
		seq_printf(m, "%s\n", g_fp->ic_name);
	return 0;
}

static int fpsensordevinfo_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, fpsensordevinfo_proc_show, NULL);
}

static const struct file_operations cf_proc_fops = {
	.owner   = THIS_MODULE,
	.open    = fpsensordevinfo_proc_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* ---------- sysfs /sys/kernel/tran_fp/{vendor_name,ic_name} ---------- */

static ssize_t vendor_name_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	ssize_t ret;

	if (!g_fp)
		return -ENODEV;

	mutex_lock(&g_fp->sysfs_lock);
	ret = scnprintf(buf, PAGE_SIZE, "%s\n", g_fp->vendor_name);
	mutex_unlock(&g_fp->sysfs_lock);
	return ret;
}

static ssize_t ic_name_show(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	ssize_t ret;

	if (!g_fp)
		return -ENODEV;

	mutex_lock(&g_fp->sysfs_lock);
	ret = scnprintf(buf, PAGE_SIZE, "%s\n", g_fp->ic_name);
	mutex_unlock(&g_fp->sysfs_lock);
	return ret;
}

static struct kobj_attribute vendor_name_attr = __ATTR_RO(vendor_name);
static struct kobj_attribute ic_name_attr = __ATTR_RO(ic_name);

static struct attribute *tran_fp_attrs[] = {
	&vendor_name_attr.attr,
	&ic_name_attr.attr,
	NULL,
};

static const struct attribute_group tran_fp_attribute_group = {
	.attrs = tran_fp_attrs,
};

/* ---------- file_operations ---------- */

static int tran_fp_open(struct inode *inode, struct file *filp)
{
	struct tran_fp_data *fp;

	mutex_lock(&g_fp_list_lock);
	fp = g_fp;
	if (!fp) {
		mutex_unlock(&g_fp_list_lock);
		return -ENODEV;
	}

	fp->users++;
	filp->private_data = fp;
	nonseekable_open(inode, filp);
	mutex_unlock(&g_fp_list_lock);
	pr_info("tran_fp: /dev/%s opened (users=%d)\n", FPSENSOR_DEV_NAME, fp->users);
	return 0;
}

static int tran_fp_release(struct inode *inode, struct file *filp)
{
	struct tran_fp_data *fp = filp->private_data;

	if (!fp)
		return 0;

	fasync_helper(-1, filp, 0, &fp->async_queue);

	mutex_lock(&g_fp_list_lock);
	mutex_lock(&fp->buf_lock);
	filp->private_data = NULL;
	if (fp->users > 0)
		fp->users--;
	if (fp->users == 0) {
		tran_fp_disable_irq(fp);
		tran_fp_close_clock(fp);
		fp->report_blankon = 0;
		fp->cancel_wait = 0;
	}
	mutex_unlock(&fp->buf_lock);
	mutex_unlock(&g_fp_list_lock);
	return 0;
}

static __poll_t tran_fp_poll(struct file *filp, poll_table *wait)
{
	struct tran_fp_data *fp = filp->private_data;

	if (!fp)
		return 0;

	poll_wait(filp, &fp->wq_irq_return, wait);

	if (READ_ONCE(fp->cancel_wait) == 1) {
		WRITE_ONCE(fp->cancel_wait, 0);
		return POLLERR;
	}

	if (READ_ONCE(fp->irq_flag) == 2)
		return POLLIN | POLLHUP;

	if (READ_ONCE(fp->irq_flag) != 0)
		return POLLIN | POLLRDNORM;

	return 0;
}

static int tran_fp_fasync(int fd, struct file *filp, int mode)
{
	struct tran_fp_data *fp = filp->private_data;

	if (!fp)
		return -ENODEV;

	return fasync_helper(fd, filp, mode, &fp->async_queue);
}

static long tran_fp_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct tran_fp_data *fp = filp->private_data;
	void __user *argp = (void __user *)arg;
	long ret = 0;
	u32 val = 0;

	if (!fp)
		return -ENODEV;

	mutex_lock(&fp->buf_lock);

	switch (cmd) {
	case FPSENSOR_IOC_INIT:
		pr_info("tran_fp: FPSENSOR_IOC_INIT\n");
		if (!fp->power_on) {
			tran_fp_power_init(fp, true);
			tran_fp_power_onoff(fp, true);
		}
		if (!fp->irq_requested && fp->irq > 0) {
			ret = request_threaded_irq(fp->irq, fpsensor_irq, NULL,
						   IRQF_TRIGGER_RISING | IRQF_ONESHOT,
						   "fpsensor", fp);
			if (ret < 0) {
				pr_err("tran_fp: request_threaded_irq(%d) failed: %ld\n",
				       fp->irq, ret);
				break;
			}
			fp->irq_requested = true;
			fp->irq_enabled = true;
			ret = enable_irq_wake(fp->irq);
			if (ret < 0) {
				pr_warn("tran_fp: enable_irq_wake(%d) failed: %ld\n",
					fp->irq, ret);
				ret = 0;
			}
			tran_fp_disable_irq(fp);
		}
		/* Every successful INIT ensures the SPI clock is enabled,
		 * including after a HAL restart where irq_requested stays true
		 * and release() closed the clock.
		 */
		tran_fp_open_clock(fp);
		if (argp) {
			u8 ver = 0;

			if (copy_to_user(argp, &ver, 1))
				ret = -EFAULT;
		}
		break;

	case FPSENSOR_IOC_EXIT:
		pr_info("tran_fp: FPSENSOR_IOC_EXIT\n");
		tran_fp_disable_irq(fp);
		tran_fp_close_clock(fp);
		if (fp->irq_requested && fp->irq > 0) {
			disable_irq_wake(fp->irq);
			free_irq(fp->irq, fp);
			fp->irq_requested = false;
		}
		break;

	case FPSENSOR_IOC_RESET:
		if (!fp->power_on) {
			tran_fp_power_init(fp, true);
			tran_fp_power_onoff(fp, true);
		}
		tran_fp_reset_sensor(fp, 1000, 2000);
		break;

	case FPSENSOR_IOC_ENABLE_IRQ:
		tran_fp_enable_irq(fp);
		break;

	case FPSENSOR_IOC_DISABLE_IRQ:
		tran_fp_disable_irq(fp);
		break;

	case FPSENSOR_IOC_GET_INT_VAL:
		val = gpio_is_valid(fp->irq_gpio) ? !!gpio_get_value(fp->irq_gpio) : 0;
		if (argp && copy_to_user(argp, &val, sizeof(val)))
			ret = -EFAULT;
		break;

	case FPSENSOR_IOC_ENABLE_SPI_CLK:
		tran_fp_open_clock(fp);
		break;

	case FPSENSOR_IOC_DISABLE_SPI_CLK:
		tran_fp_close_clock(fp);
		break;

	case FPSENSOR_IOC_ENABLE_POWER:
		/* Match orig_Image: VFP stays enabled from probe; no-op */
		pr_info("tran_fp: FPSENSOR_IOC_ENABLE_POWER (noop)\n");
		break;

	case FPSENSOR_IOC_DISABLE_POWER:
		/* Match orig_Image: never power down VFP from ioctl; no-op */
		pr_info("tran_fp: FPSENSOR_IOC_DISABLE_POWER (noop)\n");
		break;

	case FPSENSOR_IOC_REMOVE:
		pr_info("tran_fp: FPSENSOR_IOC_REMOVE\n");
		if (fp->irq_requested && fp->irq > 0) {
			tran_fp_disable_irq(fp);
			disable_irq_wake(fp->irq);
			free_irq(fp->irq, fp);
			fp->irq_requested = false;
		}
		break;

	case FPSENSOR_IOC_CANCEL_WAIT:
		fp->cancel_wait = 1;
		wake_up_interruptible(&fp->wq_irq_return);
		break;

	case FPSENSOR_IOC_GET_FP_STATUS:
		val = fp->fp_status;
		if (argp && copy_to_user(argp, &val, sizeof(val)))
			ret = -EFAULT;
		break;

	case FPSENSOR_IOC_ENABLE_REPORT_BLANKON:
		if (argp && copy_from_user(&val, argp, sizeof(val))) {
			ret = -EFAULT;
			break;
		}
		WRITE_ONCE(fp->report_blankon, (int)val);
		pr_info("tran_fp: report_blankon=%d\n", (int)val);
		break;

	case FPSENSOR_IOC_NOOP_22:
		break;

	default:
		pr_warn("tran_fp: unsupported ioctl 0x%08x (type=%c nr=0x%x)\n",
			cmd, _IOC_TYPE(cmd), _IOC_NR(cmd));
		ret = 0;
		break;
	}

	mutex_unlock(&fp->buf_lock);
	return ret;
}

#ifdef CONFIG_COMPAT
static long tran_fp_compat_ioctl(struct file *filp, unsigned int cmd,
				 unsigned long arg)
{
	return tran_fp_ioctl(filp, cmd, (unsigned long)compat_ptr(arg));
}
#endif

static const struct file_operations tran_fp_fops = {
	.owner          = THIS_MODULE,
	.open           = tran_fp_open,
	.release        = tran_fp_release,
	.poll           = tran_fp_poll,
	.fasync         = tran_fp_fasync,
	.unlocked_ioctl = tran_fp_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl   = tran_fp_compat_ioctl,
#endif
};

/* ---------- DT parsing ---------- */

static int tran_fp_parse_dts(struct tran_fp_data *fp)
{
	struct device *dev = &fp->spi->dev;
	struct device_node *np = dev->of_node;

	if (!np) {
		np = of_find_compatible_node(NULL, NULL, TRAN_FP_NAME);
		if (!np)
			return -ENODEV;
	}
	fp->of_node = np;

	fp->pinctrl = devm_pinctrl_get(dev);
	if (IS_ERR_OR_NULL(fp->pinctrl)) {
		int err = fp->pinctrl ? PTR_ERR(fp->pinctrl) : -ENODEV;

		pr_err("tran_fp: devm_pinctrl_get failed: %d\n", err);
		fp->pinctrl = NULL;
		return (err == -EPROBE_DEFER) ? -EPROBE_DEFER : -ENODEV;
	}

	fp->pin_rst_high = pinctrl_lookup_state(fp->pinctrl, "tran_fp_reset_high");
	fp->pin_rst_low = pinctrl_lookup_state(fp->pinctrl, "tran_fp_reset_low");
	fp->pin_irq = pinctrl_lookup_state(fp->pinctrl, "tran_fp_pin_irq");
	fp->pin_spi_default = pinctrl_lookup_state(fp->pinctrl, "tran_fp_spi_default");
	fp->pin_spi_gpio = pinctrl_lookup_state(fp->pinctrl, "tran_fp_spi_gpio");

	if (!IS_ERR_OR_NULL(fp->pin_spi_default))
		pinctrl_select_state(fp->pinctrl, fp->pin_spi_default);
	if (!IS_ERR_OR_NULL(fp->pin_irq))
		pinctrl_select_state(fp->pinctrl, fp->pin_irq);

	fp->reset_gpio = of_get_named_gpio(np, "reset-gpio-std", 0);
	fp->irq_gpio = of_get_named_gpio(np, "irq-gpio-std", 0);
	fp->irq = irq_of_parse_and_map(np, 0);
	if (fp->irq <= 0 && gpio_is_valid(fp->irq_gpio))
		fp->irq = gpio_to_irq(fp->irq_gpio);

	pr_info("tran_fp: DTS rst_gpio=%d irq_gpio=%d irq=%d\n",
		fp->reset_gpio, fp->irq_gpio, fp->irq);
	return 0;
}

/* ---------- SPI probe / remove / PM ---------- */

static int tran_fp_probe(struct spi_device *spi)
{
	struct tran_fp_data *fp;
	u8 id_hi = 0, id_lo = 0;
	int ret;

	pr_info("tran_fp: probe start (chipone fpsensor)\n");

	fp = kzalloc(sizeof(*fp), GFP_KERNEL);
	if (!fp)
		return -ENOMEM;

	fp->spi = spi;
	fp->fp_status = 1;
	spi_set_drvdata(spi, fp);

	mutex_init(&fp->buf_lock);
	mutex_init(&fp->sysfs_lock);
	init_waitqueue_head(&fp->wq_irq_return);

	strlcpy(fp->vendor_name, FPSENSOR_VENDOR_NAME, sizeof(fp->vendor_name));
	strlcpy(fp->ic_name, FPSENSOR_DEFAULT_IC, sizeof(fp->ic_name));

	spi->mode = SPI_MODE_0;
	spi->bits_per_word = 8;
	spi->max_speed_hz = FPSENSOR_SPI_MAX_SPEED;

	ret = tran_fp_parse_dts(fp);
	if (ret)
		goto err_free;

	ret = tran_fp_power_init(fp, true);
	if (ret == -EPROBE_DEFER)
		goto err_free;
	if (ret)
		pr_warn("tran_fp: power_init warning: %d\n", ret);

	ret = tran_fp_power_onoff(fp, true);
	if (ret)
		pr_warn("tran_fp: power_on warning: %d\n", ret);

	tran_fp_open_clock(fp);

	ret = spi_setup(spi);
	if (ret)
		pr_warn("tran_fp: spi_setup warning: %d\n", ret);

	if (cf_read_chip_id(fp, &id_hi, &id_lo) == 0) {
		if (id_hi == 0x73 && id_lo == 0x12)
			strlcpy(fp->ic_name, "ICNF7312BL", sizeof(fp->ic_name));
		else if (id_hi == 0x73 && id_lo == 0x32)
			strlcpy(fp->ic_name, "ICNF7332AL", sizeof(fp->ic_name));
		else
			strlcpy(fp->ic_name, "ICNF7319AL", sizeof(fp->ic_name));
		pr_info("tran_fp: detected chipone %s (0x%02x 0x%02x)\n",
			fp->ic_name, id_hi, id_lo);
	} else {
		pr_warn("tran_fp: chipone chip_id read did not match; registering /dev/%s for TEE\n",
			FPSENSOR_DEV_NAME);
	}

	tran_fp_close_clock(fp);

	device_init_wakeup(&spi->dev, 1);
	fp->ws_irq = wakeup_source_register(NULL, "tran_wakelock");

	fp->kobj = kobject_create_and_add("tran_fp", kernel_kobj);
	if (fp->kobj) {
		ret = sysfs_create_group(fp->kobj, &tran_fp_attribute_group);
		if (ret)
			pr_warn("tran_fp: sysfs_create_group failed: %d\n", ret);
	}

	fp->proc_entry = proc_create("fpsensor", 0444, NULL, &cf_proc_fops);
	if (!fp->proc_entry)
		pr_warn("tran_fp: failed to create /proc/fpsensor\n");

	fp->miscdev.minor = MISC_DYNAMIC_MINOR;
	fp->miscdev.name = FPSENSOR_DEV_NAME;
	fp->miscdev.fops = &tran_fp_fops;
	fp->miscdev.mode = 0664;
	g_fp = fp;
	ret = misc_register(&fp->miscdev);
	if (ret) {
		g_fp = NULL;
		pr_err("tran_fp: misc_register(%s) failed: %d\n",
		       FPSENSOR_DEV_NAME, ret);
		goto err_sysfs;
	}

	fp->fb_notifier.notifier_call = cf_fb_notifier_callback;
	ret = fb_register_client(&fp->fb_notifier);
	if (ret)
		pr_warn("tran_fp: fb_register_client warning: %d\n", ret);
	else
		fp->fb_registered = true;

	pr_info("tran_fp: registered /dev/%s (ic=%s, vendor=%s)\n",
		FPSENSOR_DEV_NAME, fp->ic_name, fp->vendor_name);
	return 0;

err_sysfs:
	if (fp->proc_entry) {
		remove_proc_entry("fpsensor", NULL);
		fp->proc_entry = NULL;
	}
	if (fp->kobj) {
		sysfs_remove_group(fp->kobj, &tran_fp_attribute_group);
		kobject_put(fp->kobj);
		fp->kobj = NULL;
	}
	wakeup_source_unregister(fp->ws_irq);
	tran_fp_close_clock(fp);
	tran_fp_power_onoff(fp, false);
	tran_fp_power_init(fp, false);
err_free:
	kfree(fp);
	return ret;
}

static int tran_fp_remove(struct spi_device *spi)
{
	struct tran_fp_data *fp = spi_get_drvdata(spi);

	if (!fp)
		return 0;

	if (fp->fb_registered) {
		fb_unregister_client(&fp->fb_notifier);
		fp->fb_registered = false;
	}

	if (fp->irq_requested && fp->irq > 0) {
		tran_fp_disable_irq(fp);
		disable_irq_wake(fp->irq);
		free_irq(fp->irq, fp);
	}

	if (fp->proc_entry) {
		remove_proc_entry("fpsensor", NULL);
		fp->proc_entry = NULL;
	}

	misc_deregister(&fp->miscdev);
	g_fp = NULL;

	if (fp->kobj) {
		sysfs_remove_group(fp->kobj, &tran_fp_attribute_group);
		kobject_put(fp->kobj);
	}

	wakeup_source_unregister(fp->ws_irq);
	tran_fp_close_clock(fp);
	tran_fp_power_onoff(fp, false);
	tran_fp_power_init(fp, false);
	kfree(fp);
	return 0;
}

static int tran_fp_suspend(struct device *dev)
{
	return 0;
}

static int tran_fp_resume(struct device *dev)
{
	return 0;
}

static const struct dev_pm_ops tran_fp_pm_ops = {
	.suspend = tran_fp_suspend,
	.resume  = tran_fp_resume,
};

static const struct of_device_id tran_fp_of_match[] = {
	{ .compatible = TRAN_FP_NAME },
	{ }
};
MODULE_DEVICE_TABLE(of, tran_fp_of_match);

static struct spi_driver tran_fp_driver = {
	.driver = {
		.name                = TRAN_FP_NAME,
		.owner               = THIS_MODULE,
		.of_match_table      = tran_fp_of_match,
		.pm                  = &tran_fp_pm_ops,
		.suppress_bind_attrs = true,
	},
	.probe  = tran_fp_probe,
	.remove = tran_fp_remove,
};

static int __init tran_fp_init(void)
{
	return spi_register_driver(&tran_fp_driver);
}

static void __exit tran_fp_exit(void)
{
	spi_unregister_driver(&tran_fp_driver);
}

late_initcall(tran_fp_init);
module_exit(tran_fp_exit);

MODULE_AUTHOR("snap24 <snap24@users.noreply.github.com>");
MODULE_DESCRIPTION("Infinix X6815D Chipone fpsensor tran_fp wrapper driver");
MODULE_LICENSE("GPL v2");
