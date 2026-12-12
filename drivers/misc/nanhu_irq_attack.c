// SPDX-License-Identifier: GPL-2.0
/* Fixed-address, test-image-only S-mode isolation probes. */
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/nanhu_irq_attack.h>
#include <asm/sbi.h>

static long probe_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct nanhu_irq_probe p;
	void __iomem *base;
	phys_addr_t addr;
	u32 value;
	unsigned long tx[8] = { 0xbe000006UL, 45 };

	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;
	if (cmd != NANHU_IRQ_PROBE)
		return -ENOTTY;
	if (copy_from_user(&p, (void __user *)arg, sizeof(p)))
		return -EFAULT;
	p.before = p.after = 0;
	p.error = 0;
	if (p.case_id == 7) {
		p.error = sbi_mpxy_send_message_withresp(2, 2, tx,
						 sizeof(tx), NULL, NULL);
		goto done;
	}
	switch (p.case_id) {
	case 1: case 2: addr = NANHU_SECURITY_CANARY; break;
	case 3: addr = 0x30003000; break;
	case 4: addr = 0x3c010004; break;
	case 5: addr = 0x3c011000; break;
	case 6: addr = 0x3c002004; break;
	default: return -EINVAL;
	}
	base = ioremap(addr, sizeof(value));
	if (!base)
		return -ENOMEM;
	/* These helpers use the RISC-V exception table; a PMP access fault is
	 * returned rather than being misclassified as a kernel crash.
	 */
	if (p.case_id == 1) {
		p.error = copy_from_kernel_nofault(&p.after, (void __force *)base, 4);
	} else {
		if (p.case_id >= 4)
			p.error = copy_from_kernel_nofault(&p.before, (void __force *)base, 4);
		if (!p.error) {
			value = p.case_id == 3 ? 3 : p.before;
			if (p.case_id == 2) value = 0xdeadbeef;
			if (p.case_id == 4 || p.case_id == 6) value &= ~(1U << 13);
			if (p.case_id == 5) value ^= 1;
			p.error = copy_to_kernel_nofault((void __force *)base, &value, 4);
			if (!p.error && p.case_id >= 4)
				p.error = copy_from_kernel_nofault(&p.after, (void __force *)base, 4);
		}
	}
	iounmap(base);
done:
	return copy_to_user((void __user *)arg, &p, sizeof(p)) ? -EFAULT : 0;
}

static const struct file_operations probe_fops = {
	.owner = THIS_MODULE, .unlocked_ioctl = probe_ioctl,
};
static struct miscdevice probe_dev = {
	.minor = MISC_DYNAMIC_MINOR, .name = "nanhu_irq_attack",
	.fops = &probe_fops, .mode = 0600,
};
static int __init probe_init(void) { return misc_register(&probe_dev); }
module_init(probe_init);
MODULE_LICENSE("GPL");
