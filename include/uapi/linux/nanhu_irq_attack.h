/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_NANHU_IRQ_ATTACK_H
#define _UAPI_NANHU_IRQ_ATTACK_H
#include <linux/types.h>
#include <linux/ioctl.h>
struct nanhu_irq_probe {
	__u32 case_id;
	__u32 before, after;
	__s32 error;
};
#define NANHU_IRQ_PROBE _IOWR('N', 0x71, struct nanhu_irq_probe)
#endif
