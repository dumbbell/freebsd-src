/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 */

#ifndef	_LINUXKPI_LINUX_PM_DOMAIN_H_
#define	_LINUXKPI_LINUX_PM_DOMAIN_H_

#include <linux/device.h>
#include <linux/ktime.h>
#include <linux/mutex.h>
#include <linux/pm.h>
#include <linux/err.h>
#include <linux/of.h>
#include <linux/notifier.h>
#include <linux/spinlock.h>
#include <linux/time64.h>

struct dev_power_governor {
};

struct generic_pm_domain {
	struct device	dev;
	const char	*name;

	int (*power_off)(struct generic_pm_domain *domain);
	int (*power_on)(struct generic_pm_domain *domain);
	int (*set_performance_state)(struct generic_pm_domain *genpd,
				     unsigned int state);

};

#ifdef CONFIG_PM_GENERIC_DOMAINS
#else
static inline struct generic_pm_domain_data *
dev_gpd_data(struct device *dev)
{
	return (ERR_PTR(-ENOSYS));
}

static inline int
pm_genpd_add_device(struct generic_pm_domain *genpd, struct device *dev)
{
	return (-ENOSYS);
}

static inline int
pm_genpd_remove_device(struct device *dev)
{
	return (-ENOSYS);
}

static inline int
pm_genpd_add_subdomain(struct generic_pm_domain *genpd,
    struct generic_pm_domain *subdomain)
{
	return (-ENOSYS);
}

static inline int
pm_genpd_remove_subdomain(struct generic_pm_domain *genpd,
    struct generic_pm_domain *subdomain)
{
	return (-ENOSYS);
}

static inline int
pm_genpd_init(struct generic_pm_domain *genpd,
    struct dev_power_governor *gov, bool is_off)
{
	return (-ENOSYS);
}

static inline int
pm_genpd_remove(struct generic_pm_domain *genpd)
{
	return (-EOPNOTSUPP);
}

static inline void
pm_genpd_inc_rejected(struct generic_pm_domain *genpd, unsigned int state_idx)
{
}

static inline struct device *
dev_to_genpd_dev(struct device *dev)
{
	return (ERR_PTR(-EOPNOTSUPP));
}

static inline int
dev_pm_genpd_set_performance_state(struct device *dev, unsigned int state)
{
	return (-EOPNOTSUPP);
}

static inline int
dev_pm_genpd_add_notifier(struct device *dev, struct notifier_block *nb)
{
	return (-EOPNOTSUPP);
}

static inline int
dev_pm_genpd_remove_notifier(struct device *dev)
{
	return (-EOPNOTSUPP);
}

static inline void
dev_pm_genpd_set_next_wakeup(struct device *dev, ktime_t next)
{
}

static inline ktime_t
dev_pm_genpd_get_next_hrtimer(struct device *dev)
{
	return (KTIME_MAX);
}

static inline void
dev_pm_genpd_synced_poweroff(struct device *dev)
{
}

static inline int
dev_pm_genpd_set_hwmode(struct device *dev, bool enable)
{
	return (-EOPNOTSUPP);
}

static inline bool
dev_pm_genpd_get_hwmode(struct device *dev)
{
	return (false);
}

static inline int
dev_pm_genpd_rpm_always_on(struct device *dev, bool on)
{
	return (-EOPNOTSUPP);
}

static inline bool
dev_pm_genpd_is_on(struct device *dev)
{
	return (false);
}

#define	simple_qos_governor		(*(struct dev_power_governor *)(NULL))
#define	pm_domain_always_on_gov		(*(struct dev_power_governor *)(NULL))

static inline void
dev_pm_genpd_suspend(struct device *dev)
{
}

static inline void
dev_pm_genpd_resume(struct device *dev)
{
}
#endif /* CONFIG_PM_GENERIC_DOMAINS */

#endif /* _LINUXKPI_LINUX_PM_DOMAIN_H__ */
