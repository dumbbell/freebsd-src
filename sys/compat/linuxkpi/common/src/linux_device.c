/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 */

#include <sys/param.h>
#include <sys/bus.h>

#include <linux/device.h>

int
linuxkpi_device_for_each_child(struct device *parent, void *data,
    device_iter_t fn)
{
#ifdef __notyet__
	int ret, bsddevcount;
	device_t *bsddevlist, bsddev;
	struct device *dev;

	if (parent == NULL || !device_has_children(parent))
		return (0);

	bus_topo_lock();

	ret = device_get_children(parent, &bsddevlist, &bsddevcount);
	if (ret != 0) {
		bus_topo_unlock();
		return (-ret);
	}

	for (i = 0; i < bsddevcount; ++i) {
		/*
		 * TODO: How to get a Linux `struct device` from a FreeBSD
		 * `device_t`?
		 */
		dev = device_get_softc(bsddevlist[i]); /* TODO: fake */
		ret = fn(dev, data);
		if (ret != 0)
			break;
	}

	bus_topo_unlock();

	free(devlist, M_TEMP);

	return (ret);
#else
	return (0);
#endif
}
