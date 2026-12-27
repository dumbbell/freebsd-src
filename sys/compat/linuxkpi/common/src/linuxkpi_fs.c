/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 */

#include <sys/cdefs.h>
#include <sys/fcntl.h>

#include <linux/fs.h>
#include <linux/uio.h>

void
linuxkpi_init_sync_kiocb(struct kiocb *kiocb, struct file *file)
{
	memset(kiocb, 0, sizeof(*kiocb));

	kiocb->ki_filp = file;
}

static ssize_t
__lkpi_kernel_write_iter(struct file *file, struct iov_iter *from, loff_t *pos)
{
	struct kiocb kiocb;
	ssize_t ret;

	printf("%s: f_mode = %x & %x = %d\n", __func__, file->f_mode, FMODE_WRITE, (file->f_mode & FMODE_WRITE));
	printf("%s: write_iter=%p write=%p\n", __func__, file->f_op->write_iter, file->f_op->write);
	if (!(file->f_mode & FMODE_WRITE))
		return (-EBADF);
	if (!file->f_op->write_iter || file->f_op->write)
		return (-EINVAL);

	init_sync_kiocb(&kiocb, file);
	kiocb.ki_pos = pos ? *pos : 0;

	ret = file->f_op->write_iter(&kiocb, from);
	if (ret > 0) {
		if (pos)
			*pos = kiocb.ki_pos;
	}

	return (ret);
}

ssize_t
__linuxkpi_kernel_write(struct file *file, const void *buf, size_t count,
    loff_t *pos)
{
	struct kvec source;
	struct iov_iter iter;
	ssize_t ret;

	printf("%s: from=%p count=%zu pos=%lu\n", __func__, buf, count, pos ? *pos : 0);
	source.iov_base = __DECONST(void *, buf);
	source.iov_len = MIN(count, MAX_RW_COUNT);
	iov_iter_kvec(&iter, ITER_SOURCE, &source, 1, source.iov_len);

	ret = __lkpi_kernel_write_iter(file, &iter, pos);
	printf("%s: ret=%zu\n", __func__, ret);

	return (ret);
}

ssize_t
linuxkpi_kernel_write(struct file *file, const void *buf, size_t count,
    loff_t *pos)
{
	ssize_t ret;

	ret = __kernel_write(file, buf, count, pos);

	return (ret);
}
