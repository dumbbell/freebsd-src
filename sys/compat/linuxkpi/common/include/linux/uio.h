/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 */

#ifndef _LINUXKPI_LINUX_UIO_H_
#define	_LINUXKPI_LINUX_UIO_H_

struct kvec {
	void *iov_base;
	size_t iov_len;
};

enum iter_type {
	ITER_UBUF,
	ITER_KVEC,
};

#define	ITER_SOURCE	1	// == WRITE
#define	ITER_DEST	0	// == READ

struct iov_iter {
	uint8_t iter_type;
	bool data_source;
	size_t iov_offset;
	union {
		struct {
			union {
				const struct kvec *kvec;
				void *ubuf;
			};
			size_t count;
		};
	};
	union {
		unsigned long nr_segs;
	};
};

static inline enum iter_type
iov_iter_type(const struct iov_iter *iter)
{
	return (iter->iter_type);
}

static inline bool
iov_iter_is_ubuf(const struct iov_iter *iter)
{
	return (iov_iter_type(iter) == ITER_UBUF);
}

static inline bool
iov_iter_is_kvec(const struct iov_iter *iter)
{
	return (iov_iter_type(iter) == ITER_KVEC);
}

static inline size_t
iov_iter_count(const struct iov_iter *iter)
{
	return (iter->count);
}

void linuxkpi_iov_iter_ubuf(struct iov_iter *i, unsigned int direction,
    void *buf, size_t count);
#define	iov_iter_ubuf(iter, direction, buf, count) \
	linuxkpi_iov_iter_ubuf(iter, direction, buf, count)

void linuxkpi_iov_iter_kvec(struct iov_iter *i, unsigned int direction,
    const struct kvec *kvec, unsigned long nr_segs, size_t count);
#define	iov_iter_kvec(iter, direction, kvec, nr_segs, count) \
	linuxkpi_iov_iter_kvec(iter, direction, kvec, nr_segs, count)

ssize_t lkpi_generic_perform_write(struct kiocb *kiocb, struct iov_iter *iter,
    struct folio * (*get_folio)(struct linux_file *, loff_t));

#endif /* _LINUXKPI_LINUX_UIO_H_ */
