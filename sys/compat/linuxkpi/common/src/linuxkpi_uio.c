/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 */

#include <sys/systm.h>
#include <sys/types.h>

#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/uio.h>

void
linuxkpi_iov_iter_ubuf(struct iov_iter *iter, unsigned int direction,
    void *buf, size_t count)
{
	memset(iter, 0, sizeof(*iter));

	iter->iter_type = ITER_UBUF;
	iter->data_source = direction;
	iter->ubuf = buf;
	iter->nr_segs = 1;
	iter->iov_offset = 0;
	iter->count = count;
}

void
linuxkpi_iov_iter_kvec(struct iov_iter *iter, unsigned int direction,
    const struct kvec *kvec, unsigned long nr_segs, size_t count)
{
	memset(iter, 0, sizeof(*iter));

	iter->iter_type = ITER_KVEC;
	iter->data_source = direction;
	iter->kvec = kvec;
	iter->nr_segs = nr_segs;
	iter->iov_offset = 0;
	iter->count = count;
}

static ssize_t
iterate_ubuf(struct folio *folio, size_t offset, size_t bytes, struct iov_iter *iter)
{
	void *vaddr;
	void *buf = iter->ubuf;
	size_t skip = iter->iov_offset;
	size_t remain, copied = 0;

	vaddr = kmap_local_folio(folio, offset);
	pagefault_disable();
	remain = __copy_from_user_inatomic(vaddr, (char *)buf + skip, bytes);
	pagefault_enable();
	kunmap_local(vaddr);

	copied = bytes - remain;
	iter->iov_offset += copied;
	iter->count -= copied;

	return (copied);
}

static ssize_t
iterate_kvec(struct folio *folio, size_t offset, size_t bytes, struct iov_iter *iter)
{
	const struct kvec *kvec = iter->kvec;
	size_t skip = iter->iov_offset;
	size_t copied = 0;

	do {
		size_t chunk = MIN(bytes, kvec->iov_len - skip);

		if (chunk) {
			printf("%s: folio=%p buf=%p + %zu offset=%lu chunk=%lu copied=%zu skip=%lu bytes=%zu\n", __func__, folio, kvec->iov_base, skip, offset, chunk, copied, skip, bytes);
			memcpy_to_folio(folio, offset, (char *)kvec->iov_base + skip, chunk);

			copied += chunk;
			skip += chunk;
			bytes -= chunk;

			if (skip < kvec->iov_len) {
				/* Bytes remaining in the current kvec of the iterator. */
				break;
			}
		}

		kvec++;
		skip = 0;
	} while (bytes);

	iter->nr_segs -= kvec - iter->kvec;
	iter->kvec = kvec;
	iter->iov_offset = skip;

	iter->count -= copied;

	return (copied);
}

ssize_t
lkpi_generic_perform_write(struct kiocb *kiocb, struct iov_iter *iter,
    struct folio * (*get_folio)(struct linux_file *, loff_t))
{
	struct linux_file *file = kiocb->ki_filp;
	loff_t pos = kiocb->ki_pos;
	size_t chunk = PAGE_SIZE; // XXX
	ssize_t written = 0;

	do {
		struct folio *folio;
		size_t bytes, offset, copied = 0;

		bytes = iov_iter_count(iter);
		offset = pos & (chunk - 1);
		bytes = MIN(bytes, chunk - offset);
		printf("%s: pos=%zu count=%lu bytes=%lu written=%lu\n", __func__, pos, iov_iter_count(iter), bytes, written);

		folio = get_folio(file, pos);

		offset = offset_in_folio(folio, pos);
		printf("%s: pos=%zu folio=%p offset=%lu\n", __func__, pos, folio, offset);
		if (bytes > folio_size(folio) - offset)
			bytes = folio_size(folio) - offset;

		if (iov_iter_is_ubuf(iter)) {
			printf("%s: folio=%p pos=%lu offset=%lu, bytes=%zu\n", __func__, folio, pos, offset, bytes);
			copied = iterate_ubuf(folio, offset, bytes, iter);
			KASSERT(copied == bytes,
			    ("%s: loop for partial writes not implemented", __func__));
		} else if (iov_iter_is_kvec(iter)) {
			printf("%s: folio=%p pos=%lu offset=%lu, bytes=%zu\n", __func__, folio, pos, offset, bytes);
			copied = iterate_kvec(folio, offset, bytes, iter);
			KASSERT(copied == bytes,
			    ("%s: loop for partial writes not implemented", __func__));
		} else {
			panic("%s: iov_iter type %d not implemented", __func__,
			    iov_iter_type(iter));
		}

		folio_put(folio);

		pos += copied;
		written += copied;
	} while (iov_iter_count(iter));

	kiocb->ki_pos += written;

	return (written);
}
