/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef MIRAGE_VDRM_H
#define MIRAGE_VDRM_H

#include <drm/drm.h>

/* Output only. One linear RGB plane; pitch and offset are in bytes. */
struct mirage_vdrm_acquire_fb {
	__s32 fd;
	__u32 width;
	__u32 height;
	__u32 pitch;
	__u32 fourcc;
	__u32 offset;
	__u64 seq;	/* vblank sequence at which this frame became visible */
};

#define DRM_MIRAGE_VDRM_ACQUIRE_FB 0x00
#define DRM_IOCTL_MIRAGE_VDRM_ACQUIRE_FB \
	DRM_IOR(DRM_COMMAND_BASE + DRM_MIRAGE_VDRM_ACQUIRE_FB, \
		struct mirage_vdrm_acquire_fb)

#endif
