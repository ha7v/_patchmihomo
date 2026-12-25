// SPDX-License-Identifier: GPL-2.0-only
/* Static lab66 smoke test. Linux UAPI only, no libdrm. */
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>
#include <linux/dma-buf.h>

#include "../mirage_vdrm/mirage_vdrm.h"

#define WIDTH 1920
#define HEIGHT 1080
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define IOCTL(fd, cmd, arg) checked_ioctl(fd, cmd, arg, #cmd)

_Static_assert(sizeof(struct mirage_vdrm_acquire_fb) == 32, "capture ABI");

struct output {
	uint32_t crtc, connector;
	struct drm_mode_modeinfo mode60, mode120;
};

struct buffer {
	struct drm_mode_create_dumb dumb;
	uint32_t fb;
	uint8_t blue;
};

static int fail(const char *reason)
{
	fprintf(stderr, "%s\n", reason);
	return -1;
}

static int checked_ioctl(int fd, unsigned long request, void *arg, const char *name)
{
	int ret;

	do {
		ret = ioctl(fd, request, arg);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		perror(name);
	return ret;
}

static int open_card(int *client)
{
	DIR *dir = opendir("/dev/dri");
	struct dirent *entry;
	int fd = -1;

	if (!dir) {
		perror("/dev/dri");
		return -1;
	}
	while ((entry = readdir(dir))) {
		char name[64] = { 0 };
		struct drm_version version = { .name = name, .name_len = sizeof(name) - 1 };

		if (strncmp(entry->d_name, "card", 4))
			continue;
		fd = openat(dirfd(dir), entry->d_name, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			continue;
		if (!ioctl(fd, DRM_IOCTL_VERSION, &version) && !strcmp(name, "mirage_vdrm")) {
			printf("Found mirage_vdrm on /dev/dri/%s\n", entry->d_name);
			if (IOCTL(fd, DRM_IOCTL_SET_MASTER, NULL) == 0) {
				/* A second open, not dup(): an independent non-master file. */
				*client = openat(dirfd(dir), entry->d_name, O_RDWR | O_CLOEXEC);
				if (*client < 0)
					perror("open capture client");
			}
			break;
		}
		close(fd);
		fd = -1;
	}
	closedir(dir);
	if (fd < 0)
		return fail("No accessible mirage_vdrm card in /dev/dri");
	return fd;
}

static int get_output(int fd, struct output *out)
{
	struct drm_mode_card_res res = {
		.crtc_id_ptr = (uintptr_t)&out->crtc, .count_crtcs = 1,
		.connector_id_ptr = (uintptr_t)&out->connector, .count_connectors = 1,
	};
	struct drm_mode_get_connector conn = { 0 };
	struct drm_mode_crtc crtc = { 0 };
	struct drm_mode_modeinfo modes[16];
	unsigned int preferred = 0;
	bool hd = false, qhd = false;

	if (IOCTL(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) < 0)
		return -1;
	if (res.count_crtcs != 1 || res.count_connectors != 1)
		return fail("Expected one CRTC and one connector");
	crtc.crtc_id = out->crtc;
	if (IOCTL(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) < 0)
		return -1;
	if (crtc.mode_valid)
		return fail("Refusing to replace an active display");
	conn.connector_id = out->connector;
	/* count_modes == 0 requests a fresh probe from the master. */
	if (IOCTL(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) < 0)
		return -1;
	if (conn.connector_type != DRM_MODE_CONNECTOR_VIRTUAL || conn.connection != 1)
		return fail("Expected a connected virtual output");
	conn.count_props = conn.count_encoders = 0;
	conn.count_modes = ARRAY_SIZE(modes);
	conn.modes_ptr = (uintptr_t)modes;
	if (IOCTL(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) < 0)
		return -1;
	if (conn.count_modes > ARRAY_SIZE(modes))
		return fail("Unexpected number of display modes");
	for (unsigned int i = 0; i < conn.count_modes; i++) {
		const struct drm_mode_modeinfo *m = &modes[i];

		if (m->type & DRM_MODE_TYPE_PREFERRED) {
			printf("Preferred: %ux%u@%u\n", m->hdisplay, m->vdisplay, m->vrefresh);
			preferred++;
		}
		if (m->hdisplay == WIDTH && m->vdisplay == HEIGHT) {
			if (m->vrefresh == 60)
				out->mode60 = *m;
			if (m->vrefresh == 120)
				out->mode120 = *m;
		}
		if (m->hdisplay == 1280 && m->vdisplay == 720 && m->vrefresh == 60)
			hd = true;
		if (m->hdisplay == 2560 && m->vdisplay == 1440 && m->vrefresh == 60)
			qhd = true;
	}
	if (preferred != 1 || !hd || !qhd || !out->mode60.clock || !out->mode120.clock)
		return fail("Missing standard mode or ambiguous preferred mode");
	return 0;
}

static int prime_fd(int fd, uint32_t handle)
{
	struct drm_prime_handle prime = { .handle = handle, .flags = DRM_CLOEXEC | DRM_RDWR };

	if (IOCTL(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &prime) < 0)
		return -1;
	return prime.fd;
}

static uint32_t pixel(unsigned int x, unsigned int y, uint8_t blue)
{
	return 0xff000000u | ((x * 255 / (WIDTH - 1)) << 16) |
	       ((y * 255 / (HEIGHT - 1)) << 8) | blue;
}

static int draw(int owner, struct buffer *b)
{
	struct drm_mode_map_dumb map = { 0 };
	struct dma_buf_sync sync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE };
	uint8_t *addr;
	int dma, ret = -1;

	b->dumb.width = WIDTH;
	b->dumb.height = HEIGHT;
	b->dumb.bpp = 32;
	if (IOCTL(owner, DRM_IOCTL_MODE_CREATE_DUMB, &b->dumb) < 0)
		return -1;
	if (b->dumb.pitch < WIDTH * 4 || b->dumb.pitch % 4 ||
	    b->dumb.size < (uint64_t)b->dumb.pitch * HEIGHT || b->dumb.size > SIZE_MAX)
		return fail("Invalid dumb buffer pitch or size");
	map.handle = b->dumb.handle;
	if (IOCTL(owner, DRM_IOCTL_MODE_MAP_DUMB, &map) < 0)
		return -1;
	addr = mmap(NULL, b->dumb.size, PROT_READ | PROT_WRITE, MAP_SHARED, owner, map.offset);
	if (addr == MAP_FAILED) {
		perror("mmap dumb");
		return -1;
	}
	/* Bracket CPU writes even on cached system heaps. */
	dma = prime_fd(owner, b->dumb.handle);
	if (dma >= 0 && !IOCTL(dma, DMA_BUF_IOCTL_SYNC, &sync)) {
		for (unsigned int y = 0; y < HEIGHT; y++) {
			uint32_t *row = (uint32_t *)(addr + y * b->dumb.pitch);

			for (unsigned int x = 0; x < WIDTH; x++)
				row[x] = pixel(x, y, b->blue);
		}
		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE;
		ret = IOCTL(dma, DMA_BUF_IOCTL_SYNC, &sync);
	}
	if (dma >= 0)
		close(dma);
	munmap(addr, b->dumb.size);
	return ret;
}

static int add_fb(int kms, int owner, struct buffer *b)
{
	struct drm_mode_fb_cmd2 fb = {
		.width = WIDTH, .height = HEIGHT, .pixel_format = DRM_FORMAT_XRGB8888,
		.handles[0] = b->dumb.handle, .pitches[0] = b->dumb.pitch,
		.flags = DRM_MODE_FB_MODIFIERS, .modifier[0] = DRM_FORMAT_MOD_LINEAR,
	};
	int ret;

	if (owner != kms) {
		struct drm_prime_handle in = { .fd = prime_fd(owner, b->dumb.handle) };

		if (in.fd < 0)
			return -1;
		ret = IOCTL(kms, DRM_IOCTL_PRIME_FD_TO_HANDLE, &in);
		close(in.fd);
		if (ret < 0)
			return -1;
		fb.handles[0] = in.handle;
	}
	ret = IOCTL(kms, DRM_IOCTL_MODE_ADDFB2, &fb);
	if (!ret)
		b->fb = fb.fb_id;
	if (owner != kms) {
		/* The FB must retain the import independently of its GEM handle. */
		struct drm_gem_close drop = { .handle = fb.handles[0] };

		if (IOCTL(kms, DRM_IOCTL_GEM_CLOSE, &drop) < 0)
			return -1;
	}
	return ret;
}

static int set_mode(int fd, const struct output *out, uint32_t fb,
		    const struct drm_mode_modeinfo *mode)
{
	struct drm_mode_crtc crtc = { .crtc_id = out->crtc, .fb_id = fb };

	if (mode) {
		crtc.mode = *mode;
		crtc.mode_valid = 1;
		crtc.set_connectors_ptr = (uintptr_t)&out->connector;
		crtc.count_connectors = 1;
	}
	return IOCTL(fd, DRM_IOCTL_MODE_SETCRTC, &crtc);
}

static int check_capture(int owner, int client, const struct buffer *b, uint64_t *seq)
{
	struct mirage_vdrm_acquire_fb frame = { 0 };
	struct dma_buf_sync sync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ };
	struct stat a, c;
	int dma = prime_fd(owner, b->dumb.handle);
	int flags, ret = -1;
	uint8_t *addr;

	if (dma < 0)
		return -1;
	if (IOCTL(client, DRM_IOCTL_MIRAGE_VDRM_ACQUIRE_FB, &frame) < 0) {
		close(dma);
		return -1;
	}
	flags = fcntl(frame.fd, F_GETFD);
	if (frame.fd == dma || flags < 0 || !(flags & FD_CLOEXEC) ||
	    fstat(dma, &a) || fstat(frame.fd, &c) || a.st_dev != c.st_dev || a.st_ino != c.st_ino ||
	    frame.width != WIDTH || frame.height != HEIGHT || frame.pitch != b->dumb.pitch ||
	    frame.fourcc != DRM_FORMAT_XRGB8888 || frame.offset || frame.seq <= *seq) {
		fail("ACQUIRE_FB: wrong DMA-BUF, metadata or sequence");
		goto done;
	}
	addr = mmap(NULL, b->dumb.size, PROT_READ, MAP_SHARED, frame.fd, 0);
	if (addr == MAP_FAILED) {
		perror("mmap captured DMA-BUF");
		goto done;
	}
	if (!IOCTL(frame.fd, DMA_BUF_IOCTL_SYNC, &sync)) {
		const uint32_t *last = (const uint32_t *)(addr + (HEIGHT - 1) * frame.pitch);
		bool match = *(uint32_t *)addr == pixel(0, 0, b->blue) &&
			     last[WIDTH - 1] == pixel(WIDTH - 1, HEIGHT - 1, b->blue);

		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ;
		ret = IOCTL(frame.fd, DMA_BUF_IOCTL_SYNC, &sync);
		if (!match)
			ret = fail("Captured gradient differs from the scanout");
	}
	munmap(addr, b->dumb.size);
	*seq = frame.seq;
done:
	close(frame.fd);
	close(dma);
	return ret;
}

static int check_vblank(int fd, unsigned int hz)
{
	union drm_wait_vblank a = { .request = { .type = _DRM_VBLANK_RELATIVE, .sequence = 1 } };
	union drm_wait_vblank b = { .request = { .type = _DRM_VBLANK_RELATIVE, .sequence = 8 } };
	int64_t elapsed;
	uint32_t ticks;

	if (IOCTL(fd, DRM_IOCTL_WAIT_VBLANK, &a) < 0 || IOCTL(fd, DRM_IOCTL_WAIT_VBLANK, &b) < 0)
		return -1;
	ticks = b.reply.sequence - a.reply.sequence;
	elapsed = (b.reply.tval_sec - a.reply.tval_sec) * 1000000LL +
		  b.reply.tval_usec - a.reply.tval_usec;
	printf("%u Hz: %u vblanks in %lld us\n", hz, ticks, (long long)elapsed);
	if (ticks < 8 || elapsed < 1 || elapsed * hz < ticks * 750000LL ||
	    elapsed * hz > ticks * 1500000LL)
		return fail("Vblank sequence or cadence mismatch");
	return 0;
}

static int flip(int fd, const struct output *out, uint32_t fb, uint32_t *seq)
{
	struct drm_mode_crtc_page_flip flip = {
		.crtc_id = out->crtc, .fb_id = fb,
		.flags = DRM_MODE_PAGE_FLIP_EVENT, .user_data = 0x7664726d,
	};
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	struct drm_event_vblank event;

	if (IOCTL(fd, DRM_IOCTL_MODE_PAGE_FLIP, &flip) < 0)
		return -1;
	if (poll(&pfd, 1, 3000) != 1 || !(pfd.revents & POLLIN))
		return fail("No page-flip event within 3 seconds");
	if (read(fd, &event, sizeof(event)) != (ssize_t)sizeof(event) ||
	    event.base.type != DRM_EVENT_FLIP_COMPLETE || event.base.length != sizeof(event) ||
	    event.crtc_id != out->crtc || event.user_data != flip.user_data)
		return fail("Invalid page-flip event");
	*seq = event.sequence;
	return 0;
}

static int release_buffer(int kms, int owner, struct buffer *b)
{
	struct drm_mode_destroy_dumb drop = { .handle = b->dumb.handle };
	int ret = 0;

	if (b->fb && IOCTL(kms, DRM_IOCTL_MODE_RMFB, &b->fb) < 0)
		ret = -1;
	if (drop.handle && IOCTL(owner, DRM_IOCTL_MODE_DESTROY_DUMB, &drop) < 0)
		ret = -1;
	return ret;
}

int main(void)
{
	struct output out = { 0 };
	struct buffer a = { .blue = 0x55 }, b = { .blue = 0xaa };
	struct mirage_vdrm_acquire_fb frame;
	uint64_t seq = 0;
	uint32_t flip_seq;
	bool active = false, passed = false;
	int client = -1, kms = open_card(&client);

	if (kms < 0 || client < 0 || get_output(kms, &out) < 0 ||
	    draw(kms, &a) < 0 || add_fb(kms, kms, &a) < 0 ||
	    set_mode(kms, &out, a.fb, &out.mode60) < 0)
		goto done;
	active = true;
	if (check_capture(kms, client, &a, &seq) < 0 || check_vblank(kms, 60) < 0 ||
	    draw(client, &b) < 0 || add_fb(kms, client, &b) < 0 ||
	    flip(kms, &out, b.fb, &flip_seq) < 0 || check_capture(client, client, &b, &seq) < 0)
		goto done;
	if ((uint32_t)seq != flip_seq) {
		fail("Capture did not latch at the flip event's vblank");
		goto done;
	}
	if (set_mode(kms, &out, b.fb, &out.mode120) < 0 || check_vblank(kms, 120) < 0 ||
	    check_capture(client, client, &b, &seq) < 0)
		goto done;
	passed = true;
done:
	if (active && set_mode(kms, &out, 0, NULL) < 0)
		passed = false;
	if (passed) {
		if (!ioctl(client, DRM_IOCTL_MIRAGE_VDRM_ACQUIRE_FB, &frame)) {
			close(frame.fd);
			fail("Disabled output still returned a frame");
			passed = false;
		} else if (errno != ENODATA) {
			perror("Expected ENODATA after disable");
			passed = false;
		}
	}
	if (release_buffer(kms, client, &b) < 0)
		passed = false;
	if (release_buffer(kms, kms, &a) < 0)
		passed = false;
	if (client >= 0)
		close(client);
	if (kms >= 0)
		close(kms);
	puts(passed ? "VDRM KMS TEST: PASS" : "VDRM KMS TEST: FAIL");
	return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
