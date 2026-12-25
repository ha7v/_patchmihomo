// SPDX-License-Identifier: GPL-2.0-only
/* Single-output virtual KMS device. Scanout never touches the pixels. */
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/dma-mapping.h>
#include <linux/hrtimer.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include <drm/drm_atomic.h>
#include <drm/drm_atomic_helper.h>
#include <drm/drm_connector.h>
#include <drm/drm_drv.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_framebuffer.h>
#include <drm/drm_gem_framebuffer_helper.h>
#include <drm/drm_gem_shmem_helper.h>
#include <drm/drm_ioctl.h>
#include <drm/drm_modeset_helper_vtables.h>
#include <drm/drm_prime.h>
#include <drm/drm_probe_helper.h>
#include <drm/drm_simple_kms_helper.h>
#include <drm/drm_vblank.h>

#include "droid_vdrm.h"

#define VDRM_MIN_SIZE 64
#define VDRM_MAX_SIZE 8192
#define VDRM_MIN_HZ 24
#define VDRM_MAX_HZ 240

static unsigned int width = 1920;
static unsigned int height = 1080;
static unsigned int refresh = 60;
module_param(width, uint, 0444);
module_param(height, uint, 0444);
module_param(refresh, uint, 0444);
MODULE_PARM_DESC(width, "Preferred mode width in pixels");
MODULE_PARM_DESC(height, "Preferred mode height in pixels");
MODULE_PARM_DESC(refresh, "Preferred mode refresh rate in Hz");

struct vdrm_frame {
	struct dma_buf *buf;
	struct droid_vdrm_acquire_fb info;
};

struct vdrm_device {
	struct drm_device drm;
	struct drm_simple_display_pipe pipe;
	struct drm_connector connector;
	struct hrtimer timer;
	struct work_struct timer_work;
	ktime_t period;
	bool ticking;
	/* Serialize flip arming, vblank delivery and scanout snapshots. */
	spinlock_t flip_lock;
	struct vdrm_frame front;
	struct vdrm_frame pending;
};

static struct vdrm_device *vdrm;

static inline struct vdrm_device *pipe_to_vdrm(struct drm_simple_display_pipe *pipe)
{
	return container_of(pipe, struct vdrm_device, pipe);
}

/* A virtual display doesn't need a DMA attachment or a device SG mapping.
 * Keep our own reference: GEM clears its PRIME cache on the last GEM_CLOSE,
 * which can precede the last framebuffer reference.
 */
struct vdrm_bo {
	struct drm_gem_object gem;
	struct dma_buf *buf;
	bool dumb;
};

static inline struct vdrm_bo *to_bo(struct drm_gem_object *obj)
{
	return container_of(obj, struct vdrm_bo, gem);
}

static void vdrm_gem_free(struct drm_gem_object *obj)
{
	struct vdrm_bo *bo = to_bo(obj);

	drm_gem_object_release(obj);
	dma_buf_put(bo->buf);
	kfree(bo);
}

static struct dma_buf *vdrm_prime_export(struct drm_gem_object *obj, int flags)
{
	struct dma_buf *buf = to_bo(obj)->buf;

	get_dma_buf(buf);
	return buf;
}

static int vdrm_gem_mmap(struct drm_gem_object *obj, struct vm_area_struct *vma)
{
	struct vdrm_bo *bo = to_bo(obj);
	int ret;

	/* Imported buffers must be mapped through their original fd. */
	if (!bo->dumb)
		return -EINVAL;

	vma->vm_private_data = NULL;
	vma->vm_ops = NULL;
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	ret = dma_buf_mmap(bo->buf, vma, 0);
	/* On success the exporter owns the VMA. On failure drm_gem_mmap_obj()
	 * drops the mapping reference itself.
	 */
	if (!ret)
		drm_gem_object_put(obj);
	return ret;
}

static const struct drm_gem_object_funcs vdrm_gem_funcs = {
	.free = vdrm_gem_free,
	.export = vdrm_prime_export,
	.mmap = vdrm_gem_mmap,
};

static struct drm_gem_object *vdrm_prime_import(struct drm_device *drm,
					       struct dma_buf *buf)
{
	struct vdrm_bo *bo;

	if (!PAGE_ALIGN(buf->size))
		return ERR_PTR(-EINVAL);
	bo = kzalloc(sizeof(*bo), GFP_KERNEL);
	if (!bo)
		return ERR_PTR(-ENOMEM);
	get_dma_buf(buf);
	bo->buf = buf;
	bo->gem.funcs = &vdrm_gem_funcs;
	drm_gem_private_object_init(drm, &bo->gem, PAGE_ALIGN(buf->size));
	bo->gem.resv = buf->resv;
	return &bo->gem;
}

static struct dma_buf *vdrm_alloc_buf(struct drm_device *drm, size_t size)
{
	struct dma_heap *heap = dma_heap_find("system");
	struct drm_gem_shmem_object *shmem;
	struct dma_buf *buf;

	if (heap) {
		buf = dma_heap_buffer_alloc(heap, size, O_RDWR | O_CLOEXEC, 0);
		dma_heap_put(heap);
		return buf;
	}

	/* Bare GKI guests may lack the vendor system heap. Export once so
	 * PRIME and capture still refer to the very same dma-buf and fences.
	 */
	shmem = drm_gem_shmem_create(drm, size);
	if (IS_ERR(shmem))
		return ERR_CAST(shmem);
	buf = drm_gem_prime_export(&shmem->base, O_RDWR);
	drm_gem_object_put(&shmem->base);
	return buf;
}

static int vdrm_dumb_create(struct drm_file *file, struct drm_device *drm,
			    struct drm_mode_create_dumb *args)
{
	struct drm_gem_object *obj;
	struct dma_buf *buf;
	int ret;

	if (args->bpp != 32 || args->flags || !args->width || !args->height ||
	    args->width > VDRM_MAX_SIZE || args->height > VDRM_MAX_SIZE)
		return -EINVAL;
	args->pitch = ALIGN(args->width * 4, 256);
	args->size = PAGE_ALIGN((u64)args->pitch * args->height);
	buf = vdrm_alloc_buf(drm, args->size);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	obj = vdrm_prime_import(drm, buf);
	dma_buf_put(buf);
	if (IS_ERR(obj))
		return PTR_ERR(obj);
	to_bo(obj)->dumb = true;
	ret = drm_gem_handle_create(file, obj, &args->handle);
	drm_gem_object_put(obj);
	return ret;
}

static int vdrm_get_modes(struct drm_connector *connector)
{
	const struct { unsigned int w, h, hz; } modes[] = {
		{ width, height, refresh },
		{ 1920, 1080, 60 }, { 1920, 1080, 120 },
		{ 2560, 1440, 60 }, { 1280, 720, 60 },
	};
	unsigned int i;
	int count = 0;

	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		struct drm_display_mode *m;

		if (i && modes[i].w == width && modes[i].h == height &&
		    modes[i].hz == refresh)
			continue;
		m = drm_mode_create(connector->dev);
		if (!m)
			break;
		/* Synthetic blanking preserves even non-CVT custom dimensions. */
		m->hdisplay = modes[i].w;
		m->hsync_start = m->hdisplay + 48;
		m->hsync_end = m->hsync_start + 32;
		m->htotal = m->hdisplay + 160;
		m->vdisplay = modes[i].h;
		m->vsync_start = m->vdisplay + 3;
		m->vsync_end = m->vsync_start + 5;
		m->vtotal = m->vdisplay + 30;
		m->clock = DIV_ROUND_CLOSEST_ULL((u64)m->htotal * m->vtotal *
						 modes[i].hz, 1000);
		m->type = DRM_MODE_TYPE_DRIVER;
		if (!i)
			m->type |= DRM_MODE_TYPE_PREFERRED;
		drm_mode_set_name(m);
		drm_mode_probed_add(connector, m);
		count++;
	}
	return count;
}

static const struct drm_connector_helper_funcs vdrm_connector_helpers = {
	.get_modes = vdrm_get_modes,
};

static const struct drm_connector_funcs vdrm_connector_funcs = {
	.reset = drm_atomic_helper_connector_reset,
	.fill_modes = drm_helper_probe_single_connector_modes,
	.destroy = drm_connector_cleanup,
	.atomic_duplicate_state = drm_atomic_helper_connector_duplicate_state,
	.atomic_destroy_state = drm_atomic_helper_connector_destroy_state,
};

static enum drm_mode_status vdrm_mode_valid(struct drm_simple_display_pipe *pipe,
					    const struct drm_display_mode *mode)
{
	int hz;

	if (mode->flags & (DRM_MODE_FLAG_INTERLACE | DRM_MODE_FLAG_DBLSCAN) ||
	    mode->vscan > 1 || mode->clock <= 0)
		return MODE_BAD;
	hz = drm_mode_vrefresh(mode);
	return hz >= VDRM_MIN_HZ && hz <= VDRM_MAX_HZ ? MODE_OK : MODE_VSYNC;
}

static enum hrtimer_restart vdrm_tick(struct hrtimer *timer)
{
	struct vdrm_device *v = container_of(timer, struct vdrm_device, timer);
	struct dma_buf *old = NULL;
	unsigned long flags;

	if (!READ_ONCE(v->ticking))
		return HRTIMER_NORESTART;
	hrtimer_forward_now(timer, v->period);
	spin_lock_irqsave(&v->flip_lock, flags);
	if (drm_crtc_handle_vblank(&v->pipe.crtc) && v->pending.buf) {
		old = v->front.buf;
		v->front = v->pending;
		v->pending.buf = NULL;
	}
	spin_unlock_irqrestore(&v->flip_lock, flags);
	if (old)
		dma_buf_put(old);
	return READ_ONCE(v->ticking) ? HRTIMER_RESTART : HRTIMER_NORESTART;
}

/* DRM invokes both vblank hooks under spinlocks needed by the timer IRQ.
 * Serialize start and synchronous cancel outside those locks, including
 * the case where a new vblank user arrives during cancellation.
 */
static void vdrm_timer_work(struct work_struct *work)
{
	struct vdrm_device *v = container_of(work, struct vdrm_device, timer_work);

	hrtimer_cancel(&v->timer);
	if (READ_ONCE(v->ticking))
		hrtimer_start(&v->timer, v->period, HRTIMER_MODE_REL);
}

static int vdrm_enable_vblank(struct drm_simple_display_pipe *pipe)
{
	struct vdrm_device *v = pipe_to_vdrm(pipe);

	if (!v->period)
		return -EINVAL;
	WRITE_ONCE(v->ticking, true);
	schedule_work(&v->timer_work);
	return 0;
}

static void vdrm_disable_vblank(struct drm_simple_display_pipe *pipe)
{
	struct vdrm_device *v = pipe_to_vdrm(pipe);

	WRITE_ONCE(v->ticking, false);
	schedule_work(&v->timer_work);
}

static void vdrm_stop(struct vdrm_device *v)
{
	struct dma_buf *front, *pending;

	WRITE_ONCE(v->ticking, false);
	cancel_work_sync(&v->timer_work);
	hrtimer_cancel(&v->timer);
	v->period = 0;
	spin_lock_irq(&v->flip_lock);
	front = v->front.buf;
	pending = v->pending.buf;
	v->front.buf = NULL;
	v->pending.buf = NULL;
	spin_unlock_irq(&v->flip_lock);
	if (front)
		dma_buf_put(front);
	if (pending)
		dma_buf_put(pending);
}

static void vdrm_pipe_enable(struct drm_simple_display_pipe *pipe,
			      struct drm_crtc_state *crtc_state,
			      struct drm_plane_state *plane_state)
{
	struct vdrm_device *v = pipe_to_vdrm(pipe);
	const struct drm_display_mode *m = &crtc_state->adjusted_mode;

	v->period = DIV_ROUND_CLOSEST_ULL((u64)m->htotal * m->vtotal *
					 NSEC_PER_MSEC, m->clock);
	drm_crtc_vblank_on(&pipe->crtc);
}

static void vdrm_pipe_disable(struct drm_simple_display_pipe *pipe)
{
	struct drm_crtc *crtc = &pipe->crtc;

	drm_crtc_vblank_off(crtc);
	vdrm_stop(pipe_to_vdrm(pipe));
	/* A final disable gets no plane update. A live modeset still will. */
	spin_lock_irq(&crtc->dev->event_lock);
	if (!crtc->state->active && crtc->state->event) {
		drm_crtc_send_vblank_event(crtc, crtc->state->event);
		crtc->state->event = NULL;
	}
	spin_unlock_irq(&crtc->dev->event_lock);
}

static void vdrm_pipe_update(struct drm_simple_display_pipe *pipe,
			      struct drm_plane_state *old_state)
{
	struct vdrm_device *v = pipe_to_vdrm(pipe);
	struct drm_crtc *crtc = &pipe->crtc;
	struct drm_plane_state *ps = pipe->plane.state;
	struct drm_framebuffer *fb = ps->fb;
	struct drm_pending_vblank_event *event;
	struct vdrm_frame *dst;
	struct dma_buf *old;
	u64 seq;

	if (!fb || !crtc->state->active)
		return;

	/* The atomic helpers have waited for producer fences. Latch the new
	 * frame at the same tick that completes the compositor's page flip.
	 */
	spin_lock_irq(&v->flip_lock);
	spin_lock(&crtc->dev->event_lock);
	event = crtc->state->event;
	crtc->state->event = NULL;
	if (event && !drm_crtc_vblank_get(crtc)) {
		drm_crtc_arm_vblank_event(crtc, event);
		seq = event->sequence;
		dst = &v->pending;
	} else {
		if (event)
			drm_crtc_send_vblank_event(crtc, event);
		seq = drm_crtc_vblank_count(crtc);
		dst = &v->front;
	}
	spin_unlock(&crtc->dev->event_lock);
	old = dst->buf;
	dst->buf = to_bo(fb->obj[0])->buf;
	get_dma_buf(dst->buf);
	dst->info = (struct droid_vdrm_acquire_fb) {
		.width = drm_rect_width(&ps->dst),
		.height = drm_rect_height(&ps->dst),
		.pitch = fb->pitches[0],
		.fourcc = fb->format->format,
		.offset = fb->offsets[0] + (ps->src.y1 >> 16) * fb->pitches[0] +
			  (ps->src.x1 >> 16) * 4,
		.seq = seq,
	};
	spin_unlock_irq(&v->flip_lock);
	if (old)
		dma_buf_put(old);
}

static const struct drm_simple_display_pipe_funcs vdrm_pipe_funcs = {
	.mode_valid = vdrm_mode_valid,
	.enable = vdrm_pipe_enable,
	.disable = vdrm_pipe_disable,
	.update = vdrm_pipe_update,
	.enable_vblank = vdrm_enable_vblank,
	.disable_vblank = vdrm_disable_vblank,
	/* With DRIVER_GEM, simple KMS calls drm_gem_plane_helper_prepare_fb()
	 * on our shared dma_resv when prepare_fb/cleanup_fb are both absent.
	 */
};

static int vdrm_atomic_check(struct drm_device *drm, struct drm_atomic_state *state)
{
	struct vdrm_device *v = container_of(drm, struct vdrm_device, drm);
	struct drm_plane_state *ps;
	struct drm_framebuffer *fb;
	u64 end;
	int ret;

	ret = drm_atomic_helper_check(drm, state);
	if (ret)
		return ret;
	ps = drm_atomic_get_new_plane_state(state, &v->pipe.plane);
	if (!ps || !ps->fb)
		return 0;
	if (!ps->visible || ((ps->src.x1 | ps->src.y1) & 0xffff))
		return -EINVAL;

	/* GEM sizes are page-aligned; a foreign dma-buf may be shorter. */
	fb = ps->fb;
	end = fb->offsets[0] + (u64)(fb->height - 1) * fb->pitches[0] + fb->width * 4;
	return end <= to_bo(fb->obj[0])->buf->size ? 0 : -EINVAL;
}

static const struct drm_mode_config_funcs vdrm_mode_funcs = {
	.fb_create = drm_gem_fb_create,
	.atomic_check = vdrm_atomic_check,
	.atomic_commit = drm_atomic_helper_commit,
};

static const struct drm_mode_config_helper_funcs vdrm_mode_helpers = {
	/* Enable the CRTC (and vblank) before programming active planes. */
	.atomic_commit_tail = drm_atomic_helper_commit_tail_rpm,
};

static int vdrm_acquire_fb(struct drm_device *drm, void *data, struct drm_file *file)
{
	struct vdrm_device *v = container_of(drm, struct vdrm_device, drm);
	struct droid_vdrm_acquire_fb *out = data;
	struct dma_buf *buf;
	int fd;

	spin_lock_irq(&v->flip_lock);
	buf = v->front.buf;
	if (buf) {
		get_dma_buf(buf);
		*out = v->front.info;
	}
	spin_unlock_irq(&v->flip_lock);
	out->fd = -1;
	if (!buf)
		return -ENODATA;
	fd = dma_buf_fd(buf, O_CLOEXEC);
	if (fd < 0) {
		dma_buf_put(buf);
		return fd;
	}
	out->fd = fd;
	return 0;
}

static const struct drm_ioctl_desc vdrm_ioctls[] = {
	DRM_IOCTL_DEF_DRV(DROID_VDRM_ACQUIRE_FB, vdrm_acquire_fb, DRM_RENDER_ALLOW),
};

DEFINE_DRM_GEM_FOPS(vdrm_fops);

static const struct drm_driver vdrm_driver = {
	.driver_features = DRIVER_GEM | DRIVER_MODESET | DRIVER_ATOMIC,
	.fops = &vdrm_fops,
	.ioctls = vdrm_ioctls,
	.num_ioctls = ARRAY_SIZE(vdrm_ioctls),
	.dumb_create = vdrm_dumb_create,
	.gem_prime_import = vdrm_prime_import,
	.name = "droid_vdrm",
	.desc = "Droidspaces virtual KMS display",
	.date = "20261225",
	.major = 1,
};

static int vdrm_modeset_init(struct vdrm_device *v)
{
	static const u32 formats[] = { DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888 };
	static const u64 modifiers[] = { DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_MOD_INVALID };
	struct drm_device *drm = &v->drm;
	int ret;

	ret = drmm_mode_config_init(drm);
	if (ret)
		return ret;
	drm->mode_config.funcs = &vdrm_mode_funcs;
	drm->mode_config.helper_private = &vdrm_mode_helpers;
	drm->mode_config.min_width = VDRM_MIN_SIZE;
	drm->mode_config.min_height = VDRM_MIN_SIZE;
	drm->mode_config.max_width = VDRM_MAX_SIZE;
	drm->mode_config.max_height = VDRM_MAX_SIZE;
	drm->mode_config.preferred_depth = 24;

	ret = drm_connector_init(drm, &v->connector, &vdrm_connector_funcs,
				 DRM_MODE_CONNECTOR_VIRTUAL);
	if (ret)
		return ret;
	drm_connector_helper_add(&v->connector, &vdrm_connector_helpers);
	v->connector.status = connector_status_connected;
	ret = drm_simple_display_pipe_init(drm, &v->pipe, &vdrm_pipe_funcs,
					   formats, ARRAY_SIZE(formats),
					   modifiers, &v->connector);
	if (ret)
		return ret;
	ret = drm_vblank_init(drm, 1);
	if (ret)
		return ret;
	drm_mode_config_reset(drm);
	if (!v->pipe.plane.state || !v->pipe.crtc.state || !v->connector.state)
		return -ENOMEM;
	return 0;
}

static int __init vdrm_init(void)
{
	struct platform_device *pdev;
	struct vdrm_device *v;
	int ret;

	if (width < VDRM_MIN_SIZE || width > VDRM_MAX_SIZE ||
	    height < VDRM_MIN_SIZE || height > VDRM_MAX_SIZE ||
	    refresh < VDRM_MIN_HZ || refresh > VDRM_MAX_HZ)
		return -EINVAL;
	pdev = platform_device_register_simple(vdrm_driver.name, PLATFORM_DEVID_NONE,
					       NULL, 0);
	if (IS_ERR(pdev))
		return PTR_ERR(pdev);
	ret = dma_coerce_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (ret)
		goto unregister;
	/* No platform driver to unbind: explicitly own the devres group. */
	if (!devres_open_group(&pdev->dev, NULL, GFP_KERNEL)) {
		ret = -ENOMEM;
		goto unregister;
	}
	v = devm_drm_dev_alloc(&pdev->dev, &vdrm_driver, struct vdrm_device, drm);
	if (IS_ERR(v)) {
		ret = PTR_ERR(v);
		goto release;
	}
	spin_lock_init(&v->flip_lock);
	INIT_WORK(&v->timer_work, vdrm_timer_work);
	hrtimer_init(&v->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	v->timer.function = vdrm_tick;
	ret = vdrm_modeset_init(v);
	if (ret)
		goto release;
	ret = drm_dev_register(&v->drm, 0);
	if (ret) {
		drm_atomic_helper_shutdown(&v->drm);
		vdrm_stop(v);
		goto release;
	}
	vdrm = v;
	return 0;

release:
	devres_release_group(&pdev->dev, NULL);
unregister:
	platform_device_unregister(pdev);
	return ret;
}

static void __exit vdrm_exit(void)
{
	struct platform_device *pdev = to_platform_device(vdrm->drm.dev);

	drm_dev_unregister(&vdrm->drm);
	drm_atomic_helper_shutdown(&vdrm->drm);
	vdrm_stop(vdrm);
	devres_release_group(&pdev->dev, NULL);
	platform_device_unregister(pdev);
}

module_init(vdrm_init);
module_exit(vdrm_exit);
MODULE_DESCRIPTION("Droidspaces virtual atomic KMS display with PRIME scanout");
MODULE_LICENSE("GPL");
MODULE_IMPORT_NS(DMA_BUF);
