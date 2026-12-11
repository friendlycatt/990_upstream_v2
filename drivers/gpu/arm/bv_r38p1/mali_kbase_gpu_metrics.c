// SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note
/*
 * (C) COPYRIGHT 2023 ARM Limited. All rights reserved.
 *
 * Adapted from the r49p0 Job Manager GPU work-period accounting.
 */

#include <linux/cred.h>
#include <linux/user_namespace.h>
#include <mali_kbase.h>
#include <mali_kbase_gpu_metrics.h>

#define CREATE_TRACE_POINTS
#include "mali_power_gpu_work_period_trace.h"

#define GPU_WORK_PERIOD_INTERVAL_MS 500

/* A single record covers all contexts with this UID, even across processes. */
struct kbase_gpu_metrics_uid {
	struct list_head link;
	struct list_head active_link;
	u64 start_ns;
	u32 uid;
	unsigned int contexts;
	unsigned int active_slots;
};

static void report_work_period(struct kbase_device *kbdev,
			       struct kbase_gpu_metrics_uid *uid, u64 end_ns)
{
	u64 start_ns = uid->start_ns;

	/* Two completions can share an IRQ timestamp. Don't fabricate a period. */
	if (end_ns <= start_ns)
		return;
	uid->start_ns = end_ns;
	if (!trace_gpu_work_period_enabled())
		return;

	/* If the timer was delayed, bound the backlog and each reported period. */
	if (unlikely(end_ns - start_ns > 2ULL * NSEC_PER_SEC))
		start_ns = end_ns - 2ULL * NSEC_PER_SEC;
	while (end_ns - start_ns > NSEC_PER_SEC) {
		trace_gpu_work_period(kbdev->id, uid->uid, start_ns,
				      start_ns + NSEC_PER_SEC, NSEC_PER_SEC);
		start_ns += NSEC_PER_SEC;
	}
	trace_gpu_work_period(kbdev->id, uid->uid, start_ns, end_ns, end_ns - start_ns);
}

static enum hrtimer_restart gpu_metrics_timer(struct hrtimer *timer)
{
	struct kbase_gpu_metrics *metrics = container_of(timer, struct kbase_gpu_metrics, timer);
	struct kbase_device *kbdev = container_of(metrics, struct kbase_device, gpu_metrics);
	struct kbase_gpu_metrics_uid *uid;
	enum hrtimer_restart restart = HRTIMER_NORESTART;
	unsigned long flags;
	u64 now;

	spin_lock_irqsave(&kbdev->hwaccess_lock, flags);
	if (list_empty(&metrics->active_uids)) {
		metrics->timer_running = false;
	} else {
		now = ktime_get_raw_ns();
		list_for_each_entry(uid, &metrics->active_uids, active_link)
			report_work_period(kbdev, uid, now);
		hrtimer_forward_now(timer, ms_to_ktime(GPU_WORK_PERIOD_INTERVAL_MS));
		restart = HRTIMER_RESTART;
	}
	spin_unlock_irqrestore(&kbdev->hwaccess_lock, flags);
	return restart;
}

void kbase_gpu_metrics_init(struct kbase_device *kbdev)
{
	struct kbase_gpu_metrics *metrics = &kbdev->gpu_metrics;

	INIT_LIST_HEAD(&metrics->uids);
	INIT_LIST_HEAD(&metrics->active_uids);
	hrtimer_init(&metrics->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	metrics->timer.function = gpu_metrics_timer;
}

void kbase_gpu_metrics_term(struct kbase_device *kbdev)
{
	struct kbase_gpu_metrics *metrics = &kbdev->gpu_metrics;

	hrtimer_cancel(&metrics->timer);
	WARN_ON_ONCE(!list_empty(&metrics->uids));
	WARN_ON_ONCE(!list_empty(&metrics->active_uids));
}

void kbase_gpu_metrics_ctx_init(struct kbase_context *kctx)
{
	struct kbase_device *kbdev = kctx->kbdev;
	struct kbase_gpu_metrics_uid *uid, *new_uid;
	unsigned long flags;
	u32 aid;

	if (!kctx->filp)
		return;

	aid = from_kuid(&init_user_ns, current_euid());
	/* Telemetry allocation failure must not prevent a GPU context from opening. */
	new_uid = kzalloc(sizeof(*new_uid), GFP_KERNEL);
	spin_lock_irqsave(&kbdev->hwaccess_lock, flags);
	list_for_each_entry(uid, &kbdev->gpu_metrics.uids, link) {
		if (uid->uid == aid)
			goto found;
	}
	uid = new_uid;
	if (!uid)
		goto unlock;
	new_uid = NULL;
	uid->uid = aid;
	list_add(&uid->link, &kbdev->gpu_metrics.uids);
found:
	uid->contexts++;
	kctx->gpu_metrics_uid = uid;
unlock:
	spin_unlock_irqrestore(&kbdev->hwaccess_lock, flags);
	kfree(new_uid);
}

void kbase_gpu_metrics_ctx_term(struct kbase_context *kctx)
{
	struct kbase_device *kbdev = kctx->kbdev;
	struct kbase_gpu_metrics *metrics = &kbdev->gpu_metrics;
	struct kbase_gpu_metrics_uid *uid = kctx->gpu_metrics_uid;
	unsigned long flags;
	unsigned int slot;

	if (!uid)
		return;

	spin_lock_irqsave(&kbdev->hwaccess_lock, flags);
	/* Jobs should have been flushed; discard stale tracking before freeing the context. */
	for (slot = 0; slot < ARRAY_SIZE(metrics->running); slot++) {
		struct kbase_jd_atom *katom = metrics->running[slot];

		if (WARN_ON_ONCE(katom && katom->kctx == kctx)) {
			metrics->running[slot] = NULL;
			if (--uid->active_slots == 0)
				list_del(&uid->active_link);
		}
	}
	kctx->gpu_metrics_uid = NULL;
	if (--uid->contexts == 0) {
		if (WARN_ON_ONCE(uid->active_slots))
			list_del(&uid->active_link);
		list_del(&uid->link);
	} else {
		uid = NULL;
	}
	spin_unlock_irqrestore(&kbdev->hwaccess_lock, flags);
	kfree(uid);
}

void kbase_gpu_metrics_job_start(struct kbase_jd_atom *katom, const ktime_t *timestamp)
{
	struct kbase_device *kbdev = katom->kctx->kbdev;
	struct kbase_gpu_metrics *metrics = &kbdev->gpu_metrics;
	struct kbase_gpu_metrics_uid *uid = katom->kctx->gpu_metrics_uid;
	unsigned int slot = katom->slot_nr;
	u64 start_ns;

	lockdep_assert_held(&kbdev->hwaccess_lock);
	if (!uid || kbase_jd_katom_is_protected(katom) || metrics->running[slot])
		return;

	metrics->running[slot] = katom;
	if (uid->active_slots++ == 0) {
		start_ns = ktime_to_ns(katom->start_timestamp);
		if (timestamp)
			start_ns = max_t(u64, start_ns, ktime_to_ns(*timestamp));
		/* Never start before the preceding period for the same UID ended. */
		uid->start_ns = max(uid->start_ns, start_ns);
		list_add(&uid->active_link, &metrics->active_uids);
	}
	if (!metrics->timer_running) {
		metrics->timer_running = true;
		hrtimer_start(&metrics->timer, ms_to_ktime(GPU_WORK_PERIOD_INTERVAL_MS),
			      HRTIMER_MODE_REL);
	}
}

void kbase_gpu_metrics_job_stop(struct kbase_jd_atom *katom, const ktime_t *timestamp)
{
	struct kbase_device *kbdev = katom->kctx->kbdev;
	struct kbase_gpu_metrics *metrics = &kbdev->gpu_metrics;
	struct kbase_gpu_metrics_uid *uid = katom->kctx->gpu_metrics_uid;
	unsigned int slot = katom->slot_nr;
	u64 end_ns;

	lockdep_assert_held(&kbdev->hwaccess_lock);
	if (metrics->running[slot] != katom)
		return;

	metrics->running[slot] = NULL;
	if (--uid->active_slots == 0) {
		end_ns = timestamp ? (u64)ktime_to_ns(*timestamp) : ktime_get_raw_ns();
		report_work_period(kbdev, uid, end_ns);
		list_del(&uid->active_link);
	}
}
