/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* (C) COPYRIGHT 2023 ARM Limited. All rights reserved. */

#ifndef _MALI_KBASE_GPU_METRICS_H_
#define _MALI_KBASE_GPU_METRICS_H_

#include <linux/ktime.h>

struct kbase_context;
struct kbase_device;
struct kbase_jd_atom;

#if IS_ENABLED(CONFIG_MALI_TRACE_POWER_GPU_WORK_PERIOD)
void kbase_gpu_metrics_init(struct kbase_device *kbdev);
void kbase_gpu_metrics_term(struct kbase_device *kbdev);
void kbase_gpu_metrics_ctx_init(struct kbase_context *kctx);
void kbase_gpu_metrics_ctx_term(struct kbase_context *kctx);

/* Job hooks require hwaccess_lock. A NULL timestamp uses the submit or current time. */
void kbase_gpu_metrics_job_start(struct kbase_jd_atom *katom, const ktime_t *timestamp);
void kbase_gpu_metrics_job_stop(struct kbase_jd_atom *katom, const ktime_t *timestamp);
#else
static inline void kbase_gpu_metrics_init(struct kbase_device *kbdev) { }
static inline void kbase_gpu_metrics_term(struct kbase_device *kbdev) { }
static inline void kbase_gpu_metrics_ctx_init(struct kbase_context *kctx) { }
static inline void kbase_gpu_metrics_ctx_term(struct kbase_context *kctx) { }
static inline void kbase_gpu_metrics_job_start(struct kbase_jd_atom *katom,
					      const ktime_t *timestamp) { }
static inline void kbase_gpu_metrics_job_stop(struct kbase_jd_atom *katom,
					     const ktime_t *timestamp) { }
#endif

#endif /* _MALI_KBASE_GPU_METRICS_H_ */
