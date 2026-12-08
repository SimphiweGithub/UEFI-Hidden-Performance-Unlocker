/*
 * perf_job.h - Shared One-Shot Pre-Boot Job Protocol (Windows <-> UEFI)
 *
 * Written by Windows CLI/GUI to \EFI\UEFI-PERF-UNLOCK\pending.bin and
 * immediately consumed + deleted by uefi-perf-audit.efi on boot (preventing
 * any possibility of a boot loop).
 */

#ifndef PERF_JOB_H
#define PERF_JOB_H

#include <stdint.h>
#include <stddef.h>

#define PERF_JOB_MAGIC          0x4A465250u /* "PRFJ" */
#define PERF_JOB_VERSION        1u
#define PERF_JOB_MAX_OPS        32u

#define PERF_JOB_ACTION_APPLY     1u
#define PERF_JOB_ACTION_RESTORE   2u
#define PERF_JOB_ACTION_AUDIT_IMC 3u

typedef struct {
    uint32_t knob_id;
    uint16_t expected_off;
    uint16_t new_val;
    uint8_t  width_bytes;
    uint8_t  pad[3];
    char     varstore[32];
} perf_job_op_t;

typedef struct {
    uint32_t      magic;
    uint32_t      version;
    uint32_t      action;
    uint32_t      op_count;
    char          bios_version[64];
    perf_job_op_t ops[PERF_JOB_MAX_OPS];
    uint32_t      fnv1a_32;
} perf_job_t;

static inline uint32_t perf_job_calc_checksum(const perf_job_t *job) {
    const uint8_t *p = (const uint8_t *)job;
    size_t len = offsetof(perf_job_t, fnv1a_32);
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static inline int perf_job_validate(const perf_job_t *job) {
    if (!job) return 0;
    if (job->magic != PERF_JOB_MAGIC || job->version != PERF_JOB_VERSION) return 0;
    if (job->action != PERF_JOB_ACTION_APPLY &&
        job->action != PERF_JOB_ACTION_RESTORE &&
        job->action != PERF_JOB_ACTION_AUDIT_IMC) return 0;
    if (job->op_count > PERF_JOB_MAX_OPS) return 0;
    if (job->action == PERF_JOB_ACTION_APPLY && job->op_count == 0) return 0;
    if (perf_job_calc_checksum(job) != job->fnv1a_32) return 0;
    return 1;
}

#endif /* PERF_JOB_H */
