#ifndef UEFI_BOOT_BRIDGE_H
#define UEFI_BOOT_BRIDGE_H

#include "uefi_nvram_win32.h"
#include "../common/perf_job.h"
#include <winioctl.h>

#define BRIDGE_EFI_GLOBAL_GUID  L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"
#define BRIDGE_BOOT_DESC        L"UEFI Perf Unlocker (One-Shot)"
#define BRIDGE_EFI_REL_PATH     L"\\EFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi"

#ifndef PARTITION_SYSTEM_GUID
static const GUID BRIDGE_ESP_GPT_TYPE = {
    0xC12A7328u, 0xF81Fu, 0x11D2u, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}
};
#else
static const GUID BRIDGE_ESP_GPT_TYPE = PARTITION_SYSTEM_GUID;
#endif

typedef struct {
    int      found;
    wchar_t  vol_root[MAX_PATH];
    DWORD    part_num;
    DWORD    sector_size;
    uint64_t start_lba;
    uint64_t size_lba;
    GUID     part_guid;
} bridge_esp_info_t;

typedef struct {
    int        esp_accessible;
    int        efi_staged;
    int        pending_exists;
    int        pending_valid;
    perf_job_t pending_job;
    int        bootnext_set;
    uint16_t   bootnext_val;
    int        bootnext_ours;
    int        last_result_exists;
    char       last_result_text[4096];
} bridge_status_t;

static inline void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void wr_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static inline int bridge_get_secure_boot(int *out_enabled) {
    *out_enabled = -1;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        return 0;
    }
    DWORD val = 0, sz = sizeof(val), type = 0;
    LONG rc = RegQueryValueExW(hk, L"UEFISecureBootEnabled", NULL, &type, (LPBYTE)&val, &sz);
    RegCloseKey(hk);
    if (rc == ERROR_SUCCESS && type == REG_DWORD) {
        *out_enabled = (val != 0) ? 1 : 0;
        return 1;
    }
    return 0;
}

static inline int bridge_find_esp(bridge_esp_info_t *out) {
    memset(out, 0, sizeof(*out));
    wchar_t vol[MAX_PATH];
    HANDLE find = FindFirstVolumeW(vol, MAX_PATH);
    if (find == INVALID_HANDLE_VALUE) return 0;

    do {
        size_t vlen = wcslen(vol);
        if (vlen < 5) continue;
        wchar_t dev_path[MAX_PATH];
        wcsncpy(dev_path, vol, MAX_PATH - 1);
        dev_path[MAX_PATH - 1] = L'\0';
        if (dev_path[vlen - 1] == L'\\') dev_path[vlen - 1] = L'\0';

        HANDLE hv = CreateFileW(dev_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, 0, NULL);
        if (hv != INVALID_HANDLE_VALUE) {
            PARTITION_INFORMATION_EX pinfo;
            DWORD ret = 0;
            if (DeviceIoControl(hv, IOCTL_DISK_GET_PARTITION_INFO_EX, NULL, 0,
                                &pinfo, sizeof(pinfo), &ret, NULL)) {
                if (pinfo.PartitionStyle == PARTITION_STYLE_GPT &&
                    memcmp(&pinfo.Gpt.PartitionType, &BRIDGE_ESP_GPT_TYPE, sizeof(GUID)) == 0) {
                    DWORD bps = 512u;
                    uint8_t geom_buf[64] = {0};
                    DWORD gret = 0;
                    if (DeviceIoControl(hv, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0,
                                        geom_buf, sizeof(geom_buf), &gret, NULL)) {
                        const DISK_GEOMETRY_EX *dg = (const DISK_GEOMETRY_EX *)geom_buf;
                        if (dg->Geometry.BytesPerSector >= 512u && dg->Geometry.BytesPerSector <= 4096u) {
                            bps = dg->Geometry.BytesPerSector;
                        }
                    }
                    out->found = 1;
                    wcsncpy(out->vol_root, vol, MAX_PATH - 1);
                    out->vol_root[MAX_PATH - 1] = L'\0';
                    out->part_num = pinfo.PartitionNumber;
                    out->sector_size = bps;
                    out->start_lba = (uint64_t)(pinfo.StartingOffset.QuadPart / bps);
                    out->size_lba = (uint64_t)(pinfo.PartitionLength.QuadPart / bps);
                    out->part_guid = pinfo.Gpt.PartitionId;
                }
            }
            CloseHandle(hv);
        }
        if (out->found) break;
    } while (FindNextVolumeW(find, vol, MAX_PATH));

    FindVolumeClose(find);
    return out->found;
}

static inline int bridge_get_paired_efi_path(wchar_t *out_path, size_t cch) {
    wchar_t dir[MAX_PATH];
    if (!get_exe_dir_w(dir, MAX_PATH)) return 0;
    _snwprintf(out_path, cch, L"%s\\uefi-perf-audit.efi", dir);
    out_path[cch - 1] = L'\0';
    return GetFileAttributesW(out_path) != INVALID_FILE_ATTRIBUTES;
}

static inline int bridge_check_prereqs(nvram_log_fn_t log_cb, void *log_ctx) {
    if (!is_running_as_admin()) {
        nvram_logf(log_cb, log_ctx, "ERROR: Administrator privileges required for ESP + UEFI BootNext access.");
        return 0;
    }
    int sb = -1;
    if (bridge_get_secure_boot(&sb) && sb != 0) {
        nvram_logf(log_cb, log_ctx, "ERROR: Secure Boot is ENABLED. Disable Secure Boot in BIOS (F2) before queueing unsigned .efi.");
        return 0;
    }
    int has_bat = 0, pct = -1;
    if (!is_ac_power_online(&has_bat, &pct) || (has_bat && pct >= 0 && pct < 15)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Plug in AC power and ensure battery >= 15%% before queueing pre-boot job.");
        return 0;
    }
    DWORD perr = 0;
    if (!nvram_enable_privilege(&perr)) {
        char emsg[320];
        nvram_format_err(perr, 1, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "ERROR: %s", emsg);
        return 0;
    }
    return 1;
}

static inline int bridge_stage_efi_if_needed(const bridge_esp_info_t *esp, nvram_log_fn_t log_cb, void *log_ctx) {
    wchar_t src_path[MAX_PATH];
    if (!bridge_get_paired_efi_path(src_path, MAX_PATH)) {
        nvram_logf(log_cb, log_ctx, "ERROR: uefi-perf-audit.efi not found alongside tool.");
        return 0;
    }
    size_t slen = 0;
    uint8_t *sbuf = read_file_bytes_w(src_path, &slen);
    if (!sbuf || slen < 512) {
        if (sbuf) free(sbuf);
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to read local uefi-perf-audit.efi.");
        return 0;
    }
    char src_sha[65];
    sha256_hex(sbuf, slen, src_sha);

    wchar_t dir_efi[MAX_PATH], dir_app[MAX_PATH], dst_path[MAX_PATH];
    _snwprintf(dir_efi, MAX_PATH, L"%sEFI", esp->vol_root);
    _snwprintf(dir_app, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK", esp->vol_root);
    _snwprintf(dst_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi", esp->vol_root);

    size_t dlen = 0;
    uint8_t *dbuf = read_file_bytes_w(dst_path, &dlen);
    if (dbuf) {
        char dst_sha[65];
        sha256_hex(dbuf, dlen, dst_sha);
        free(dbuf);
        if (dlen == slen && strcmp(src_sha, dst_sha) == 0) {
            free(sbuf);
            nvram_logf(log_cb, log_ctx, "[Bridge] ESP uefi-perf-audit.efi already up-to-date (%zu B).", slen);
            return 1;
        }
    }

    ensure_dir_w(dir_efi);
    if (!ensure_dir_w(dir_app) || !write_file_bytes_w(dst_path, sbuf, slen)) {
        free(sbuf);
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to stage uefi-perf-audit.efi to ESP.");
        return 0;
    }

    size_t rlen = 0;
    uint8_t *rb = read_file_bytes_w(dst_path, &rlen);
    int match = (rb && rlen == slen && memcmp(rb, sbuf, slen) == 0);
    if (rb) free(rb);
    free(sbuf);
    if (!match) {
        nvram_logf(log_cb, log_ctx, "ERROR: Staged ESP binary readback verification failed.");
        return 0;
    }
    nvram_logf(log_cb, log_ctx, "[Bridge] Staged uefi-perf-audit.efi (%zu B, SHA-256: %.16s...)", slen, src_sha);
    return 1;
}

static inline size_t bridge_build_load_option(const bridge_esp_info_t *esp, uint8_t *out, size_t cap) {
    size_t desc_bytes = (wcslen(BRIDGE_BOOT_DESC) + 1u) * 2u;
    size_t path_bytes = (wcslen(BRIDGE_EFI_REL_PATH) + 1u) * 2u;
    size_t hd_node_len = 42u;
    size_t fp_node_len = 4u + path_bytes;
    size_t end_node_len = 4u;
    size_t fplist_len = hd_node_len + fp_node_len + end_node_len;
    size_t total = 6u + desc_bytes + fplist_len;
    if (total > cap) return 0;

    memset(out, 0, total);
    wr_le32(out + 0, 1u); /* LOAD_OPTION_ACTIVE */
    wr_le16(out + 4, (uint16_t)fplist_len);
    memcpy(out + 6, BRIDGE_BOOT_DESC, desc_bytes);

    uint8_t *dp = out + 6 + desc_bytes;
    /* Media HD Device Path (Type 4, SubType 1, Length 42) */
    dp[0] = 0x04; dp[1] = 0x01; wr_le16(dp + 2, 42u);
    wr_le32(dp + 4, esp->part_num);
    wr_le64(dp + 8, esp->start_lba);
    wr_le64(dp + 16, esp->size_lba);
    memcpy(dp + 24, &esp->part_guid, 16);
    dp[40] = 0x02; /* MBRType = GPT */
    dp[41] = 0x02; /* SignatureType = GUID */
    dp += hd_node_len;

    /* File Path Media Device Path (Type 4, SubType 4) */
    dp[0] = 0x04; dp[1] = 0x04; wr_le16(dp + 2, (uint16_t)fp_node_len);
    memcpy(dp + 4, BRIDGE_EFI_REL_PATH, path_bytes);
    dp += fp_node_len;

    /* End Entire Device Path (Type 0x7F, SubType 0xFF, Length 4) */
    dp[0] = 0x7F; dp[1] = 0xFF; wr_le16(dp + 2, 4u);
    return total;
}

static inline int bridge_set_bootnext_entry(const bridge_esp_info_t *esp, uint16_t *out_boot_id,
                                            nvram_log_fn_t log_cb, void *log_ctx) {
    fn_get_fw_var_ex_t get_ex = NULL;
    fn_set_fw_var_ex_t set_ex = NULL;
    if (!nvram_resolve_apis(&get_ex, &set_ex)) return 0;

    uint8_t load_opt[512];
    size_t load_opt_len = bridge_build_load_option(esp, load_opt, sizeof(load_opt));
    if (load_opt_len == 0) {
        nvram_logf(log_cb, log_ctx, "ERROR: Load option buffer overflow.");
        return 0;
    }

    int chosen = -1;
    int first_free = -1;
    uint8_t tmp[512];
    int already_matches = 0;

    for (int id = 0x0050; id <= 0x005F; ++id) {
        wchar_t bname[16];
        _snwprintf(bname, 16, L"Boot%04X", id);
        DWORD attrs = 0;
        SetLastError(ERROR_SUCCESS);
        DWORD sz = get_ex(bname, BRIDGE_EFI_GLOBAL_GUID, tmp, sizeof(tmp), &attrs);
        if (sz == 0) {
            if (first_free < 0) first_free = id;
            continue;
        }
        size_t desc_bytes = (wcslen(BRIDGE_BOOT_DESC) + 1u) * 2u;
        if (sz >= 6u + desc_bytes && memcmp(tmp + 6, BRIDGE_BOOT_DESC, desc_bytes) == 0) {
            chosen = id;
            if (sz == load_opt_len && memcmp(tmp, load_opt, load_opt_len) == 0) {
                already_matches = 1;
            }
            break;
        }
    }

    if (chosen < 0) chosen = first_free;
    if (chosen < 0) {
        nvram_logf(log_cb, log_ctx, "ERROR: No free UEFI Boot0050..Boot005F slots found.");
        return 0;
    }

    wchar_t bname[16];
    _snwprintf(bname, 16, L"Boot%04X", chosen);

    if (!already_matches) {
        SetLastError(ERROR_SUCCESS);
        if (!set_ex(bname, BRIDGE_EFI_GLOBAL_GUID, load_opt, (DWORD)load_opt_len, 7u)) {
            char emsg[320];
            nvram_format_err(GetLastError(), 1, emsg, sizeof(emsg));
            nvram_logf(log_cb, log_ctx, "ERROR: Failed to write %ls: %s", bname, emsg);
            return 0;
        }
        DWORD rb_attrs = 0;
        DWORD rb_sz = get_ex(bname, BRIDGE_EFI_GLOBAL_GUID, tmp, sizeof(tmp), &rb_attrs);
        if (rb_sz != load_opt_len || memcmp(tmp, load_opt, load_opt_len) != 0) {
            nvram_logf(log_cb, log_ctx, "ERROR: Readback mismatch on %ls.", bname);
            return 0;
        }
        nvram_logf(log_cb, log_ctx, "[Bridge] Registered %ls -> \"%ls\"", bname, BRIDGE_BOOT_DESC);
    }

    uint16_t bn = (uint16_t)chosen;
    SetLastError(ERROR_SUCCESS);
    if (!set_ex(L"BootNext", BRIDGE_EFI_GLOBAL_GUID, &bn, sizeof(bn), 7u)) {
        char emsg[320];
        nvram_format_err(GetLastError(), 1, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to write BootNext: %s", emsg);
        return 0;
    }

    uint16_t bn_rb = 0xFFFFu;
    DWORD bn_attrs = 0;
    DWORD bn_sz = get_ex(L"BootNext", BRIDGE_EFI_GLOBAL_GUID, &bn_rb, sizeof(bn_rb), &bn_attrs);
    if (bn_sz != sizeof(bn) || bn_rb != bn) {
        nvram_logf(log_cb, log_ctx, "ERROR: BootNext readback mismatch.");
        return 0;
    }
    if (out_boot_id) *out_boot_id = bn;
    nvram_logf(log_cb, log_ctx, "[Bridge] Armed one-shot UEFI BootNext = 0x%04X (BootOrder untouched).", bn);
    return 1;
}

static inline int bridge_clear_bootnext(nvram_log_fn_t log_cb, void *log_ctx) {
    DWORD perr = 0;
    if (!nvram_enable_privilege(&perr)) return 0;
    fn_get_fw_var_ex_t get_ex = NULL;
    fn_set_fw_var_ex_t set_ex = NULL;
    if (!nvram_resolve_apis(&get_ex, &set_ex)) return 0;

    SetLastError(ERROR_SUCCESS);
    if (!set_ex(L"BootNext", BRIDGE_EFI_GLOBAL_GUID, NULL, 0, 7u)) {
        DWORD err = GetLastError();
        if (err != ERROR_ENVVAR_NOT_FOUND) {
            char emsg[320];
            nvram_format_err(err, 1, emsg, sizeof(emsg));
            nvram_logf(log_cb, log_ctx, "[Bridge] Could not clear BootNext: %s", emsg);
            return 0;
        }
    }
    nvram_logf(log_cb, log_ctx, "[Bridge] Cleared UEFI BootNext.");
    return 1;
}

static inline int bridge_backup_touched_varstores(const hii_parse_result_t *res,
                                                  const nvram_change_req_t *reqs, size_t req_cnt,
                                                  const wchar_t *backup_dir,
                                                  nvram_log_fn_t log_cb, void *log_ctx) {
    int touched[HII_MAX_VARSTORES] = {0};
    for (size_t i = 0; i < req_cnt; ++i) {
        const hii_knob_t *k = &res->knobs[reqs[i].id];
        if (k->found && k->varstore_idx >= 0 && k->varstore_idx < HII_MAX_VARSTORES) {
            touched[k->varstore_idx] = 1;
        }
    }
    smbios_info_t sm;
    read_smbios_info(&sm);
    uint8_t *buf = (uint8_t *)malloc(NVRAM_MAX_VAR_BYTES);
    if (!buf) return 0;

    for (size_t v = 0; v < res->varstore_count; ++v) {
        if (!touched[v]) continue;
        DWORD sz = 0, attrs = 0, err = 0;
        if (nvram_read_varstore(&res->varstores[v], buf, NVRAM_MAX_VAR_BYTES, &sz, &attrs, &err)) {
            nvram_ensure_stock_backup(backup_dir, &sm, &res->varstores[v], buf, sz, attrs, log_cb, log_ctx);
        }
    }
    free(buf);
    return 1;
}

static inline int bridge_queue_apply(const hii_parse_result_t *res,
                                     const nvram_change_req_t *reqs, size_t req_cnt,
                                     const wchar_t *backup_dir,
                                     nvram_log_fn_t log_cb, void *log_ctx) {
    if (!reqs || req_cnt == 0 || req_cnt > PERF_JOB_MAX_OPS) {
        nvram_logf(log_cb, log_ctx, "ERROR: Invalid change count (%zu).", req_cnt);
        return 0;
    }
    if (!bridge_check_prereqs(log_cb, log_ctx)) return 0;

    perf_job_t job;
    memset(&job, 0, sizeof(job));
    job.magic = PERF_JOB_MAGIC;
    job.version = PERF_JOB_VERSION;
    job.action = PERF_JOB_ACTION_APPLY;

    smbios_info_t sm;
    read_smbios_info(&sm);
    strncpy(job.bios_version, sm.bios_version, sizeof(job.bios_version) - 1);

    for (size_t i = 0; i < req_cnt; ++i) {
        if ((int)reqs[i].id < 0 || (int)reqs[i].id >= (int)KNOB_COUNT) return 0;
        const hii_knob_t *k = &res->knobs[reqs[i].id];
        if (!k->found || k->varstore_idx < 0 || !k->safe_writable || !hii_knob_opt_valid(k, reqs[i].new_val)) {
            nvram_logf(log_cb, log_ctx, "ERROR: Invalid value or read-only knob requested (%s = %u).",
                       k->prompt[0] ? k->prompt : "?", reqs[i].new_val);
            return 0;
        }
        const hii_varstore_t *vs = &res->varstores[k->varstore_idx];
        perf_job_op_t *op = &job.ops[job.op_count++];
        op->knob_id = (uint32_t)reqs[i].id;
        op->expected_off = k->var_offset;
        op->new_val = reqs[i].new_val;
        op->width_bytes = k->width_bytes;
        strncpy(op->varstore, vs->name, sizeof(op->varstore) - 1);
    }
    job.fnv1a_32 = perf_job_calc_checksum(&job);

    bridge_backup_touched_varstores(res, reqs, req_cnt, backup_dir, log_cb, log_ctx);

    bridge_esp_info_t esp;
    if (!bridge_find_esp(&esp)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Could not locate GPT EFI System Partition.");
        return 0;
    }
    if (!bridge_stage_efi_if_needed(&esp, log_cb, log_ctx)) return 0;

    wchar_t job_path[MAX_PATH];
    _snwprintf(job_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\pending.bin", esp.vol_root);
    if (!write_file_bytes_w(job_path, &job, sizeof(job))) {
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to write %ls", job_path);
        return 0;
    }
    size_t rlen = 0;
    uint8_t *rb = read_file_bytes_w(job_path, &rlen);
    int job_ok = (rb && rlen == sizeof(job) && memcmp(rb, &job, sizeof(job)) == 0);
    if (rb) free(rb);
    if (!job_ok) {
        DeleteFileW(job_path);
        nvram_logf(log_cb, log_ctx, "ERROR: Readback verification of pending.bin failed.");
        return 0;
    }
    nvram_logf(log_cb, log_ctx, "[Bridge] Queued pending.bin (APPLY, %u ops, checksum verified).", job.op_count);

    uint16_t boot_id = 0;
    if (!bridge_set_bootnext_entry(&esp, &boot_id, log_cb, log_ctx)) {
        DeleteFileW(job_path);
        return 0;
    }
    return 1;
}

static inline int bridge_queue_simple_action(uint32_t action, const char *label,
                                             nvram_log_fn_t log_cb, void *log_ctx) {
    if (!bridge_check_prereqs(log_cb, log_ctx)) return 0;

    perf_job_t job;
    memset(&job, 0, sizeof(job));
    job.magic = PERF_JOB_MAGIC;
    job.version = PERF_JOB_VERSION;
    job.action = action;
    job.op_count = 0;
    smbios_info_t sm;
    read_smbios_info(&sm);
    strncpy(job.bios_version, sm.bios_version, sizeof(job.bios_version) - 1);
    job.fnv1a_32 = perf_job_calc_checksum(&job);

    bridge_esp_info_t esp;
    if (!bridge_find_esp(&esp)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Could not locate GPT EFI System Partition.");
        return 0;
    }
    if (!bridge_stage_efi_if_needed(&esp, log_cb, log_ctx)) return 0;

    wchar_t job_path[MAX_PATH];
    _snwprintf(job_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\pending.bin", esp.vol_root);
    if (!write_file_bytes_w(job_path, &job, sizeof(job))) {
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to write %ls", job_path);
        return 0;
    }
    size_t rlen = 0;
    uint8_t *rb = read_file_bytes_w(job_path, &rlen);
    int job_ok = (rb && rlen == sizeof(job) && memcmp(rb, &job, sizeof(job)) == 0);
    if (rb) free(rb);
    if (!job_ok) {
        DeleteFileW(job_path);
        nvram_logf(log_cb, log_ctx, "ERROR: Readback verification of pending.bin failed.");
        return 0;
    }
    nvram_logf(log_cb, log_ctx, "[Bridge] Queued pending.bin (%s).", label);

    uint16_t boot_id = 0;
    if (!bridge_set_bootnext_entry(&esp, &boot_id, log_cb, log_ctx)) {
        DeleteFileW(job_path);
        return 0;
    }
    return 1;
}

static inline int bridge_queue_restore(nvram_log_fn_t log_cb, void *log_ctx) {
    return bridge_queue_simple_action(PERF_JOB_ACTION_RESTORE, "RESTORE STOCK PerfBak_*", log_cb, log_ctx);
}

static inline int bridge_queue_imc_audit(nvram_log_fn_t log_cb, void *log_ctx) {
    return bridge_queue_simple_action(PERF_JOB_ACTION_AUDIT_IMC, "READ-ONLY INTEL IMC / MCHBAR AUDIT", log_cb, log_ctx);
}

static inline int bridge_cancel_pending(nvram_log_fn_t log_cb, void *log_ctx) {
    if (!is_running_as_admin()) {
        nvram_logf(log_cb, log_ctx, "ERROR: Administrator privileges required.");
        return 0;
    }
    bridge_esp_info_t esp;
    if (bridge_find_esp(&esp)) {
        wchar_t job_path[MAX_PATH];
        _snwprintf(job_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\pending.bin", esp.vol_root);
        if (DeleteFileW(job_path)) {
            nvram_logf(log_cb, log_ctx, "[Bridge] Removed pending.bin from ESP.");
        } else {
            nvram_logf(log_cb, log_ctx, "[Bridge] No pending.bin on ESP.");
        }
    }
    return bridge_clear_bootnext(log_cb, log_ctx);
}

static inline void bridge_get_status(bridge_status_t *out) {
    memset(out, 0, sizeof(*out));
    bridge_esp_info_t esp;
    if (bridge_find_esp(&esp)) {
        wchar_t probe_dir[MAX_PATH];
        _snwprintf(probe_dir, MAX_PATH, L"%sEFI", esp.vol_root);
        if (GetFileAttributesW(probe_dir) != INVALID_FILE_ATTRIBUTES) {
            out->esp_accessible = 1;
        }
        wchar_t efi_path[MAX_PATH], job_path[MAX_PATH], res_path[MAX_PATH];
        _snwprintf(efi_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi", esp.vol_root);
        _snwprintf(job_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\pending.bin", esp.vol_root);
        _snwprintf(res_path, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\last-result.txt", esp.vol_root);

        if (GetFileAttributesW(efi_path) != INVALID_FILE_ATTRIBUTES) out->efi_staged = 1;

        size_t jlen = 0;
        uint8_t *jbuf = read_file_bytes_w(job_path, &jlen);
        if (jbuf) {
            out->pending_exists = 1;
            if (jlen == sizeof(perf_job_t)) {
                memcpy(&out->pending_job, jbuf, sizeof(perf_job_t));
                out->pending_valid = perf_job_validate(&out->pending_job);
            }
            free(jbuf);
        }

        size_t rlen = 0;
        uint8_t *rbuf = read_file_bytes_w(res_path, &rlen);
        if (rbuf) {
            out->last_result_exists = 1;
            size_t take = (rlen < sizeof(out->last_result_text) - 1) ? rlen : (sizeof(out->last_result_text) - 1);
            memcpy(out->last_result_text, rbuf, take);
            out->last_result_text[take] = '\0';
            free(rbuf);
        }
    }

    DWORD perr = 0;
    if (nvram_enable_privilege(&perr)) {
        fn_get_fw_var_ex_t get_ex = NULL;
        fn_set_fw_var_ex_t set_ex = NULL;
        if (nvram_resolve_apis(&get_ex, &set_ex)) {
            uint16_t bn = 0;
            DWORD attrs = 0;
            DWORD sz = get_ex(L"BootNext", BRIDGE_EFI_GLOBAL_GUID, &bn, sizeof(bn), &attrs);
            if (sz == sizeof(bn)) {
                out->bootnext_set = 1;
                out->bootnext_val = bn;
                wchar_t bname[16];
                _snwprintf(bname, 16, L"Boot%04X", bn);
                uint8_t opt[512];
                DWORD osz = get_ex(bname, BRIDGE_EFI_GLOBAL_GUID, opt, sizeof(opt), &attrs);
                size_t desc_bytes = (wcslen(BRIDGE_BOOT_DESC) + 1u) * 2u;
                if (osz >= 6u + desc_bytes && memcmp(opt + 6, BRIDGE_BOOT_DESC, desc_bytes) == 0) {
                    out->bootnext_ours = 1;
                }
            }
        }
    }
}

static inline int bridge_reboot_windows(nvram_log_fn_t log_cb, void *log_ctx) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        nvram_logf(log_cb, log_ctx, "ERROR: OpenProcessToken failed for reboot.");
        return 0;
    }
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid)) {
        CloseHandle(tok);
        nvram_logf(log_cb, log_ctx, "ERROR: LookupPrivilegeValueW(SeShutdownPrivilege) failed.");
        return 0;
    }
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(ERROR_SUCCESS);
    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(tok);
    if (err != ERROR_SUCCESS) {
        nvram_logf(log_cb, log_ctx, "ERROR: Could not enable SeShutdownPrivilege (err=%lu).", (unsigned long)err);
        return 0;
    }

    if (InitiateSystemShutdownExW(NULL, NULL, 0, FALSE, TRUE,
                                  SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_RECONFIG)) {
        return 1;
    }
    if (ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG,
                      SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_RECONFIG)) {
        return 1;
    }
    nvram_logf(log_cb, log_ctx, "ERROR: Windows reboot call failed (err=%lu). Please restart manually.",
               (unsigned long)GetLastError());
    return 0;
}

#endif /* UEFI_BOOT_BRIDGE_H */
