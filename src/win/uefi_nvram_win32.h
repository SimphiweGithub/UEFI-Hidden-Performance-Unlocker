#ifndef UEFI_NVRAM_WIN32_H
#define UEFI_NVRAM_WIN32_H

#include "common_win32.h"
#include "../common/hii_ifr_parser.h"

#define NVRAM_MAX_VAR_BYTES 8192u

typedef void (*nvram_log_fn_t)(void *ctx, const char *line);

typedef DWORD (WINAPI *fn_get_fw_var_ex_t)(LPCWSTR name, LPCWSTR guid, PVOID buf, DWORD size, PDWORD attrs);
typedef BOOL  (WINAPI *fn_set_fw_var_ex_t)(LPCWSTR name, LPCWSTR guid, PVOID buf, DWORD size, DWORD attrs);

typedef struct {
    int      loaded[HII_MAX_VARSTORES];
    DWORD    size[HII_MAX_VARSTORES];
    DWORD    attrs[HII_MAX_VARSTORES];
    DWORD    err[HII_MAX_VARSTORES];
    uint8_t  data[HII_MAX_VARSTORES][NVRAM_MAX_VAR_BYTES];
    int      knob_valid[KNOB_COUNT];
    uint64_t knob_val[KNOB_COUNT];
    int      any_loaded;
    int      priv_ok;
    DWORD    priv_err;
} nvram_live_state_t;

typedef struct {
    hii_knob_id_t id;
    uint16_t      new_val;
} nvram_change_req_t;

static inline void nvram_logf(nvram_log_fn_t cb, void *ctx, const char *fmt, ...) {
    if (!cb) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    cb(ctx, buf);
}

static inline void nvram_ascii_to_wstr(const char *src, wchar_t *dst, size_t max_cch) {
    if (!dst || max_cch == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < max_cch) {
            dst[i] = (wchar_t)(unsigned char)src[i];
            ++i;
        }
    }
    dst[i] = L'\0';
}

static inline void hii_guid_to_wstr(const hii_guid_t *g, wchar_t out[40]) {
    _snwprintf(out, 40,
               L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
               g->a, g->b, g->c,
               g->d[0], g->d[1], g->d[2], g->d[3],
               g->d[4], g->d[5], g->d[6], g->d[7]);
    out[39] = L'\0';
}

static inline int nvram_resolve_apis(fn_get_fw_var_ex_t *out_get, fn_set_fw_var_ex_t *out_set) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) k32 = LoadLibraryW(L"kernel32.dll");
    if (!k32) return 0;
    *out_get = (fn_get_fw_var_ex_t)(void *)GetProcAddress(k32, "GetFirmwareEnvironmentVariableExW");
    *out_set = (fn_set_fw_var_ex_t)(void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableExW");
    return (*out_get != NULL && *out_set != NULL) ? 1 : 0;
}

static inline int nvram_enable_privilege(DWORD *out_err) {
    if (out_err) *out_err = 0;
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        if (out_err) *out_err = GetLastError();
        return 0;
    }
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, L"SeSystemEnvironmentPrivilege", &luid)) {
        if (out_err) *out_err = GetLastError();
        CloseHandle(tok);
        return 0;
    }
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    SetLastError(ERROR_SUCCESS);
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(tok);
    if (!ok || err != ERROR_SUCCESS) {
        if (out_err) *out_err = err ? err : ERROR_PRIVILEGE_NOT_HELD;
        return 0;
    }
    return 1;
}

static inline void nvram_format_err(DWORD err, int is_write, char *out, size_t out_sz) {
    char msg[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   msg, sizeof(msg) - 1, NULL);
    size_t len = strlen(msg);
    while (len > 0 && (msg[len - 1] == '\r' || msg[len - 1] == '\n' || msg[len - 1] == ' ')) {
        msg[--len] = '\0';
    }
    const char *hint = "";
    if (err == ERROR_PRIVILEGE_NOT_HELD || err == ERROR_NOT_ALL_ASSIGNED ||
        (!is_running_as_admin() && err == ERROR_ACCESS_DENIED)) {
        hint = "Run as Administrator (SeSystemEnvironmentPrivilege required).";
    } else if (is_write && (err == ERROR_ACCESS_DENIED || err == ERROR_WRITE_PROTECT ||
                            err == ERROR_INVALID_FUNCTION || err == ERROR_WRITE_FAULT ||
                            err == ERROR_NOT_SUPPORTED)) {
        hint = "Firmware locks runtime writes at UEFI EndOfDxe (VariableLock). Use Queue / Apply & Reboot Pre-Boot Bridge.";
    } else if (err == ERROR_ENVVAR_NOT_FOUND) {
        hint = "Variable not present/exposed in UEFI runtime services.";
    }
    if (hint[0]) {
        snprintf(out, out_sz, "Win32 error %lu (%s) - %s", (unsigned long)err, msg[0] ? msg : "unknown", hint);
    } else {
        snprintf(out, out_sz, "Win32 error %lu (%s)", (unsigned long)err, msg[0] ? msg : "unknown");
    }
    out[out_sz - 1] = '\0';
}

static inline int nvram_ensure_dir_tree_w(const wchar_t *dir) {
    if (!dir || !dir[0]) return 0;
    wchar_t tmp[MAX_PATH];
    wcsncpy(tmp, dir, MAX_PATH - 1);
    tmp[MAX_PATH - 1] = L'\0';
    for (wchar_t *p = tmp; *p; ++p) {
        if (*p == L'\\' || *p == L'/') {
            if (p != tmp && !(p - tmp == 2 && tmp[1] == L':')) {
                wchar_t saved = *p;
                *p = L'\0';
                CreateDirectoryW(tmp, NULL);
                *p = saved;
            }
        }
    }
    return ensure_dir_w(tmp);
}

static inline int nvram_get_default_paths(wchar_t *cache_path, size_t cch_cache,
                                          wchar_t *backup_dir, size_t cch_bak) {
    wchar_t dir[MAX_PATH];
    if (!get_exe_dir_w(dir, MAX_PATH)) return 0;
    if (cache_path && cch_cache > 0) {
        _snwprintf(cache_path, cch_cache, L"%s\\hii-map.bin", dir);
        cache_path[cch_cache - 1] = L'\0';
    }
    if (backup_dir && cch_bak > 0) {
        _snwprintf(backup_dir, cch_bak, L"%s\\backups\\stock", dir);
        backup_dir[cch_bak - 1] = L'\0';
    }
    return 1;
}

static inline int hii_cache_save(const wchar_t *cache_path, const smbios_info_t *sm, const hii_parse_result_t *res) {
    hii_map_cache_t *c = (hii_map_cache_t *)calloc(1, sizeof(hii_map_cache_t));
    if (!c) return 0;
    c->magic = HII_MAP_CACHE_MAGIC;
    c->version = HII_MAP_CACHE_VERSION;
    if (sm) {
        strncpy(c->sys_product, sm->sys_product, sizeof(c->sys_product) - 1);
        strncpy(c->bios_version, sm->bios_version, sizeof(c->bios_version) - 1);
    }
    memcpy(&c->result, res, sizeof(*res));
    int ok = write_file_bytes_w(cache_path, c, sizeof(*c));
    free(c);
    return ok;
}

static inline int hii_cache_load(const wchar_t *cache_path, const smbios_info_t *sm,
                                 hii_parse_result_t *out_res, int *out_bios_mismatch) {
    if (out_bios_mismatch) *out_bios_mismatch = 0;
    size_t len = 0;
    uint8_t *buf = read_file_bytes_w(cache_path, &len);
    if (!buf) return 0;
    if (len != sizeof(hii_map_cache_t)) {
        free(buf);
        return 0;
    }
    const hii_map_cache_t *c = (const hii_map_cache_t *)buf;
    if (c->magic != HII_MAP_CACHE_MAGIC || c->version != HII_MAP_CACHE_VERSION) {
        free(buf);
        return 0;
    }
    if (sm && sm->bios_version[0] && c->bios_version[0] &&
        strcmp(sm->bios_version, c->bios_version) != 0) {
        if (out_bios_mismatch) *out_bios_mismatch = 1;
        free(buf);
        return 0;
    }
    memcpy(out_res, &c->result, sizeof(*out_res));
    free(buf);
    return (out_res->varstore_count > 0) ? 1 : 0;
}

static inline int nvram_parse_hii_file_w(const wchar_t *file_path, hii_parse_result_t *out_res) {
    size_t flen = 0;
    uint8_t *buf = read_file_bytes_w(file_path, &flen);
    if (!buf) return 0;
    hii_parser_ws_t *ws = (hii_parser_ws_t *)malloc(sizeof(hii_parser_ws_t));
    if (!ws) { free(buf); return 0; }
    int ok = hii_scan_raw_pe_or_blob(buf, flen, ws, out_res);
    if (!ok) ok = hii_parse_package_list(buf, flen, ws, out_res);
    free(ws);
    free(buf);
    return ok;
}

static inline int nvram_load_hii_map_auto(const wchar_t *explicit_hii_path, hii_parse_result_t *out_res,
                                          int *out_from_cache, int *out_bios_mismatch,
                                          char *src_desc, size_t src_desc_sz) {
    if (out_from_cache) *out_from_cache = 0;
    if (out_bios_mismatch) *out_bios_mismatch = 0;
    if (src_desc && src_desc_sz) src_desc[0] = '\0';

    smbios_info_t sm;
    read_smbios_info(&sm);

    if (explicit_hii_path && explicit_hii_path[0]) {
        int ok = nvram_parse_hii_file_w(explicit_hii_path, out_res);
        if (ok && src_desc) snprintf(src_desc, src_desc_sz, "%ls", explicit_hii_path);
        return ok;
    }

    wchar_t cache_path[MAX_PATH];
    if (nvram_get_default_paths(cache_path, MAX_PATH, NULL, 0)) {
        if (hii_cache_load(cache_path, &sm, out_res, out_bios_mismatch)) {
            if (out_from_cache) *out_from_cache = 1;
            if (src_desc) snprintf(src_desc, src_desc_sz, "Cached hii-map.bin (%s)", sm.bios_version);
            return 1;
        }
    }

    wchar_t exe_dir[MAX_PATH], local_efi[MAX_PATH];
    if (get_exe_dir_w(exe_dir, MAX_PATH)) {
        _snwprintf(local_efi, MAX_PATH, L"%s\\Setup_body.efi", exe_dir);
        if (GetFileAttributesW(local_efi) != INVALID_FILE_ATTRIBUTES &&
            nvram_parse_hii_file_w(local_efi, out_res)) {
            hii_cache_save(cache_path, &sm, out_res);
            if (src_desc) snprintf(src_desc, src_desc_sz, "Local Setup_body.efi (cached)");
            return 1;
        }
    }
    return 0;
}

static inline int nvram_read_varstore(const hii_varstore_t *vs, uint8_t *buf, DWORD buf_cap,
                                      DWORD *out_sz, DWORD *out_attrs, DWORD *out_err) {
    if (out_sz) *out_sz = 0;
    if (out_attrs) *out_attrs = 0;
    if (out_err) *out_err = 0;
    fn_get_fw_var_ex_t get_ex = NULL;
    fn_set_fw_var_ex_t set_ex = NULL;
    if (!nvram_resolve_apis(&get_ex, &set_ex)) {
        if (out_err) *out_err = ERROR_PROC_NOT_FOUND;
        return 0;
    }
    wchar_t wname[64], wguid[40];
    nvram_ascii_to_wstr(vs->name, wname, 64);
    hii_guid_to_wstr(&vs->guid, wguid);
    DWORD attrs = 0;
    SetLastError(ERROR_SUCCESS);
    DWORD sz = get_ex(wname, wguid, buf, buf_cap, &attrs);
    DWORD err = GetLastError();
    if (sz == 0) {
        if (out_err) *out_err = err ? err : ERROR_GEN_FAILURE;
        return 0;
    }
    if (out_sz) *out_sz = sz;
    if (out_attrs) *out_attrs = attrs;
    return 1;
}

static inline int nvram_write_varstore_verified(const hii_varstore_t *vs, const uint8_t *buf,
                                                DWORD sz, DWORD attrs, DWORD *out_err) {
    if (out_err) *out_err = 0;
    fn_get_fw_var_ex_t get_ex = NULL;
    fn_set_fw_var_ex_t set_ex = NULL;
    if (!nvram_resolve_apis(&get_ex, &set_ex)) {
        if (out_err) *out_err = ERROR_PROC_NOT_FOUND;
        return 0;
    }
    wchar_t wname[64], wguid[40];
    nvram_ascii_to_wstr(vs->name, wname, 64);
    hii_guid_to_wstr(&vs->guid, wguid);

    SetLastError(ERROR_SUCCESS);
    if (!set_ex(wname, wguid, (PVOID)buf, sz, attrs)) {
        if (out_err) *out_err = GetLastError();
        return 0;
    }

    uint8_t *rb = (uint8_t *)malloc(NVRAM_MAX_VAR_BYTES);
    if (!rb) {
        if (out_err) *out_err = ERROR_OUTOFMEMORY;
        return 0;
    }
    DWORD rb_attrs = 0;
    SetLastError(ERROR_SUCCESS);
    DWORD rb_sz = get_ex(wname, wguid, rb, NVRAM_MAX_VAR_BYTES, &rb_attrs);
    DWORD err = GetLastError();
    int match = (rb_sz == sz && memcmp(rb, buf, sz) == 0);
    free(rb);
    if (!match) {
        if (out_err) *out_err = err ? err : ERROR_WRITE_FAULT;
        return 0;
    }
    return 1;
}

static inline int nvram_read_knob_u64(const uint8_t *buf, DWORD sz, const hii_knob_t *k, uint64_t *out_val) {
    if (!buf || !k || !k->found || (DWORD)k->var_offset + k->width_bytes > sz) return 0;
    if (k->width_bytes == 2) *out_val = hii_rd16(buf + k->var_offset);
    else *out_val = buf[k->var_offset];
    return 1;
}

static inline int nvram_write_knob_u16(uint8_t *buf, DWORD sz, const hii_knob_t *k, uint16_t val) {
    if (!buf || !k || !k->found || (DWORD)k->var_offset + k->width_bytes > sz) return 0;
    if (k->width_bytes == 2) {
        buf[k->var_offset + 0] = (uint8_t)(val & 0xFFu);
        buf[k->var_offset + 1] = (uint8_t)((val >> 8) & 0xFFu);
    } else {
        buf[k->var_offset] = (uint8_t)(val & 0xFFu);
    }
    return 1;
}

static inline int nvram_ensure_stock_backup(const wchar_t *backup_dir, const smbios_info_t *sm,
                                            const hii_varstore_t *vs, const uint8_t *buf,
                                            DWORD sz, DWORD attrs,
                                            nvram_log_fn_t log_cb, void *log_ctx) {
    if (!nvram_ensure_dir_tree_w(backup_dir)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to create backup directory.");
        return 0;
    }
    wchar_t wname[64], bin_path[MAX_PATH], meta_path[MAX_PATH];
    nvram_ascii_to_wstr(vs->name, wname, 64);
    _snwprintf(bin_path, MAX_PATH, L"%s\\%s.bin", backup_dir, wname);
    _snwprintf(meta_path, MAX_PATH, L"%s\\%s.meta", backup_dir, wname);

    if (GetFileAttributesW(bin_path) != INVALID_FILE_ATTRIBUTES) {
        size_t existing_len = 0;
        uint8_t *ex = read_file_bytes_w(bin_path, &existing_len);
        if (ex && existing_len == sz) {
            char sha[65];
            sha256_hex(ex, existing_len, sha);
            free(ex);
            nvram_logf(log_cb, log_ctx, "[Backup] Keeping existing stock %s.bin (%lu B, SHA-256: %.16s...)",
                       vs->name, (unsigned long)sz, sha);
            return 1;
        }
        if (ex) free(ex);
    }

    if (!write_file_bytes_w(bin_path, buf, sz)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to write stock backup %s.bin", vs->name);
        return 0;
    }

    size_t rb_len = 0;
    uint8_t *rb = read_file_bytes_w(bin_path, &rb_len);
    if (!rb || rb_len != sz || memcmp(rb, buf, sz) != 0) {
        if (rb) free(rb);
        nvram_logf(log_cb, log_ctx, "ERROR: Stock backup readback mismatch on %s.bin", vs->name);
        return 0;
    }
    free(rb);

    char sha[65];
    sha256_hex(buf, sz, sha);
    wchar_t wguid[40];
    hii_guid_to_wstr(&vs->guid, wguid);

    char meta[1024];
    int mlen = snprintf(meta, sizeof(meta),
                        "NAME=%s\r\nGUID=%ls\r\nSIZE=%lu\r\nATTRS=0x%08lX\r\nSHA256=%s\r\nPRODUCT=%s\r\nBIOS=%s\r\n",
                        vs->name, wguid, (unsigned long)sz, (unsigned long)attrs, sha,
                        sm ? sm->sys_product : "", sm ? sm->bios_version : "");
    if (mlen <= 0 || !write_file_bytes_w(meta_path, meta, (size_t)mlen)) {
        nvram_logf(log_cb, log_ctx, "ERROR: Failed to write metadata %s.meta", vs->name);
        return 0;
    }
    nvram_logf(log_cb, log_ctx, "[Backup] Saved stock %s.bin (%lu B, SHA-256: %.16s...)",
               vs->name, (unsigned long)sz, sha);
    return 1;
}

static inline int nvram_load_all_live(const hii_parse_result_t *res, nvram_live_state_t *out,
                                      nvram_log_fn_t log_cb, void *log_ctx) {
    memset(out, 0, sizeof(*out));
    out->priv_ok = nvram_enable_privilege(&out->priv_err);
    if (!out->priv_ok) {
        char emsg[320];
        nvram_format_err(out->priv_err, 0, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "[NVRAM] %s", emsg);
        return 0;
    }

    int needed[HII_MAX_VARSTORES] = {0};
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        if (res->knobs[i].found && res->knobs[i].varstore_idx >= 0 &&
            res->knobs[i].varstore_idx < HII_MAX_VARSTORES) {
            needed[res->knobs[i].varstore_idx] = 1;
        }
    }

    for (size_t v = 0; v < res->varstore_count; ++v) {
        if (!needed[v]) continue;
        const hii_varstore_t *vs = &res->varstores[v];
        DWORD sz = 0, attrs = 0, err = 0;
        if (nvram_read_varstore(vs, out->data[v], NVRAM_MAX_VAR_BYTES, &sz, &attrs, &err)) {
            out->loaded[v] = 1;
            out->size[v] = sz;
            out->attrs[v] = attrs;
            out->any_loaded = 1;
            if (sz != vs->size) {
                nvram_logf(log_cb, log_ctx, "[Warn] %s live size=%lu differs from IFR size=%u",
                           vs->name, (unsigned long)sz, vs->size);
            } else {
                nvram_logf(log_cb, log_ctx, "[Read] %-10s (%lu B, attrs=0x%lX) OK",
                           vs->name, (unsigned long)sz, (unsigned long)attrs);
            }
        } else {
            out->err[v] = err;
            char emsg[320];
            nvram_format_err(err, 0, emsg, sizeof(emsg));
            nvram_logf(log_cb, log_ctx, "[Read] %-10s FAILED: %s", vs->name, emsg);
        }
    }

    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &res->knobs[i];
        if (!k->found || k->varstore_idx < 0 || !out->loaded[k->varstore_idx]) continue;
        if (nvram_read_knob_u64(out->data[k->varstore_idx], out->size[k->varstore_idx], k, &out->knob_val[i])) {
            out->knob_valid[i] = 1;
        }
    }
    return out->any_loaded;
}

static inline int nvram_backup_all_live(const hii_parse_result_t *res, const wchar_t *backup_dir,
                                        nvram_log_fn_t log_cb, void *log_ctx) {
    nvram_live_state_t *st = (nvram_live_state_t *)calloc(1, sizeof(nvram_live_state_t));
    if (!st) return 0;
    smbios_info_t sm;
    read_smbios_info(&sm);

    int ok = nvram_load_all_live(res, st, log_cb, log_ctx);
    int backed = 0;
    if (ok) {
        for (size_t v = 0; v < res->varstore_count; ++v) {
            if (!st->loaded[v]) continue;
            if (nvram_ensure_stock_backup(backup_dir, &sm, &res->varstores[v],
                                          st->data[v], st->size[v], st->attrs[v],
                                          log_cb, log_ctx)) {
                ++backed;
            }
        }
    }
    free(st);
    return backed > 0 ? 1 : 0;
}

static inline int nvram_probe_runtime_write(const hii_parse_result_t *res, const wchar_t *backup_dir,
                                            nvram_log_fn_t log_cb, void *log_ctx) {
    DWORD perr = 0;
    if (!nvram_enable_privilege(&perr)) {
        char emsg[320];
        nvram_format_err(perr, 0, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "[Probe] %s", emsg);
        return 0;
    }

    int target_v = -1;
    for (size_t v = 0; v < res->varstore_count; ++v) {
        if (hii_strieq(res->varstores[v].name, "SaSetup")) { target_v = (int)v; break; }
    }
    if (target_v < 0) {
        for (size_t v = 0; v < res->varstore_count; ++v) {
            if (res->varstores[v].attrs & 0x4u) { target_v = (int)v; break; }
        }
    }
    if (target_v < 0) {
        nvram_logf(log_cb, log_ctx, "[Probe] No runtime VarStore found in HII map.");
        return 0;
    }

    const hii_varstore_t *vs = &res->varstores[target_v];
    uint8_t *buf = (uint8_t *)malloc(NVRAM_MAX_VAR_BYTES);
    if (!buf) return 0;

    DWORD sz = 0, attrs = 0, err = 0;
    if (!nvram_read_varstore(vs, buf, NVRAM_MAX_VAR_BYTES, &sz, &attrs, &err)) {
        char emsg[320];
        nvram_format_err(err, 0, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "[Probe] Read %s failed: %s", vs->name, emsg);
        free(buf);
        return 0;
    }

    smbios_info_t sm;
    read_smbios_info(&sm);
    if (!nvram_ensure_stock_backup(backup_dir, &sm, vs, buf, sz, attrs, log_cb, log_ctx)) {
        free(buf);
        return 0;
    }

    nvram_logf(log_cb, log_ctx, "[Probe] Writing identical %lu B back to %s (attrs=0x%lX, zero changes)...",
               (unsigned long)sz, vs->name, (unsigned long)attrs);
    if (nvram_write_varstore_verified(vs, buf, sz, attrs, &err)) {
        nvram_logf(log_cb, log_ctx, "[Probe] PASS: Direct Windows runtime NVRAM writes are SUPPORTED + readback verified!");
        free(buf);
        return 1;
    }

    char emsg[360];
    nvram_format_err(err, 1, emsg, sizeof(emsg));
    nvram_logf(log_cb, log_ctx, "[Probe] BLOCKED: %s", emsg);
    free(buf);
    return 0;
}

static inline int nvram_apply_changes(const hii_parse_result_t *res,
                                      const nvram_change_req_t *reqs, size_t req_cnt,
                                      const wchar_t *backup_dir,
                                      nvram_log_fn_t log_cb, void *log_ctx) {
    if (!reqs || req_cnt == 0) {
        nvram_logf(log_cb, log_ctx, "[Apply] No changes requested.");
        return 1;
    }
    if (!is_running_as_admin()) {
        nvram_logf(log_cb, log_ctx, "ERROR: Administrator privileges required to modify UEFI NVRAM.");
        return 0;
    }
    int has_bat = 0, pct = -1;
    if (!is_ac_power_online(&has_bat, &pct) || (has_bat && pct >= 0 && pct < 15)) {
        nvram_logf(log_cb, log_ctx, "ERROR: AC power required and battery >= 15%% before writing NVRAM.");
        return 0;
    }

    DWORD perr = 0;
    if (!nvram_enable_privilege(&perr)) {
        char emsg[320];
        nvram_format_err(perr, 1, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "ERROR: %s", emsg);
        return 0;
    }

    smbios_info_t sm;
    read_smbios_info(&sm);

    int touched_vs[HII_MAX_VARSTORES] = {0};
    for (size_t i = 0; i < req_cnt; ++i) {
        if ((int)reqs[i].id < 0 || (int)reqs[i].id >= (int)KNOB_COUNT) return 0;
        const hii_knob_t *k = &res->knobs[reqs[i].id];
        if (!k->found || k->varstore_idx < 0 || k->safe_writable != 1) {
            nvram_logf(log_cb, log_ctx, "ERROR: Knob '%s' is missing, read-only, or requires pre-boot bridge.",
                       k->prompt[0] ? k->prompt : "(unknown)");
            return 0;
        }
        if (!hii_knob_opt_valid(k, reqs[i].new_val)) {
            nvram_logf(log_cb, log_ctx, "ERROR: Value %u is not in valid HII options for %s.",
                       reqs[i].new_val, k->prompt);
            return 0;
        }
        touched_vs[k->varstore_idx] = 1;
    }

    nvram_live_state_t *st = (nvram_live_state_t *)calloc(1, sizeof(nvram_live_state_t));
    if (!st) return 0;

    int all_ok = 1;
    for (size_t v = 0; v < res->varstore_count; ++v) {
        if (!touched_vs[v]) continue;
        const hii_varstore_t *vs = &res->varstores[v];
        DWORD err = 0;
        if (!nvram_read_varstore(vs, st->data[v], NVRAM_MAX_VAR_BYTES, &st->size[v], &st->attrs[v], &err)) {
            char emsg[320];
            nvram_format_err(err, 0, emsg, sizeof(emsg));
            nvram_logf(log_cb, log_ctx, "ERROR: Could not read %s: %s", vs->name, emsg);
            all_ok = 0;
            break;
        }
        st->loaded[v] = 1;
        if (!nvram_ensure_stock_backup(backup_dir, &sm, vs, st->data[v], st->size[v], st->attrs[v], log_cb, log_ctx)) {
            all_ok = 0;
            break;
        }
    }

    if (all_ok) {
        int vs_changed[HII_MAX_VARSTORES] = {0};
        for (size_t i = 0; i < req_cnt; ++i) {
            const hii_knob_t *k = &res->knobs[reqs[i].id];
            int v = k->varstore_idx;
            uint64_t cur = 0;
            if (!nvram_read_knob_u64(st->data[v], st->size[v], k, &cur)) {
                nvram_logf(log_cb, log_ctx, "ERROR: Offset out of bounds for %s.", k->prompt);
                all_ok = 0;
                break;
            }
            if (cur == reqs[i].new_val) {
                nvram_logf(log_cb, log_ctx, "[Skip] %-24s already %llu", k->prompt, (unsigned long long)cur);
                continue;
            }
            nvram_write_knob_u16(st->data[v], st->size[v], k, reqs[i].new_val);
            vs_changed[v] = 1;
            const char *old_lbl = hii_find_opt_label(k, cur);
            const char *new_lbl = hii_find_opt_label(k, reqs[i].new_val);
            nvram_logf(log_cb, log_ctx, "[Edit] %-24s %llu (%s) -> %u (%s)",
                       k->prompt,
                       (unsigned long long)cur, old_lbl ? old_lbl : "?",
                       reqs[i].new_val, new_lbl ? new_lbl : "?");
        }

        for (size_t v = 0; all_ok && v < res->varstore_count; ++v) {
            if (!vs_changed[v]) continue;
            const hii_varstore_t *vs = &res->varstores[v];
            DWORD err = 0;
            if (nvram_write_varstore_verified(vs, st->data[v], st->size[v], st->attrs[v], &err)) {
                nvram_logf(log_cb, log_ctx, "[Write] %s (%lu B) -> VERIFIED exact readback!",
                           vs->name, (unsigned long)st->size[v]);
            } else {
                char emsg[360];
                nvram_format_err(err, 1, emsg, sizeof(emsg));
                nvram_logf(log_cb, log_ctx, "[Write] %s FAILED: %s", vs->name, emsg);
                all_ok = 0;
            }
        }
    }

    free(st);
    return all_ok;
}

static inline int nvram_restore_stock_all(const hii_parse_result_t *res, const wchar_t *backup_dir,
                                          nvram_log_fn_t log_cb, void *log_ctx) {
    if (!is_running_as_admin()) {
        nvram_logf(log_cb, log_ctx, "ERROR: Administrator privileges required to restore UEFI NVRAM.");
        return 0;
    }
    DWORD perr = 0;
    if (!nvram_enable_privilege(&perr)) {
        char emsg[320];
        nvram_format_err(perr, 1, emsg, sizeof(emsg));
        nvram_logf(log_cb, log_ctx, "ERROR: %s", emsg);
        return 0;
    }

    smbios_info_t sm;
    read_smbios_info(&sm);

    int restored = 0;
    for (size_t v = 0; v < res->varstore_count; ++v) {
        const hii_varstore_t *vs = &res->varstores[v];
        wchar_t wname[64], bin_path[MAX_PATH], meta_path[MAX_PATH];
        nvram_ascii_to_wstr(vs->name, wname, 64);
        _snwprintf(bin_path, MAX_PATH, L"%s\\%s.bin", backup_dir, wname);
        _snwprintf(meta_path, MAX_PATH, L"%s\\%s.meta", backup_dir, wname);

        if (GetFileAttributesW(bin_path) == INVALID_FILE_ATTRIBUTES) continue;

        size_t blen = 0, mlen = 0;
        uint8_t *bbuf = read_file_bytes_w(bin_path, &blen);
        uint8_t *mbuf = read_file_bytes_w(meta_path, &mlen);
        if (!bbuf || !mbuf) {
            if (bbuf) free(bbuf);
            if (mbuf) free(mbuf);
            nvram_logf(log_cb, log_ctx, "ERROR: Incomplete backup pair for %s.", vs->name);
            return 0;
        }

        char meta_sha[65] = "", meta_bios[128] = "";
        DWORD meta_attrs = vs->attrs ? vs->attrs : 7u;
        char *line = strtok((char *)mbuf, "\r\n");
        while (line) {
            if (strncmp(line, "SHA256=", 7) == 0) strncpy(meta_sha, line + 7, sizeof(meta_sha) - 1);
            else if (strncmp(line, "BIOS=", 5) == 0) strncpy(meta_bios, line + 5, sizeof(meta_bios) - 1);
            else if (strncmp(line, "ATTRS=", 6) == 0) meta_attrs = (DWORD)strtoul(line + 6, NULL, 0);
            line = strtok(NULL, "\r\n");
        }
        free(mbuf);

        char actual_sha[65];
        sha256_hex(bbuf, blen, actual_sha);
        if (meta_sha[0] && _stricmp(meta_sha, actual_sha) != 0) {
            free(bbuf);
            nvram_logf(log_cb, log_ctx, "ERROR: Backup %s.bin failed SHA-256 integrity check!", vs->name);
            return 0;
        }
        if (meta_bios[0] && sm.bios_version[0] && strcmp(meta_bios, sm.bios_version) != 0) {
            free(bbuf);
            nvram_logf(log_cb, log_ctx, "ERROR: Backup %s.bin is for BIOS %s (current BIOS is %s); refusing unsafe cross-BIOS restore.",
                       vs->name, meta_bios, sm.bios_version);
            return 0;
        }

        DWORD err = 0;
        if (!nvram_write_varstore_verified(vs, bbuf, (DWORD)blen, meta_attrs, &err)) {
            char emsg[360];
            nvram_format_err(err, 1, emsg, sizeof(emsg));
            nvram_logf(log_cb, log_ctx, "[Restore] %s FAILED: %s", vs->name, emsg);
            free(bbuf);
            return 0;
        }
        free(bbuf);
        nvram_logf(log_cb, log_ctx, "[Restore] %s (%zu B, SHA-256: %.16s...) -> VERIFIED!", vs->name, blen, actual_sha);
        ++restored;
    }

    if (restored == 0) {
        nvram_logf(log_cb, log_ctx, "[Restore] No stock backup files found in backup directory.");
    }
    return restored > 0 ? 1 : 0;
}

#endif /* UEFI_NVRAM_WIN32_H */
