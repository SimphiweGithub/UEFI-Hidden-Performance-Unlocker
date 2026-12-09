/*
 * uefi_perf_tool.c - Windows Companion CLI, HII/IFR Auditor & ESP Stager
 *
 * Commands:
 *   status              Read-only hardware, Secure Boot, AC/battery & GPU BAR1 (ReBAR) audit
 *   parse-hii <file>    Parse any UEFI Setup driver (.efi) or HII package dump via shared hii_ifr_parser.h
 *   nvram ...           Direct Windows UEFI Runtime NVRAM read/backup/probe/apply/restore
 *   stage               Hardware/AC/SecureBoot-gated staging of bin\uefi-perf-audit.efi to GPT ESP
 *   unstage             Remove \EFI\UEFI-PERF-UNLOCK\uefi-perf-audit.efi from GPT ESP
 */

#include "uefi_boot_bridge.h"

#ifndef PARTITION_SYSTEM_GUID
static const GUID ESP_GPT_TYPE = {
    0xC12A7328u, 0xF81Fu, 0x11D2u, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}
};
#else
static const GUID ESP_GPT_TYPE = PARTITION_SYSTEM_GUID;
#endif

/* Dynamic NVML typedefs for read-only GPU BAR1 (Resizable BAR) check */
typedef struct { uint64_t total, free, used; } nvml_bar1_t;
typedef int (*fn_nvml_init_t)(void);
typedef int (*fn_nvml_shutdown_t)(void);
typedef int (*fn_nvml_count_t)(uint32_t *);
typedef int (*fn_nvml_handle_t)(uint32_t, void **);
typedef int (*fn_nvml_name_t)(void *, char *, uint32_t);
typedef int (*fn_nvml_bar1_t)(void *, nvml_bar1_t *);

static uint32_t read_cpuid_sig(void) {
    uint32_t eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    return eax;
}

static int find_esp_volume_root(wchar_t *out_vol_root, size_t cch) {
    wchar_t vol[MAX_PATH];
    HANDLE find = FindFirstVolumeW(vol, MAX_PATH);
    if (find == INVALID_HANDLE_VALUE) return 0;

    int found = 0;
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
                    memcmp(&pinfo.Gpt.PartitionType, &ESP_GPT_TYPE, sizeof(GUID)) == 0) {
                    wcsncpy(out_vol_root, vol, cch - 1);
                    out_vol_root[cch - 1] = L'\0';
                    found = 1;
                }
            }
            CloseHandle(hv);
        }
        if (found) break;
    } while (FindNextVolumeW(find, vol, MAX_PATH));

    FindVolumeClose(find);
    return found;
}

static int get_secure_boot_enabled(int *out_enabled) {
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

static void print_nvml_rebar_status(void) {
    HMODULE mod = LoadLibraryA("nvml.dll");
    if (!mod) {
        char sys_path[MAX_PATH];
        UINT n = GetSystemDirectoryA(sys_path, MAX_PATH);
        if (n > 0 && n + 32 < MAX_PATH) {
            strcat(sys_path, "\\nvml.dll");
            mod = LoadLibraryA(sys_path);
        }
    }
    if (!mod) {
        printf("NVIDIA GPU BAR1     : (nvml.dll unavailable)\n");
        return;
    }
    fn_nvml_init_t init = (fn_nvml_init_t)(void *)GetProcAddress(mod, "nvmlInit_v2");
    fn_nvml_shutdown_t shut = (fn_nvml_shutdown_t)(void *)GetProcAddress(mod, "nvmlShutdown");
    fn_nvml_count_t cnt_fn = (fn_nvml_count_t)(void *)GetProcAddress(mod, "nvmlDeviceGetCount_v2");
    fn_nvml_handle_t h_fn = (fn_nvml_handle_t)(void *)GetProcAddress(mod, "nvmlDeviceGetHandleByIndex_v2");
    fn_nvml_name_t name_fn = (fn_nvml_name_t)(void *)GetProcAddress(mod, "nvmlDeviceGetName");
    fn_nvml_bar1_t bar1_fn = (fn_nvml_bar1_t)(void *)GetProcAddress(mod, "nvmlDeviceGetBAR1MemoryInfo");

    if (init && cnt_fn && h_fn && bar1_fn && init() == 0) {
        uint32_t cnt = 0;
        if (cnt_fn(&cnt) == 0 && cnt > 0) {
            for (uint32_t i = 0; i < cnt; ++i) {
                void *dev = NULL;
                if (h_fn(i, &dev) == 0) {
                    char gname[96] = "NVIDIA GPU";
                    nvml_bar1_t bar1 = {0};
                    if (name_fn) name_fn(dev, gname, sizeof(gname));
                    if (bar1_fn(dev, &bar1) == 0) {
                        uint64_t total_mb = bar1.total / (1024ULL * 1024ULL);
                        uint64_t used_mb = bar1.used / (1024ULL * 1024ULL);
                        printf("GPU %u BAR1 (ReBAR)  : %s -> %llu MiB total (%llu MiB used) [%s]\n",
                               i, gname,
                               (unsigned long long)total_mb,
                               (unsigned long long)used_mb,
                               total_mb >= 512ULL ? "Resizable BAR ACTIVE" : "256 MiB Standard BAR");
                    }
                }
            }
        }
        if (shut) shut();
    }
    FreeLibrary(mod);
}

static int get_paired_efi_path(wchar_t *out_path, size_t cch) {
    wchar_t dir[MAX_PATH];
    if (!get_exe_dir_w(dir, MAX_PATH)) return 0;
    _snwprintf(out_path, cch, L"%s\\uefi-perf-audit.efi", dir);
    return GetFileAttributesW(out_path) != INVALID_FILE_ATTRIBUTES;
}

static int cmd_status(void) {
    smbios_info_t sm;
    read_smbios_info(&sm);
    uint32_t cpuid = read_cpuid_sig();

    int sb = -1;
    get_secure_boot_enabled(&sb);
    int has_bat = 0, bat_pct = -1;
    int ac_on = is_ac_power_online(&has_bat, &bat_pct);

    printf("=================================================================\n");
    printf(" UEFI Hidden Performance Auditor & Unlocker Status (Read-Only)\n");
    printf("=================================================================\n");
    printf("System Manufacturer : %s\n", sm.sys_manufacturer[0] ? sm.sys_manufacturer : "(unknown)");
    printf("System Product      : %s\n", sm.sys_product[0] ? sm.sys_product : "(unknown)");
    printf("BIOS Version        : %s (%s)\n", sm.bios_version, sm.bios_vendor);
    printf("CPUID Signature     : 0x%08X\n", cpuid);
    printf("Secure Boot         : %s\n",
           sb == 0 ? "DISABLED (ready to boot unsigned uefi-perf-audit.efi)" :
           sb == 1 ? "ENABLED (disable in BIOS F2 before booting unsigned .efi)" : "Unknown");
    if (sb == 1) {
        printf("BitLocker Reminder  : Save your 48-digit recovery key (aka.ms/myrecoverykey) before disabling Secure Boot.\n");
    }
    printf("AC / Battery        : %s (Battery: %d%%)\n", ac_on ? "Plugged In" : "ON BATTERY", bat_pct);
    print_nvml_rebar_status();

    wchar_t efi_path[MAX_PATH];
    if (get_paired_efi_path(efi_path, MAX_PATH)) {
        size_t flen = 0;
        uint8_t *eb = read_file_bytes_w(efi_path, &flen);
        if (eb) {
            char esha[65];
            sha256_hex(eb, flen, esha);
            printf("Local EFI Binary    : %zu bytes, SHA-256: %s\n", flen, esha);
            free(eb);
        }
    } else {
        printf("Local EFI Binary    : uefi-perf-audit.efi not found alongside uefi-perf-tool.exe\n");
    }

    wchar_t esp_vol[MAX_PATH];
    if (find_esp_volume_root(esp_vol, MAX_PATH)) {
        printf("EFI System Part.    : %ls\n", esp_vol);
        wchar_t staged[MAX_PATH];
        _snwprintf(staged, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi", esp_vol);
        size_t s_len = 0;
        uint8_t *sb_buf = read_file_bytes_w(staged, &s_len);
        DWORD rd_err = GetLastError();
        if (sb_buf) {
            char ssha[65];
            sha256_hex(sb_buf, s_len, ssha);
            printf("Staged ESP Binary   : PRESENT (%zu bytes, SHA-256: %s)\n", s_len, ssha);
            free(sb_buf);
        } else if (rd_err == ERROR_ACCESS_DENIED) {
            printf("Staged ESP Binary   : (Run as Administrator to inspect ESP)\n");
        } else {
            printf("Staged ESP Binary   : Not staged\n");
        }
    } else {
        printf("EFI System Part.    : %s\n", is_running_as_admin() ? "Not found" : "Run as Administrator to inspect ESP");
    }
    return 0;
}

static void print_guid(const hii_guid_t *g) {
    printf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
           g->a, g->b, g->c,
           g->d[0], g->d[1], g->d[2], g->d[3],
           g->d[4], g->d[5], g->d[6], g->d[7]);
}

static int cmd_parse_hii(const wchar_t *file_path) {
    size_t flen = 0;
    uint8_t *buf = read_file_bytes_w(file_path, &flen);
    if (!buf) {
        fprintf(stderr, "ERROR: Failed to read %ls\n", file_path);
        return 1;
    }

    hii_parser_ws_t *ws = (hii_parser_ws_t *)malloc(sizeof(hii_parser_ws_t));
    hii_parse_result_t *res = (hii_parse_result_t *)malloc(sizeof(hii_parse_result_t));
    if (!ws || !res) {
        free(buf); free(ws); free(res);
        fprintf(stderr, "ERROR: Out of memory\n");
        return 1;
    }

    /* Try scanning PE32 / raw Setup driver first; fall back to pure HII Package List if needed */
    int ok = hii_scan_raw_pe_or_blob(buf, flen, ws, res);
    if (!ok) ok = hii_parse_package_list(buf, flen, ws, res);

    printf("=================================================================\n");
    printf(" HII / IFR Binary Parse Report: %ls (%zu bytes)\n", file_path, flen);
    printf("=================================================================\n");
    printf("String Pkgs : %zu (English=%s) | Form Pkgs : %zu | Questions : %zu | VarStores : %zu\n\n",
           res->str_pkg_count, res->has_english_strings ? "Yes" : "No",
           res->form_pkg_count, res->total_questions, res->varstore_count);

    if (!ok) {
        fprintf(stderr, "ERROR: No valid UEFI HII String/Form packages found in file.\n");
        free(buf); free(ws); free(res);
        return 1;
    }

    printf("--- Discovered VarStores ---\n");
    for (size_t i = 0; i < res->varstore_count; ++i) {
        const hii_varstore_t *vs = &res->varstores[i];
        printf("  [0x%04X] %-22s Size=0x%04X (%4u B) Attrs=0x%X GUID=",
               vs->varstore_id, vs->name, vs->size, vs->size, vs->attrs);
        print_guid(&vs->guid);
        printf("\n");
    }

    printf("\n--- Discovered Hidden Performance Knobs ---\n");
    size_t matched = 0;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &res->knobs[i];
        if (!k->found || k->varstore_idx < 0) continue;
        ++matched;
        const hii_varstore_t *vs = &res->varstores[k->varstore_idx];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        const char *tier_tag = (m && m->tier == 1) ? "T1" : "AUD";
        const char *perm_tag = (k->safe_writable == 1) ? "SAFE-EDIT" : "READ-ONLY";
        printf("  %-30s | %-18s | %-10s[0x%03X] (%uB) | %-3s | %-9s",
               k->prompt, m ? m->cli_key : "-", vs->name, k->var_offset, k->width_bytes,
               tier_tag, perm_tag);
        if (k->opt_count > 0) {
            printf(" | Opts:");
            for (uint8_t o = 0; o < k->opt_count; ++o) {
                printf(" %u=%s", k->opts[o].val, k->opts[o].label);
            }
        }
        printf("\n");
    }
    printf("\nMatched %zu curated knobs dynamically from IFR.\n", matched);

    free(buf); free(ws); free(res);
    return matched > 0 ? 0 : 1;
}

static void cli_log_cb(void *ctx, const char *line) {
    (void)ctx;
    printf("%s\n", line);
}

static const wchar_t *find_hii_flag(int argc, wchar_t **argv, int start_idx) {
    for (int i = start_idx; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--hii") == 0) return argv[i + 1];
    }
    return NULL;
}

static int has_flag(int argc, wchar_t **argv, int start_idx, const wchar_t *flag) {
    for (int i = start_idx; i < argc; ++i) {
        if (_wcsicmp(argv[i], flag) == 0) return 1;
    }
    return 0;
}

static int load_hii_or_explain(const wchar_t *explicit_hii, hii_parse_result_t *res) {
    int from_cache = 0, bios_mismatch = 0;
    char src[260] = "";
    if (!nvram_load_hii_map_auto(explicit_hii, res, &from_cache, &bios_mismatch, src, sizeof(src))) {
        if (bios_mismatch) {
            fprintf(stderr, "ERROR: Cached hii-map.bin was built for a different BIOS version.\n");
        } else {
            fprintf(stderr, "ERROR: No HII map available. Run:\n");
        }
        fprintf(stderr, "  uefi-perf-tool.exe nvram cache-hii <Setup_body.efi>\n");
        fprintf(stderr, "or pass --hii <Setup_body.efi>.\n");
        return 0;
    }
    printf("HII Map Source      : %s (%zu VarStores)\n", src, res->varstore_count);
    return 1;
}

static void print_tier_group(const hii_parse_result_t *res, const nvram_live_state_t *st, uint8_t tier, const char *title) {
    printf("\n--- %s ---\n", title);
    printf("  %-18s %-26s %-15s %-22s %-18s\n", "Key", "Knob", "Location", "Current Value", "Desktop Target");
    printf("  %-18s %-26s %-15s %-22s %-18s\n", "------------------", "--------------------------", "---------------", "----------------------", "------------------");
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &res->knobs[i];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (!k->found || k->varstore_idx < 0 || !m || m->tier != tier) continue;
        const hii_varstore_t *vs = &res->varstores[k->varstore_idx];
        char loc[32];
        snprintf(loc, sizeof(loc), "%s[0x%03X]", vs->name, k->var_offset);

        char cur_str[48] = "(N/A)";
        if (st && st->knob_valid[i]) {
            uint64_t v = st->knob_val[i];
            const char *lbl = hii_find_opt_label(k, v);
            if (lbl) snprintf(cur_str, sizeof(cur_str), "%llu (%s)", (unsigned long long)v, lbl);
            else snprintf(cur_str, sizeof(cur_str), "%llu", (unsigned long long)v);
        }

        char tgt_str[48] = "-";
        if (m->has_desktop_target) {
            const char *tlbl = hii_find_opt_label(k, m->desktop_val);
            if (tlbl) snprintf(tgt_str, sizeof(tgt_str), "%u (%s)", m->desktop_val, tlbl);
            else snprintf(tgt_str, sizeof(tgt_str), "%u", m->desktop_val);
        } else if (!k->safe_writable) {
            snprintf(tgt_str, sizeof(tgt_str), "[READ-ONLY]");
        }
        printf("  %-18s %-26s %-15s %-22s %-18s\n", m->cli_key, m->display_name, loc, cur_str, tgt_str);
    }
}

static int cmd_nvram_cache_hii(const wchar_t *file_path) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!nvram_parse_hii_file_w(file_path, res)) {
        free(res);
        fprintf(stderr, "ERROR: Failed to parse UEFI HII/IFR from %ls\n", file_path);
        return 1;
    }
    wchar_t cache_path[MAX_PATH];
    if (!nvram_get_default_paths(cache_path, MAX_PATH, NULL, 0)) {
        free(res);
        return 1;
    }
    smbios_info_t sm;
    read_smbios_info(&sm);
    if (!hii_cache_save(cache_path, &sm, res)) {
        free(res);
        fprintf(stderr, "ERROR: Failed to save cache to %ls\n", cache_path);
        return 1;
    }
    size_t cnt = 0;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) if (res->knobs[i].found) ++cnt;
    printf("SUCCESS: Cached %zu HII/IFR knobs for %s (BIOS %s) -> %ls\n",
           cnt, sm.sys_product, sm.bios_version, cache_path);
    free(res);
    return 0;
}

static int cmd_nvram_read(const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    nvram_live_state_t *st = (nvram_live_state_t *)calloc(1, sizeof(nvram_live_state_t));
    if (!res || !st) { free(res); free(st); return 1; }

    if (!load_hii_or_explain(explicit_hii, res)) { free(res); free(st); return 1; }
    int ok = nvram_load_all_live(res, st, cli_log_cb, NULL);

    print_tier_group(res, st, 1, "Tier 1: Zero-Risk Desktop Low-Latency Pack (11 knobs)");
    print_tier_group(res, st, 0, "System / Firmware / Hardware Audit Knobs");

    free(res);
    free(st);
    return ok ? 0 : 1;
}

static int cmd_nvram_backup(const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }
    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    printf("Backup Directory    : %ls\n", backup_dir);
    int ok = nvram_backup_all_live(res, backup_dir, cli_log_cb, NULL);
    free(res);
    return ok ? 0 : 1;
}

static int cmd_nvram_probe_write(const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }
    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    int ok = nvram_probe_runtime_write(res, backup_dir, cli_log_cb, NULL);
    free(res);
    return ok ? 0 : 1;
}

static int cmd_nvram_set(const wchar_t *key_w, const wchar_t *val_w, const wchar_t *explicit_hii) {
    char key[64] = "";
    snprintf(key, sizeof(key), "%ls", key_w);
    wchar_t *endp = NULL;
    unsigned long val_ul = wcstoul(val_w, &endp, 0);
    if (!val_w[0] || (endp && *endp != L'\0') || val_ul > 0xFFFFu) {
        fprintf(stderr, "ERROR: Invalid numeric value '%ls'.\n", val_w);
        return 1;
    }

    int kid = -1;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (m && _stricmp(m->cli_key, key) == 0) { kid = i; break; }
    }
    if (kid < 0) {
        fprintf(stderr, "ERROR: Unknown knob key '%s'. Run 'nvram read' to list keys.\n", key);
        return 1;
    }

    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }

    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    nvram_change_req_t req = { (hii_knob_id_t)kid, (uint16_t)val_ul };
    int ok = nvram_apply_changes(res, &req, 1, backup_dir, cli_log_cb, NULL);
    if (ok) printf("\nReboot Windows normally for firmware NVRAM changes to take effect.\n");
    free(res);
    return ok ? 0 : 1;
}

static int cmd_nvram_apply_desktop(const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }

    nvram_change_req_t reqs[KNOB_COUNT];
    size_t req_cnt = 0;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &res->knobs[i];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (!k->found || !k->safe_writable || !m || !m->has_desktop_target || m->tier != 1) continue;
        reqs[req_cnt].id = (hii_knob_id_t)i;
        reqs[req_cnt].new_val = m->desktop_val;
        ++req_cnt;
    }

    printf("Applying Tier 1 Desktop Low-Latency Preset (%zu knobs)...\n", req_cnt);
    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    int ok = nvram_apply_changes(res, reqs, req_cnt, backup_dir, cli_log_cb, NULL);
    if (ok) printf("\nReboot Windows normally for firmware NVRAM changes to take effect.\n");
    free(res);
    return ok ? 0 : 1;
}

static int cmd_nvram_restore(const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }
    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    int ok = nvram_restore_stock_all(res, backup_dir, cli_log_cb, NULL);
    if (ok) printf("\nStock backups restored. Reboot Windows normally to apply.\n");
    free(res);
    return ok ? 0 : 1;
}

static int cmd_nvram_queue_desktop(int do_reboot, const wchar_t *explicit_hii) {
    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }

    nvram_change_req_t reqs[KNOB_COUNT];
    size_t req_cnt = 0;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &res->knobs[i];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (!k->found || !k->safe_writable || !m || !m->has_desktop_target || m->tier != 1) continue;
        reqs[req_cnt].id = (hii_knob_id_t)i;
        reqs[req_cnt].new_val = m->desktop_val;
        ++req_cnt;
    }

    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    printf("Queueing one-shot pre-boot Tier 1 job (%zu knobs)...\n", req_cnt);
    int ok = bridge_queue_apply(res, reqs, req_cnt, backup_dir, cli_log_cb, NULL);
    free(res);
    if (!ok) return 1;

    if (do_reboot) {
        printf("Rebooting Windows now...\n");
        return bridge_reboot_windows(cli_log_cb, NULL) ? 0 : 1;
    }
    printf("Queued! Changes will apply automatically (~2s) on your next Windows Restart.\n");
    return 0;
}

static int cmd_nvram_queue_set(const wchar_t *key_w, const wchar_t *val_w, int do_reboot, const wchar_t *explicit_hii) {
    char key[64] = "";
    snprintf(key, sizeof(key), "%ls", key_w);
    wchar_t *endp = NULL;
    unsigned long val_ul = wcstoul(val_w, &endp, 0);
    if (!val_w[0] || (endp && *endp != L'\0') || val_ul > 0xFFFFu) {
        fprintf(stderr, "ERROR: Invalid numeric value '%ls'.\n", val_w);
        return 1;
    }

    int kid = -1;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (m && _stricmp(m->cli_key, key) == 0) { kid = i; break; }
    }
    if (kid < 0) {
        fprintf(stderr, "ERROR: Unknown knob key '%s'. Run 'nvram read' to list keys.\n", key);
        return 1;
    }

    hii_parse_result_t *res = (hii_parse_result_t *)calloc(1, sizeof(hii_parse_result_t));
    if (!res) return 1;
    if (!load_hii_or_explain(explicit_hii, res)) { free(res); return 1; }

    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    nvram_change_req_t req = { (hii_knob_id_t)kid, (uint16_t)val_ul };
    int ok = bridge_queue_apply(res, &req, 1, backup_dir, cli_log_cb, NULL);
    free(res);
    if (!ok) return 1;

    if (do_reboot) {
        printf("Rebooting Windows now...\n");
        return bridge_reboot_windows(cli_log_cb, NULL) ? 0 : 1;
    }
    printf("Queued! Change will apply automatically on your next Windows Restart.\n");
    return 0;
}

static int cmd_nvram_queue_restore(int do_reboot) {
    int ok = bridge_queue_restore(cli_log_cb, NULL);
    if (!ok) return 1;
    if (do_reboot) {
        printf("Rebooting Windows now...\n");
        return bridge_reboot_windows(cli_log_cb, NULL) ? 0 : 1;
    }
    printf("Queued stock restore! Will run automatically on your next Windows Restart.\n");
    return 0;
}

static int cmd_nvram_queue_imc_audit(int do_reboot) {
    int ok = bridge_queue_imc_audit(cli_log_cb, NULL);
    if (!ok) return 1;
    if (do_reboot) {
        printf("Rebooting Windows for read-only IMC / MCHBAR audit...\n");
        return bridge_reboot_windows(cli_log_cb, NULL) ? 0 : 1;
    }
    printf("Queued read-only IMC audit! Will run automatically on your next Windows Restart.\n");
    return 0;
}

static const char *job_action_name(uint32_t action) {
    if (action == PERF_JOB_ACTION_RESTORE) return "RESTORE";
    if (action == PERF_JOB_ACTION_AUDIT_IMC) return "AUDIT IMC";
    return "APPLY";
}

static int cmd_nvram_queue_status(void) {
    bridge_status_t st;
    bridge_get_status(&st);
    printf("=================================================================\n");
    printf(" One-Shot Pre-Boot Bridge Status\n");
    printf("=================================================================\n");
    printf("Admin Privileges    : %s\n", is_running_as_admin() ? "Active" : "Standard User (Run as Admin to inspect ESP/BootNext)");
    printf("ESP Accessible      : %s\n", st.esp_accessible ? "Yes" : "No");
    printf("Staged EFI Binary   : %s\n", st.efi_staged ? "PRESENT (\\EFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi)" : "Not staged");
    if (st.pending_exists) {
        if (st.pending_valid) {
            printf("Pending Job File    : QUEUED (%s, %u ops, BIOS %s)\n",
                   job_action_name(st.pending_job.action),
                   st.pending_job.op_count, st.pending_job.bios_version);
        } else {
            printf("Pending Job File    : PRESENT (invalid/corrupt format)\n");
        }
    } else {
        printf("Pending Job File    : None\n");
    }
    if (st.bootnext_set) {
        printf("UEFI BootNext       : ARMED -> 0x%04X (%s)\n",
               st.bootnext_val, st.bootnext_ours ? "UEFI Perf Unlocker (One-Shot)" : "Other boot entry");
    } else {
        printf("UEFI BootNext       : Not set\n");
    }
    printf("Last Pre-Boot Log   : %s\n", st.last_result_exists ? "Available (run 'nvram last-result')" : "None recorded yet");
    return 0;
}

static int cmd_nvram_last_result(void) {
    bridge_status_t st;
    bridge_get_status(&st);
    if (!st.last_result_exists) {
        printf("No pre-boot job report found yet (run as Admin after a one-shot reboot).\n");
        return st.esp_accessible ? 0 : 1;
    }
    printf("%s\n", st.last_result_text);
    return 0;
}

static int cmd_nvram(int argc, wchar_t **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: uefi-perf-tool.exe nvram <cache-hii|read|backup|probe-write|set|apply-desktop|restore|queue-desktop|queue-set|queue-restore|queue-status|queue-cancel|last-result>\n");
        return 1;
    }
    const wchar_t *sub = argv[2];
    int reboot_flag = has_flag(argc, argv, 3, L"--reboot");
    const wchar_t *hii_flag = find_hii_flag(argc, argv, 3);
    if (_wcsicmp(sub, L"cache-hii") == 0 && argc >= 4) return cmd_nvram_cache_hii(argv[3]);
    if (_wcsicmp(sub, L"read") == 0) return cmd_nvram_read(hii_flag);
    if (_wcsicmp(sub, L"backup") == 0) return cmd_nvram_backup(hii_flag);
    if (_wcsicmp(sub, L"probe-write") == 0) return cmd_nvram_probe_write(hii_flag);
    if (_wcsicmp(sub, L"set") == 0 && argc >= 5) return cmd_nvram_set(argv[3], argv[4], find_hii_flag(argc, argv, 5));
    if (_wcsicmp(sub, L"apply-desktop") == 0) return cmd_nvram_apply_desktop(hii_flag);
    if (_wcsicmp(sub, L"restore") == 0) return cmd_nvram_restore(hii_flag);
    if (_wcsicmp(sub, L"queue-desktop") == 0) return cmd_nvram_queue_desktop(reboot_flag, hii_flag);
    if (_wcsicmp(sub, L"queue-set") == 0 && argc >= 5) return cmd_nvram_queue_set(argv[3], argv[4], reboot_flag, find_hii_flag(argc, argv, 5));
    if (_wcsicmp(sub, L"queue-restore") == 0) return cmd_nvram_queue_restore(reboot_flag);
    if (_wcsicmp(sub, L"queue-imc-audit") == 0) return cmd_nvram_queue_imc_audit(reboot_flag);
    if (_wcsicmp(sub, L"queue-status") == 0) return cmd_nvram_queue_status();
    if (_wcsicmp(sub, L"queue-cancel") == 0) return bridge_cancel_pending(cli_log_cb, NULL) ? 0 : 1;
    if (_wcsicmp(sub, L"last-result") == 0) return cmd_nvram_last_result();
    fprintf(stderr, "Unknown nvram subcommand '%ls'. Run 'uefi-perf-tool.exe --help'.\n", sub);
    return 1;
}

static int cmd_stage(void) {
    if (!is_running_as_admin()) {
        fprintf(stderr, "ERROR: Administrator rights required to write to EFI System Partition.\n");
        return 1;
    }
    int sb = -1;
    if (get_secure_boot_enabled(&sb) && sb != 0) {
        fprintf(stderr, "ERROR: Secure Boot is ENABLED. Disable Secure Boot in BIOS (F2) first.\n");
        return 1;
    }
    int has_bat = 0, pct = -1;
    if (!is_ac_power_online(&has_bat, &pct) || (has_bat && pct >= 0 && pct < 15)) {
        fprintf(stderr, "ERROR: Plug in AC power and ensure battery >= 15%% before staging.\n");
        return 1;
    }

    wchar_t efi_src[MAX_PATH];
    if (!get_paired_efi_path(efi_src, MAX_PATH)) {
        fprintf(stderr, "ERROR: uefi-perf-audit.efi not found alongside uefi-perf-tool.exe.\n");
        return 1;
    }
    size_t elen = 0;
    uint8_t *ebuf = read_file_bytes_w(efi_src, &elen);
    if (!ebuf || elen < 512) {
        if (ebuf) free(ebuf);
        fprintf(stderr, "ERROR: Failed to read %ls\n", efi_src);
        return 1;
    }
    char src_sha[65];
    sha256_hex(ebuf, elen, src_sha);

    wchar_t esp_vol[MAX_PATH];
    if (!find_esp_volume_root(esp_vol, MAX_PATH)) {
        free(ebuf);
        fprintf(stderr, "ERROR: Could not locate GPT EFI System Partition.\n");
        return 1;
    }

    wchar_t efi_dir[MAX_PATH], app_dir[MAX_PATH], app_file[MAX_PATH];
    _snwprintf(efi_dir, MAX_PATH, L"%sEFI", esp_vol);
    _snwprintf(app_dir, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK", esp_vol);
    _snwprintf(app_file, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi", esp_vol);
    ensure_dir_w(efi_dir);
    if (!ensure_dir_w(app_dir) || !write_file_bytes_w(app_file, ebuf, elen)) {
        free(ebuf);
        fprintf(stderr, "ERROR: Failed to stage %ls\n", app_file);
        return 1;
    }
    free(ebuf);

    size_t rlen = 0;
    uint8_t *rb = read_file_bytes_w(app_file, &rlen);
    if (!rb || rlen != elen) {
        if (rb) free(rb);
        fprintf(stderr, "ERROR: Failed readback of staged EFI binary.\n");
        return 1;
    }
    char rb_sha[65];
    sha256_hex(rb, rlen, rb_sha);
    free(rb);
    if (strcmp(rb_sha, src_sha) != 0) {
        fprintf(stderr, "ERROR: Staged readback SHA-256 mismatch!\n");
        return 1;
    }

    printf("SUCCESS: Staged \\EFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi (%zu bytes, SHA-256: %s)\n", rlen, rb_sha);
    printf("Next: Reboot -> F12 -> Boot From File (or add F2 boot option) -> \\EFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi\n");
    return 0;
}

static int cmd_unstage(void) {
    if (!is_running_as_admin()) {
        fprintf(stderr, "ERROR: Administrator rights required.\n");
        return 1;
    }
    wchar_t esp_vol[MAX_PATH], app_dir[MAX_PATH], app_file[MAX_PATH];
    if (!find_esp_volume_root(esp_vol, MAX_PATH)) {
        fprintf(stderr, "ERROR: Could not locate GPT EFI System Partition.\n");
        return 1;
    }
    _snwprintf(app_dir, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK", esp_vol);
    _snwprintf(app_file, MAX_PATH, L"%sEFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi", esp_vol);
    DeleteFileW(app_file);
    RemoveDirectoryW(app_dir);
    printf("Removed \\EFI\\UEFI-PERF-UNLOCK\\uefi-perf-audit.efi (if present).\n");
    return 0;
}

static void print_usage(void) {
    printf("uefi-perf-tool.exe v1.0.1 - Pre-Boot UEFI Hidden Performance Auditor & Unlocker CLI\n\n");
    printf("Usage:\n");
    printf("  uefi-perf-tool.exe status                              Read-only hardware, Secure Boot & GPU BAR1 check\n");
    printf("  uefi-perf-tool.exe parse-hii <file>                    Parse Setup .efi or HII dump dynamically via IFR\n");
    printf("  uefi-perf-tool.exe nvram cache-hii <Setup_body.efi>    Parse & cache HII/IFR map to bin\\hii-map.bin\n");
    printf("  uefi-perf-tool.exe nvram read [--hii <file>]           Read live UEFI NVRAM values in Windows (Admin)\n");
    printf("  uefi-perf-tool.exe nvram backup [--hii <file>]         Save immutable stock NVRAM backups (Admin)\n");
    printf("  uefi-perf-tool.exe nvram probe-write [--hii <file>]    Safe zero-change runtime NVRAM writeability test\n");
    printf("  uefi-perf-tool.exe nvram set <key> <val> [--hii <f>]   Set single safe knob with backup + readback (Admin)\n");
    printf("  uefi-perf-tool.exe nvram apply-desktop [--hii <file>]  Apply Tier 1 Desktop preset (if runtime unlocked)\n");
    printf("  uefi-perf-tool.exe nvram restore [--hii <file>]        Restore stock NVRAM backups byte-for-byte (Admin)\n");
    printf("  uefi-perf-tool.exe nvram queue-desktop [--reboot]      Queue Tier 1 Desktop one-shot job via BootNext\n");
    printf("  uefi-perf-tool.exe nvram queue-set <key> <val> [--reboot]\n");
    printf("                                                         Queue single knob pre-boot change via BootNext\n");
    printf("  uefi-perf-tool.exe nvram queue-restore [--reboot]      Queue pre-boot PerfBak_* stock restore\n");
    printf("  uefi-perf-tool.exe nvram queue-imc-audit [--reboot]    Queue read-only Intel MCHBAR IMC audit\n");
    printf("  uefi-perf-tool.exe nvram queue-status                  Inspect pending pre-boot job & BootNext\n");
    printf("  uefi-perf-tool.exe nvram queue-cancel                  Cancel pending pre-boot job & clear BootNext\n");
    printf("  uefi-perf-tool.exe nvram last-result                   Print last pre-boot job report from ESP\n");
    printf("  uefi-perf-tool.exe stage                               Stage uefi-perf-audit.efi to GPT ESP (Admin, AC)\n");
    printf("  uefi-perf-tool.exe unstage                             Remove staged uefi-perf-audit.efi from ESP (Admin)\n");
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        print_usage();
        return 0;
    }
    if (_wcsicmp(argv[1], L"--help") == 0 || _wcsicmp(argv[1], L"-h") == 0 || _wcsicmp(argv[1], L"help") == 0) {
        print_usage();
        return 0;
    }
    if (_wcsicmp(argv[1], L"status") == 0) return cmd_status();
    if (_wcsicmp(argv[1], L"parse-hii") == 0 && argc >= 3) return cmd_parse_hii(argv[2]);
    if (_wcsicmp(argv[1], L"nvram") == 0) return cmd_nvram(argc, argv);
    if (_wcsicmp(argv[1], L"stage") == 0) return cmd_stage();
    if (_wcsicmp(argv[1], L"unstage") == 0) return cmd_unstage();
    print_usage();
    return 1;
}

int main(void) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = wmain(argc, argv);
    if (argv) LocalFree(argv);
    return rc;
}
