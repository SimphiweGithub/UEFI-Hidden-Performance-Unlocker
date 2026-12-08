#ifndef COMMON_WIN32_H
#define COMMON_WIN32_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Pure C FIPS-180-4 SHA-256 ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx_t;

static inline uint32_t sha_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static inline void sha256_transform(sha256_ctx_t *ctx, const uint8_t data[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = sha_rotr(m[i - 15], 7) ^ sha_rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = sha_rotr(m[i - 2], 17) ^ sha_rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static inline void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static inline void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static inline void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFFu);
    }
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4 + 0] = (uint8_t)((ctx->state[j] >> 24) & 0xFFu);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xFFu);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xFFu);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xFFu);
    }
}

static inline void sha256_compute(const void *data, size_t len, uint8_t out_hash[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)data, len);
    sha256_final(&ctx, out_hash);
}

static inline void sha256_hex(const void *data, size_t len, char out_hex[65]) {
    static const char hex[] = "0123456789ABCDEF";
    uint8_t h[32];
    sha256_compute(data, len, h);
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2 + 0] = hex[(h[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[h[i] & 0xF];
    }
    out_hex[64] = '\0';
}

/* ---------------- String & SMBIOS Helpers ---------------- */

static inline int str_icontains(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

typedef struct {
    char bios_vendor[128];
    char bios_version[128];
    char sys_manufacturer[128];
    char sys_product[128];
} smbios_info_t;

static inline void smbios_copy_string(const uint8_t *str_start, const uint8_t *end, uint8_t index, char *dst, size_t dst_sz) {
    dst[0] = '\0';
    if (index == 0 || str_start >= end) return;
    const uint8_t *p = str_start;
    uint8_t cur = 1;
    while (p < end && *p) {
        size_t len = 0;
        while (p + len < end && p[len] != '\0') ++len;
        if (cur == index) {
            size_t copy = len < dst_sz - 1 ? len : dst_sz - 1;
            memcpy(dst, p, copy);
            dst[copy] = '\0';
            return;
        }
        p += len + 1;
        ++cur;
    }
}

static inline int read_smbios_info(smbios_info_t *out) {
    memset(out, 0, sizeof(*out));
    DWORD sz = GetSystemFirmwareTable(0x52534D42u /* 'RSMB' */, 0, NULL, 0);
    if (sz < 12) return 0;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return 0;
    if (GetSystemFirmwareTable(0x52534D42u, 0, buf, sz) != sz) {
        free(buf);
        return 0;
    }
    uint32_t tbl_len = 0;
    memcpy(&tbl_len, buf + 4, 4);
    const uint8_t *p = buf + 8;
    const uint8_t *end = (8u + tbl_len <= sz) ? (buf + 8 + tbl_len) : (buf + sz);
    while (p + 4 <= end) {
        uint8_t type = p[0];
        uint8_t len = p[1];
        if (len < 4 || p + len > end) break;
        const uint8_t *str_start = p + len;
        if (type == 0) {
            if (len > 4) smbios_copy_string(str_start, end, p[4], out->bios_vendor, sizeof(out->bios_vendor));
            if (len > 5) smbios_copy_string(str_start, end, p[5], out->bios_version, sizeof(out->bios_version));
        } else if (type == 1) {
            if (len > 4) smbios_copy_string(str_start, end, p[4], out->sys_manufacturer, sizeof(out->sys_manufacturer));
            if (len > 5) smbios_copy_string(str_start, end, p[5], out->sys_product, sizeof(out->sys_product));
        }
        const uint8_t *q = str_start;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) ++q;
        if (q + 1 >= end) break;
        p = q + 2;
        if (type == 127) break;
    }
    free(buf);
    return 1;
}

/* ---------------- Privilege, Power & File Helpers ---------------- */

static inline int is_running_as_admin(void) {
    BOOL is_admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = NULL;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin ? 1 : 0;
}

static inline int relaunch_as_admin(const wchar_t *params) {
    wchar_t exe_path[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe_path, MAX_PATH)) return 0;
    SHELLEXECUTEINFOW sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exe_path;
    sei.lpParameters = params;
    sei.nShow = SW_SHOWNORMAL;
    return ShellExecuteExW(&sei) ? 1 : 0;
}

static inline int is_ac_power_online(int *out_has_battery, int *out_pct) {
    SYSTEM_POWER_STATUS sps;
    if (out_has_battery) *out_has_battery = 0;
    if (out_pct) *out_pct = -1;
    if (!GetSystemPowerStatus(&sps)) return 0;
    if (out_has_battery) *out_has_battery = ((sps.BatteryFlag & 128) == 0) ? 1 : 0;
    if (out_pct && sps.BatteryLifePercent <= 100) *out_pct = (int)sps.BatteryLifePercent;
    return (sps.ACLineStatus == 1) ? 1 : 0;
}

static inline int get_exe_dir_w(wchar_t *buf, size_t cch) {
    DWORD n = GetModuleFileNameW(NULL, buf, (DWORD)cch);
    if (!n || n >= cch) return 0;
    for (DWORD i = n; i > 0; --i) {
        if (buf[i - 1] == L'\\' || buf[i - 1] == L'/') {
            buf[i - 1] = L'\0';
            return 1;
        }
    }
    return 0;
}

static inline int ensure_dir_w(const wchar_t *path) {
    if (CreateDirectoryW(path, NULL)) return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS ? 1 : 0;
}

static inline uint8_t *read_file_bytes_w(const wchar_t *path, size_t *out_len) {
    *out_len = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart <= 0 || li.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return NULL;
    }
    size_t sz = (size_t)li.QuadPart;
    uint8_t *buf = (uint8_t *)malloc(sz + 1);
    if (!buf) { CloseHandle(h); return NULL; }
    DWORD rd = 0;
    size_t total = 0;
    while (total < sz) {
        DWORD chunk = (DWORD)((sz - total) > 0x100000u ? 0x100000u : (sz - total));
        if (!ReadFile(h, buf + total, chunk, &rd, NULL) || rd == 0) {
            free(buf);
            CloseHandle(h);
            return NULL;
        }
        total += rd;
    }
    buf[sz] = 0;
    CloseHandle(h);
    *out_len = sz;
    return buf;
}

static inline int write_file_bytes_w(const wchar_t *path, const void *data, size_t len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0;
    while (written < len) {
        DWORD chunk = (DWORD)((len - written) > 0x100000u ? 0x100000u : (len - written));
        DWORD wr = 0;
        if (!WriteFile(h, p + written, chunk, &wr, NULL) || wr != chunk) {
            CloseHandle(h);
            return 0;
        }
        written += wr;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return 1;
}

static inline int run_cmd_capture_w(wchar_t *cmd_line, DWORD *out_exit, char *out_buf, size_t out_buf_sz) {
    if (out_exit) *out_exit = (DWORD)-1;
    if (out_buf && out_buf_sz) out_buf[0] = '\0';

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    HANDLE rd_pipe = NULL, wr_pipe = NULL;
    if (!CreatePipe(&rd_pipe, &wr_pipe, &sa, 0)) return 0;
    SetHandleInformation(rd_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr_pipe;
    si.hStdError = wr_pipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    BOOL ok = CreateProcessW(NULL, cmd_line, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr_pipe);
    if (!ok) {
        CloseHandle(rd_pipe);
        return 0;
    }

    size_t pos = 0;
    char tmp[1024];
    DWORD n = 0;
    while (ReadFile(rd_pipe, tmp, sizeof(tmp), &n, NULL) && n > 0) {
        if (out_buf && out_buf_sz > 1 && pos < out_buf_sz - 1) {
            size_t take = (n < (out_buf_sz - 1 - pos)) ? n : (out_buf_sz - 1 - pos);
            memcpy(out_buf + pos, tmp, take);
            pos += take;
            out_buf[pos] = '\0';
        }
    }
    CloseHandle(rd_pipe);
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    if (out_exit) *out_exit = code;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

static inline void pause_if_interactive(void) {
    DWORD pids[4];
    DWORD cnt = GetConsoleProcessList(pids, 4);
    if (cnt <= 1) {
        printf("\nPress Enter to close...");
        fflush(stdout);
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
    }
}

#endif /* COMMON_WIN32_H */
