/*
 * hii_ifr_parser.h - Freestanding UEFI 2.x HII String + IFR Forms Binary Parser
 *
 * Shared between bare-metal x86_64 UEFI firmware app (uefi_perf_audit.efi) and
 * Windows companion tool (uefi_perf_tool.exe). Zero libc heap dependencies.
 */

#ifndef HII_IFR_PARSER_H
#define HII_IFR_PARSER_H

#include <stdint.h>
#include <stddef.h>

#define HII_MAX_VARSTORES   32
#define HII_MAX_STR_IDS     16384
#define HII_STR_POOL_BYTES  524288u
#define HII_MAX_OPTIONS     24

#define HII_PKG_END         0x00u
#define HII_PKG_FORMS       0x02u
#define HII_PKG_STRINGS     0x04u

/* IFR OpCodes (UEFI 2.x Spec) */
#define IFR_ONE_OF_OP         0x05u
#define IFR_NUMERIC_OP        0x07u
#define IFR_ONE_OF_OPTION_OP  0x09u
#define IFR_FORM_SET_OP       0x0Eu
#define IFR_VARSTORE_EFI_OP   0x26u
#define IFR_END_OP            0x29u

/* HII String Information Block Types (SIBT) */
#define SIBT_END               0x00u
#define SIBT_STRING_SCSU       0x10u
#define SIBT_STRING_SCSU_FONT  0x11u
#define SIBT_STRINGS_SCSU      0x12u
#define SIBT_STRINGS_SCSU_FONT 0x13u
#define SIBT_STRING_UCS2       0x14u
#define SIBT_STRING_UCS2_FONT  0x15u
#define SIBT_STRINGS_UCS2      0x16u
#define SIBT_STRINGS_UCS2_FONT 0x17u
#define SIBT_DUPLICATE         0x20u
#define SIBT_SKIP2             0x21u
#define SIBT_SKIP1             0x22u
#define SIBT_EXT1              0x30u
#define SIBT_EXT2              0x31u
#define SIBT_EXT4              0x32u
#define SIBT_FONT              0x40u

typedef struct {
    uint32_t a;
    uint16_t b;
    uint16_t c;
    uint8_t  d[8];
} hii_guid_t;

typedef struct {
    uint16_t   varstore_id;
    uint16_t   size;
    uint32_t   attrs;
    hii_guid_t guid;
    char       name[48];
} hii_varstore_t;

typedef enum {
    KNOB_ABOVE_4G_MMIO = 0,
    KNOB_RESIZABLE_BAR,
    KNOB_MEMORY_PROFILE,
    KNOB_SAGV,
    KNOB_MEM_TCL,
    KNOB_MEM_TRCD_TRP,
    KNOB_MEM_TRAS,
    KNOB_MEM_TRFC,
    KNOB_MEM_NMODE,
    KNOB_DMI_ASPM_SA,
    KNOB_DMI_ASPM_PCH,
    KNOB_PEG0_MPS,
    KNOB_CFG_LOCK,
    KNOB_OC_LOCK,
    KNOB_TCC_OFFSET,
    /* Tier 1+ Desktop Low-Latency Knobs */
    KNOB_PEG0_ASPM,
    KNOB_NATIVE_ASPM,
    KNOB_PCIE_CLK_GATING,
    KNOB_PKG_CSTATE_LIMIT,
    KNOB_C1E,
    KNOB_C6DRAM,
    KNOB_EE_TURBO,
    KNOB_RTH,
    KNOB_RING_DOWN_BIN,
    KNOB_RT_MEM_TIMING,
    /* Additional DDR4 Subtiming Audit Knobs */
    KNOB_MEM_TREFI,
    KNOB_MEM_TFAW,
    KNOB_MEM_TRRD_L,
    KNOB_MEM_TRRD_S,
    KNOB_MEM_TWR,
    KNOB_COUNT
} hii_knob_id_t;

typedef struct {
    const char *cli_key;
    const char *display_name;
    const char *category;
    uint8_t     tier; /* 1=Tier 1 Desktop Latency, 2=Tier 1+ RAM Runtime, 0=Other/Audit */
    uint8_t     has_desktop_target;
    uint16_t    desktop_val;
    const char *summary;
} hii_knob_meta_t;

typedef struct {
    uint16_t val;
    char     label[32];
} hii_option_t;

typedef struct {
    int           found;
    hii_knob_id_t id;
    uint8_t       opcode;
    uint8_t       width_bytes;
    uint16_t      varstore_id;
    uint16_t      var_offset;
    int           varstore_idx;
    uint8_t       safe_writable;
    uint8_t       opt_count;
    hii_option_t  opts[HII_MAX_OPTIONS];
    char          prompt[64];
} hii_knob_t;

typedef struct {
    hii_varstore_t varstores[HII_MAX_VARSTORES];
    size_t         varstore_count;
    hii_knob_t     knobs[KNOB_COUNT];
    size_t         str_pkg_count;
    size_t         form_pkg_count;
    size_t         total_questions;
    int            has_english_strings;
} hii_parse_result_t;

#define HII_MAP_CACHE_MAGIC   0x32494948u /* "HII2" */
#define HII_MAP_CACHE_VERSION 5u

typedef struct {
    uint32_t           magic;
    uint32_t           version;
    char               sys_product[128];
    char               bios_version[128];
    hii_parse_result_t result;
} hii_map_cache_t;

/* Caller-provided workspace (~576 KiB total) so zero malloc needed in parser */
typedef struct {
    uint32_t str_off[HII_MAX_STR_IDS]; /* 1-based string ID -> offset in pool (0 = absent) */
    uint32_t pool_used;
    char     pool[HII_STR_POOL_BYTES];
} hii_parser_ws_t;

static inline uint16_t hii_rd16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t hii_rd24(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static inline uint32_t hii_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline char hii_tolower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static inline void hii_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

static inline void hii_copy_trim(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    dst[0] = '\0';
    if (!src) return;
    while (*src == ' ' || *src == '\t') ++src;
    size_t len = 0;
    while (src[len] && len + 1 < dst_sz) {
        char c = src[len];
        if (c == '\r' || c == '\n') c = ' ';
        dst[len++] = c;
    }
    while (len > 0 && (dst[len - 1] == ' ' || dst[len - 1] == '\t')) --len;
    dst[len] = '\0';
}

static inline int hii_strieq(const char *a, const char *b) {
    while (*a && *b) {
        if (hii_tolower(*a) != hii_tolower(*b)) return 0;
        ++a; ++b;
    }
    return (*a == '\0' && *b == '\0');
}

static inline int hii_stristartswith(const char *s, const char *pfx) {
    while (*pfx) {
        if (hii_tolower(*s) != hii_tolower(*pfx)) return 0;
        ++s; ++pfx;
    }
    return 1;
}

static inline int hii_stricontains(const char *hay, const char *needle) {
    if (!*needle) return 1;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] && hii_tolower(hay[i + j]) == hii_tolower(needle[j])) ++j;
        if (!needle[j]) return 1;
    }
    return 0;
}

static inline void hii_ws_reset_strings(hii_parser_ws_t *ws) {
    hii_zero(ws->str_off, sizeof(ws->str_off));
    ws->pool_used = 1u; /* offset 0 reserved as "unset" */
    ws->pool[0] = '\0';
}

static inline void hii_store_ascii_str(hii_parser_ws_t *ws, uint16_t str_id, const uint8_t *s, size_t len) {
    if (str_id == 0 || str_id >= HII_MAX_STR_IDS) return;
    if (ws->pool_used + len + 1u > HII_STR_POOL_BYTES) return;
    uint32_t off = ws->pool_used;
    for (size_t i = 0; i < len; ++i) {
        uint8_t ch = s[i];
        ws->pool[off + i] = (ch >= 0x20u && ch < 0x7Fu) ? (char)ch : ' ';
    }
    ws->pool[off + len] = '\0';
    ws->pool_used += (uint32_t)(len + 1u);
    ws->str_off[str_id] = off;
}

static inline void hii_store_ucs2_str(hii_parser_ws_t *ws, uint16_t str_id, const uint8_t *u16, size_t char_cnt) {
    if (str_id == 0 || str_id >= HII_MAX_STR_IDS) return;
    if (ws->pool_used + char_cnt + 1u > HII_STR_POOL_BYTES) return;
    uint32_t off = ws->pool_used;
    for (size_t i = 0; i < char_cnt; ++i) {
        uint16_t w = hii_rd16(u16 + i * 2u);
        ws->pool[off + i] = (w >= 0x20u && w < 0x7Fu) ? (char)w : ' ';
    }
    ws->pool[off + char_cnt] = '\0';
    ws->pool_used += (uint32_t)(char_cnt + 1u);
    ws->str_off[str_id] = off;
}

static inline const char *hii_get_str(const hii_parser_ws_t *ws, uint16_t str_id) {
    if (str_id == 0 || str_id >= HII_MAX_STR_IDS) return "";
    uint32_t off = ws->str_off[str_id];
    if (off == 0 || off >= ws->pool_used) return "";
    return ws->pool + off;
}

/* Parse a single EFI_HII_PACKAGE_STRINGS block (pkg points to 4-byte package header) */
static inline int hii_parse_string_package(const uint8_t *pkg, size_t len, hii_parser_ws_t *ws, int only_if_english, int *out_is_en) {
    if (out_is_en) *out_is_en = 0;
    if (!pkg || len < 48 || pkg[3] != HII_PKG_STRINGS) return 0;
    uint32_t hdr_sz = hii_rd32(pkg + 4);
    uint32_t str_off = hii_rd32(pkg + 8);
    if (hdr_sz < 47 || str_off < hdr_sz || str_off >= len) return 0;

    const char *lang = (const char *)(pkg + 46);
    size_t max_lang = hdr_sz - 46;
    size_t llen = 0;
    while (llen < max_lang && lang[llen] != '\0') ++llen;
    int is_en = (llen >= 2 && hii_stristartswith(lang, "en"));
    if (out_is_en) *out_is_en = is_en;
    if (only_if_english && !is_en) return 0;

    hii_ws_reset_strings(ws);

    size_t pos = str_off;
    uint16_t str_id = 1;
    while (pos < len) {
        uint8_t btype = pkg[pos++];
        if (btype == SIBT_END) break;

        switch (btype) {
            case SIBT_STRING_SCSU_FONT:
                if (pos >= len) return 1;
                pos += 1;
                /* fallthrough */
            case SIBT_STRING_SCSU: {
                size_t slen = 0;
                while (pos + slen < len && pkg[pos + slen] != 0) ++slen;
                if (pos + slen >= len) return 1;
                hii_store_ascii_str(ws, str_id, pkg + pos, slen);
                pos += slen + 1;
                ++str_id;
                break;
            }
            case SIBT_STRINGS_SCSU_FONT:
                if (pos >= len) return 1;
                pos += 1;
                /* fallthrough */
            case SIBT_STRINGS_SCSU: {
                if (pos + 2 > len) return 1;
                uint16_t cnt = hii_rd16(pkg + pos);
                pos += 2;
                for (uint16_t i = 0; i < cnt; ++i) {
                    size_t slen = 0;
                    while (pos + slen < len && pkg[pos + slen] != 0) ++slen;
                    if (pos + slen >= len) return 1;
                    hii_store_ascii_str(ws, str_id, pkg + pos, slen);
                    pos += slen + 1;
                    ++str_id;
                }
                break;
            }
            case SIBT_STRING_UCS2_FONT:
                if (pos >= len) return 1;
                pos += 1;
                /* fallthrough */
            case SIBT_STRING_UCS2: {
                size_t chars = 0;
                while (pos + chars * 2u + 1u < len && hii_rd16(pkg + pos + chars * 2u) != 0) ++chars;
                if (pos + chars * 2u + 1u >= len) return 1;
                hii_store_ucs2_str(ws, str_id, pkg + pos, chars);
                pos += (chars + 1u) * 2u;
                ++str_id;
                break;
            }
            case SIBT_STRINGS_UCS2_FONT:
                if (pos >= len) return 1;
                pos += 1;
                /* fallthrough */
            case SIBT_STRINGS_UCS2: {
                if (pos + 2 > len) return 1;
                uint16_t cnt = hii_rd16(pkg + pos);
                pos += 2;
                for (uint16_t i = 0; i < cnt; ++i) {
                    size_t chars = 0;
                    while (pos + chars * 2u + 1u < len && hii_rd16(pkg + pos + chars * 2u) != 0) ++chars;
                    if (pos + chars * 2u + 1u >= len) return 1;
                    hii_store_ucs2_str(ws, str_id, pkg + pos, chars);
                    pos += (chars + 1u) * 2u;
                    ++str_id;
                }
                break;
            }
            case SIBT_DUPLICATE: {
                if (pos + 2 > len) return 1;
                uint16_t ref_id = hii_rd16(pkg + pos);
                pos += 2;
                if (str_id < HII_MAX_STR_IDS && ref_id < HII_MAX_STR_IDS && ws->str_off[ref_id] != 0) {
                    ws->str_off[str_id] = ws->str_off[ref_id];
                }
                ++str_id;
                break;
            }
            case SIBT_SKIP2:
                if (pos + 2 > len) return 1;
                str_id = (uint16_t)(str_id + hii_rd16(pkg + pos));
                pos += 2;
                break;
            case SIBT_SKIP1:
                if (pos + 1 > len) return 1;
                str_id = (uint16_t)(str_id + pkg[pos]);
                pos += 1;
                break;
            case SIBT_EXT1:
                if (pos + 2 > len) return 1;
                pos += 2u + pkg[pos + 1];
                break;
            case SIBT_EXT2:
                if (pos + 3 > len) return 1;
                pos += 3u + hii_rd16(pkg + pos + 1);
                break;
            case SIBT_EXT4:
                if (pos + 5 > len) return 1;
                pos += 5u + hii_rd32(pkg + pos + 1);
                break;
            case SIBT_FONT: {
                if (pos + 6 > len) return 1;
                pos += 6;
                while (pos + 1 < len && hii_rd16(pkg + pos) != 0) pos += 2;
                pos += 2;
                break;
            }
            default:
                return 1;
        }
    }
    return 1;
}

static inline int hii_find_varstore(const hii_parse_result_t *res, uint16_t varstore_id) {
    for (size_t i = 0; i < res->varstore_count; ++i) {
        if (res->varstores[i].varstore_id == varstore_id) return (int)i;
    }
    return -1;
}

static inline int hii_match_knob(const char *trimmed, const char *help, const char *varstore_name, hii_knob_id_t *out_id, uint8_t *out_safe) {
    *out_safe = 0;
    if (hii_strieq(trimmed, "Above 4GB MMIO BIOS assignment")) {
        *out_id = KNOB_ABOVE_4G_MMIO; *out_safe = 1; return 1;
    }
    if (hii_stricontains(trimmed, "Re-Size BAR") || hii_stricontains(trimmed, "Resizable BAR")) {
        *out_id = KNOB_RESIZABLE_BAR; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Memory profile")) {
        *out_id = KNOB_MEMORY_PROFILE; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "SA GV")) {
        *out_id = KNOB_SAGV; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "tCL")) {
        *out_id = KNOB_MEM_TCL; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "tRCD/tRP")) {
        *out_id = KNOB_MEM_TRCD_TRP; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "tRAS")) {
        *out_id = KNOB_MEM_TRAS; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "tRFC")) {
        *out_id = KNOB_MEM_TRFC; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "NMode")) {
        *out_id = KNOB_MEM_NMODE; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "DMI Link ASPM Control")) {
        if (hii_strieq(varstore_name, "PchSetup")) {
            *out_id = KNOB_DMI_ASPM_PCH; *out_safe = 1; return 1;
        }
        if (hii_strieq(varstore_name, "SaSetup")) {
            *out_id = KNOB_DMI_ASPM_SA; *out_safe = 1; return 1;
        }
        return 0;
    }
    if (hii_strieq(trimmed, "PEG0 Max Payload size")) {
        *out_id = KNOB_PEG0_MPS; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "CFG Lock")) {
        *out_id = KNOB_CFG_LOCK; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Overclocking Lock")) {
        *out_id = KNOB_OC_LOCK; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Tcc Activation Offset")) {
        *out_id = KNOB_TCC_OFFSET; *out_safe = 0; return 1;
    }
    if (hii_strieq(trimmed, "ASPM") && hii_strieq(varstore_name, "SaSetup") &&
        (hii_stricontains(help, "PEG 0") || hii_stricontains(help, "PEG0"))) {
        *out_id = KNOB_PEG0_ASPM; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Native ASPM")) {
        *out_id = KNOB_NATIVE_ASPM; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "PCI Express Clock Gating")) {
        *out_id = KNOB_PCIE_CLK_GATING; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Package C State Limit")) {
        *out_id = KNOB_PKG_CSTATE_LIMIT; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Enhanced C-states")) {
        *out_id = KNOB_C1E; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "C6DRAM")) {
        *out_id = KNOB_C6DRAM; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Energy Efficient Turbo")) {
        *out_id = KNOB_EE_TURBO; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Race To Halt (RTH)")) {
        *out_id = KNOB_RTH; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Ring Down Bin")) {
        *out_id = KNOB_RING_DOWN_BIN; *out_safe = 1; return 1;
    }
    if (hii_strieq(trimmed, "Realtime Memory Timing")) {
        *out_id = KNOB_RT_MEM_TIMING; *out_safe = 1; return 1;
    }
    if (hii_strieq(varstore_name, "SaSetup")) {
        if (hii_strieq(trimmed, "tREFI"))  { *out_id = KNOB_MEM_TREFI;  *out_safe = 0; return 1; }
        if (hii_strieq(trimmed, "tFAW"))   { *out_id = KNOB_MEM_TFAW;   *out_safe = 0; return 1; }
        if (hii_strieq(trimmed, "tRRD_L")) { *out_id = KNOB_MEM_TRRD_L; *out_safe = 0; return 1; }
        if (hii_strieq(trimmed, "tRRD_S")) { *out_id = KNOB_MEM_TRRD_S; *out_safe = 0; return 1; }
        if (hii_strieq(trimmed, "tWR"))    { *out_id = KNOB_MEM_TWR;    *out_safe = 0; return 1; }
    }
    return 0;
}

static inline const hii_knob_meta_t *hii_knob_meta(hii_knob_id_t id) {
    static const hii_knob_meta_t meta[KNOB_COUNT] = {
        [KNOB_ABOVE_4G_MMIO]   = { "above-4g",         "Above 4GB MMIO",           "System", 0, 0, 0, "Allows 64-bit GPU BARs above 4 GB (ReBAR prerequisite)" },
        [KNOB_RESIZABLE_BAR]   = { "rebar",            "Resizable BAR",            "PCIe",   0, 0, 0, "BIOS Resizable BAR enable toggle (hardware check above)" },
        [KNOB_MEMORY_PROFILE]  = { "mem-profile",      "Memory Profile",           "RAM",    0, 0, 0, "Read-only audit (Dell MRC rejects custom 1.20V overrides)" },
        [KNOB_SAGV]            = { "sagv",             "SA GV",                    "RAM",    0, 0, 0, "System Agent dynamic gear shift (no-op on Comet Lake-H)" },
        [KNOB_MEM_TCL]         = { "tcl",              "tCL",                      "RAM",    0, 0, 0, "Read-only audit (CAS Latency; 0=AUTO -> 21 @ 2933)" },
        [KNOB_MEM_TRCD_TRP]    = { "trcd-trp",         "tRCD/tRP",                 "RAM",    0, 0, 0, "Read-only audit (RAS-to-CAS / Precharge; 0=AUTO -> 21)" },
        [KNOB_MEM_TRAS]        = { "tras",             "tRAS",                     "RAM",    0, 0, 0, "Read-only audit (Active-to-Precharge; 0=AUTO -> 47)" },
        [KNOB_MEM_TRFC]        = { "trfc",             "tRFC",                     "RAM",    0, 0, 0, "Read-only audit (Refresh Cycle Time; 0=AUTO -> 514)" },
        [KNOB_MEM_NMODE]       = { "nmode",            "NMode",                    "RAM",    0, 0, 0, "Read-only audit (Command Rate; 0=AUTO -> 2N)" },
        [KNOB_DMI_ASPM_SA]     = { "dmi-aspm-sa",      "DMI Link ASPM (SA)",       "PCIe",   1, 1, 0, "Disables CPU-side DMI link sleep (cuts NVMe/PCH jitter)" },
        [KNOB_DMI_ASPM_PCH]    = { "dmi-aspm-pch",     "DMI Link ASPM (PCH)",      "PCIe",   1, 1, 0, "Disables PCH-side DMI link sleep (cuts NVMe/USB jitter)" },
        [KNOB_PEG0_MPS]        = { "peg0-mps",         "PEG0 Max Payload Size",    "PCIe",   0, 0, 0, "PCIe Max Payload Size (255=Auto -> 256B on RTX 3060)" },
        [KNOB_CFG_LOCK]        = { "cfg-lock",         "CFG Lock",                 "CPU",    0, 0, 0, "Locks MSR 0xE2 C-state config (already 0 on Dell 1.38.0)" },
        [KNOB_OC_LOCK]         = { "oc-lock",          "Overclocking Lock",        "CPU",    0, 0, 0, "Locks Flex/OC mailbox (already 0 on Dell 1.38.0)" },
        [KNOB_TCC_OFFSET]      = { "tcc-offset",       "Tcc Activation Offset",    "CPU",    0, 0, 0, "PROCHOT throttle temperature offset (0=100C stock)" },
        [KNOB_PEG0_ASPM]       = { "peg0-aspm",        "PEG0 ASPM (GPU)",          "PCIe",   1, 1, 0, "Disables RTX 3060 PCIe ASPM L0s+L1 mid-frame wake stalls" },
        [KNOB_NATIVE_ASPM]     = { "native-aspm",      "Native ASPM",              "PCIe",   1, 1, 0, "Stops Windows OS from re-enabling PCIe ASPM over BIOS" },
        [KNOB_PCIE_CLK_GATING] = { "pcie-clock-gating","PCIe Clock Gating",        "PCIe",   1, 1, 1, "Keeps PCIe root clocks running continuously (1=Disabled)" },
        [KNOB_PKG_CSTATE_LIMIT]= { "pkg-cstate-limit", "Package C-State Limit",    "CPU",    1, 1, 0, "Caps package sleep at C0/C1 without killing core turbo" },
        [KNOB_C1E]             = { "c1e",              "Enhanced C-states (C1E)",  "CPU",    1, 1, 0, "Stops cores dropping to min clock/voltage on brief pauses" },
        [KNOB_C6DRAM]          = { "c6dram",           "C6DRAM",                   "CPU",    1, 1, 0, "Stops DRAM context flush to PRM memory on C6 entry" },
        [KNOB_EE_TURBO]        = { "ee-turbo",         "Energy Efficient Turbo",   "CPU",    1, 1, 0, "Stops opportunistic turbo bin down-scaling for efficiency" },
        [KNOB_RTH]             = { "rth",              "Race To Halt (RTH)",       "CPU",    1, 1, 0, "Stops clock spikes meant solely to rush into deep C-states" },
        [KNOB_RING_DOWN_BIN]   = { "ring-down-bin",    "Ring Down Bin",            "CPU",    1, 1, 0, "Keeps L3/Ring clock steadier under load (cuts 1% drops)" },
        [KNOB_RT_MEM_TIMING]   = { "rt-mem-timing",    "Realtime Memory Timing",   "RAM",    0, 0, 0, "Post-MRC timing unlock (blocked by MC_LOCK on Dell 1.38.0)" },
        [KNOB_MEM_TREFI]       = { "trefi",            "tREFI",                    "RAM",    0, 0, 0, "Read-only audit (Refresh Interval; 0=AUTO -> 11454 @ 2933)" },
        [KNOB_MEM_TFAW]        = { "tfaw",             "tFAW",                     "RAM",    0, 0, 0, "Read-only audit (Four Activate Window; 0=AUTO -> 31)" },
        [KNOB_MEM_TRRD_L]      = { "trrd-l",           "tRRD_L",                   "RAM",    0, 0, 0, "Read-only audit (Active-to-Active Same BG; 0=AUTO -> 8)" },
        [KNOB_MEM_TRRD_S]      = { "trrd-s",           "tRRD_S",                   "RAM",    0, 0, 0, "Read-only audit (Active-to-Active Diff BG; 0=AUTO -> 4)" },
        [KNOB_MEM_TWR]         = { "twr",              "tWR",                      "RAM",    0, 0, 0, "Read-only audit (Write Recovery Time; 0=AUTO -> 25)" },
    };
    if ((int)id < 0 || (int)id >= (int)KNOB_COUNT) return NULL;
    return &meta[id];
}

static inline const char *hii_find_opt_label(const hii_knob_t *k, uint64_t val) {
    if (!k) return NULL;
    for (uint8_t i = 0; i < k->opt_count; ++i) {
        if (k->opts[i].val == val) return k->opts[i].label;
    }
    return NULL;
}

static inline uint16_t hii_knob_numeric_max(hii_knob_id_t id) {
    switch (id) {
        case KNOB_MEM_TREFI:    return 65535u;
        case KNOB_MEM_TRFC:     return 1023u;
        case KNOB_MEM_TFAW:     return 127u;
        case KNOB_MEM_TRRD_L:   return 31u;
        case KNOB_MEM_TRRD_S:   return 31u;
        case KNOB_MEM_TCL:      return 36u;
        case KNOB_MEM_TRCD_TRP: return 63u;
        case KNOB_MEM_TRAS:     return 90u;
        case KNOB_MEM_NMODE:    return 2u;
        case KNOB_TCC_OFFSET:   return 63u;
        default:                return 255u;
    }
}

static inline int hii_knob_opt_valid(const hii_knob_t *k, uint16_t val) {
    if (!k || !k->found) return 0;
    if (k->opt_count == 0) {
        return val <= hii_knob_numeric_max(k->id);
    }
    for (uint8_t i = 0; i < k->opt_count; ++i) {
        if (k->opts[i].val == val) return 1;
    }
    return 0;
}

/* Parse a single EFI_HII_PACKAGE_FORMS block using already-populated strings in ws */
static inline int hii_parse_forms_package(const uint8_t *pkg, size_t len, const hii_parser_ws_t *ws, hii_parse_result_t *res) {
    if (!pkg || len < 6 || pkg[3] != HII_PKG_FORMS) return 0;

    int depth = 0;
    int active_knob = -1;
    int active_depth = -1;
    size_t pos = 4;

    while (pos + 2 <= len) {
        uint8_t op = pkg[pos];
        uint8_t hdr_byte = pkg[pos + 1];
        uint8_t olen = (uint8_t)(hdr_byte & 0x7Fu);
        int has_scope = (hdr_byte & 0x80u) != 0;
        if (olen < 2 || pos + olen > len) break;

        if (op == IFR_END_OP) {
            if (depth > 0) --depth;
            if (active_knob >= 0 && depth < active_depth) {
                active_knob = -1;
                active_depth = -1;
            }
        } else if (op == IFR_VARSTORE_EFI_OP && olen >= 27) {
            /* +2: VarStoreId(2), +4: Guid(16), +20: Attributes(4), +24: Size(2), +26: Name[] */
            uint16_t vs_id = hii_rd16(pkg + pos + 2);
            int existing = hii_find_varstore(res, vs_id);
            if (existing < 0 && res->varstore_count < HII_MAX_VARSTORES) {
                hii_varstore_t *vs = &res->varstores[res->varstore_count++];
                vs->varstore_id = vs_id;
                vs->guid.a = hii_rd32(pkg + pos + 4);
                vs->guid.b = hii_rd16(pkg + pos + 8);
                vs->guid.c = hii_rd16(pkg + pos + 10);
                for (int d = 0; d < 8; ++d) vs->guid.d[d] = pkg[pos + 12 + d];
                vs->attrs = hii_rd32(pkg + pos + 20);
                vs->size = hii_rd16(pkg + pos + 24);
                size_t ni = 0;
                while (26u + ni < olen && pkg[pos + 26u + ni] != 0 && ni + 1 < sizeof(vs->name)) {
                    vs->name[ni] = (char)pkg[pos + 26u + ni];
                    ++ni;
                }
                vs->name[ni] = '\0';
            }
        } else if ((op == IFR_ONE_OF_OP || op == IFR_NUMERIC_OP) && olen >= 14) {
            ++res->total_questions;
            uint16_t prompt_id = hii_rd16(pkg + pos + 2);
            uint16_t help_id = hii_rd16(pkg + pos + 4);
            uint16_t vs_id = hii_rd16(pkg + pos + 8);
            uint16_t var_off = hii_rd16(pkg + pos + 10);
            uint8_t dflags = pkg[pos + 13];
            uint8_t width = (uint8_t)(1u << (dflags & 0x03u));
            int vs_idx = hii_find_varstore(res, vs_id);
            const char *vs_name = (vs_idx >= 0) ? res->varstores[vs_idx].name : "";

            char trimmed[64];
            char help_trim[160];
            hii_copy_trim(hii_get_str(ws, prompt_id), trimmed, sizeof(trimmed));
            hii_copy_trim(hii_get_str(ws, help_id), help_trim, sizeof(help_trim));

            hii_knob_id_t kid;
            uint8_t safe_w = 0;
            if (hii_match_knob(trimmed, help_trim, vs_name, &kid, &safe_w) && !res->knobs[kid].found) {
                hii_knob_t *k = &res->knobs[kid];
                k->found = 1;
                k->id = kid;
                k->opcode = op;
                k->width_bytes = width;
                k->varstore_id = vs_id;
                k->var_offset = var_off;
                k->varstore_idx = vs_idx;
                k->safe_writable = safe_w;
                k->opt_count = 0;
                hii_copy_trim(kid == KNOB_PEG0_ASPM ? "PEG0 ASPM" : trimmed, k->prompt, sizeof(k->prompt));
                if (op == IFR_ONE_OF_OP && has_scope) {
                    active_knob = (int)kid;
                    active_depth = depth + 1;
                }
            }
        } else if (op == IFR_ONE_OF_OPTION_OP && olen >= 7 && active_knob >= 0) {
            hii_knob_t *k = &res->knobs[active_knob];
            if (k->opt_count < HII_MAX_OPTIONS) {
                uint16_t opt_str_id = hii_rd16(pkg + pos + 2);
                uint8_t val_type = pkg[pos + 5];
                uint16_t val = 0;
                if (val_type == 0) val = pkg[pos + 6];
                else if (val_type == 1 && olen >= 8) val = hii_rd16(pkg + pos + 6);
                else val = pkg[pos + 6];
                hii_option_t *o = &k->opts[k->opt_count++];
                o->val = val;
                hii_copy_trim(hii_get_str(ws, opt_str_id), o->label, sizeof(o->label));
            }
        }

        if (has_scope) ++depth;
        pos += olen;
    }
    return 1;
}

/* Parse a standard UEFI HII ExportPackageLists buffer (sequence of EFI_HII_PACKAGE_LIST_HEADER) */
static inline int hii_parse_package_list(const uint8_t *buf, size_t len, hii_parser_ws_t *ws, hii_parse_result_t *res) {
    hii_zero(res, sizeof(*res));
    if (!buf || len < 20) return 0;

    size_t list_off = 0;
    while (list_off + 20 <= len) {
        uint32_t list_len = hii_rd32(buf + list_off + 16);
        if (list_len < 24 || list_off + list_len > len) break;

        /* First pass over packages in this list: find English string package (fallback to first string pkg) */
        int found_en = 0;
        size_t first_str_off = 0, first_str_len = 0;
        size_t pkg_off = list_off + 20;
        size_t list_end = list_off + list_len;

        while (pkg_off + 4 <= list_end) {
            uint32_t plen = hii_rd24(buf + pkg_off);
            uint8_t ptype = buf[pkg_off + 3];
            if (ptype == HII_PKG_END || plen < 4 || pkg_off + plen > list_end) break;
            if (ptype == HII_PKG_STRINGS) {
                ++res->str_pkg_count;
                int is_en = 0;
                if (!found_en && hii_parse_string_package(buf + pkg_off, plen, ws, 1, &is_en)) {
                    found_en = 1;
                    res->has_english_strings = 1;
                } else if (first_str_off == 0) {
                    first_str_off = pkg_off;
                    first_str_len = plen;
                }
            }
            pkg_off += plen;
        }
        if (!found_en && first_str_off > 0) {
            hii_parse_string_package(buf + first_str_off, first_str_len, ws, 0, NULL);
        }

        /* Second pass: parse all FORMS packages in this list */
        pkg_off = list_off + 20;
        while (pkg_off + 4 <= list_end) {
            uint32_t plen = hii_rd24(buf + pkg_off);
            uint8_t ptype = buf[pkg_off + 3];
            if (ptype == HII_PKG_END || plen < 4 || pkg_off + plen > list_end) break;
            if (ptype == HII_PKG_FORMS) {
                ++res->form_pkg_count;
                hii_parse_forms_package(buf + pkg_off, plen, ws, res);
            }
            pkg_off += plen;
        }

        list_off = list_end;
    }
    return (res->form_pkg_count > 0 || res->varstore_count > 0);
}

/* Scan an extracted PE32 Setup driver binary (e.g. Setup_body.efi) for embedded HII String + Forms packages */
static inline int hii_scan_raw_pe_or_blob(const uint8_t *buf, size_t len, hii_parser_ws_t *ws, hii_parse_result_t *res) {
    hii_zero(res, sizeof(*res));
    if (!buf || len < 64) return 0;

    /* Locate en-US / en* EFI_HII_PACKAGE_STRINGS by checking "en-US" or "en" at +46 and package type 0x04 */
    int str_loaded = 0;
    for (size_t pos = 0; pos + 64 <= len; ++pos) {
        if (buf[pos + 3] != HII_PKG_STRINGS) continue;
        if (pos + 48 > len) continue;
        if (buf[pos + 46] != 'e' || buf[pos + 47] != 'n') continue;
        uint32_t plen = hii_rd24(buf + pos);
        uint32_t hdr_sz = hii_rd32(buf + pos + 4);
        uint32_t str_off = hii_rd32(buf + pos + 8);
        if (plen < 64 || pos + plen > len || hdr_sz < 47 || hdr_sz > 256 || str_off < hdr_sz || str_off >= plen) continue;
        int is_en = 0;
        if (hii_parse_string_package(buf + pos, plen, ws, 1, &is_en) && is_en) {
            ++res->str_pkg_count;
            res->has_english_strings = 1;
            str_loaded = 1;
            break;
        }
    }
    if (!str_loaded) return 0;

    /* Scan for EFI_HII_PACKAGE_FORMS headers (type 0x02 immediately followed by FormSet opcode 0x0E with scope bit) */
    for (size_t pos = 0; pos + 32 <= len; ++pos) {
        if (buf[pos + 3] != HII_PKG_FORMS) continue;
        if (buf[pos + 4] != IFR_FORM_SET_OP || (buf[pos + 5] & 0x80u) == 0 || (buf[pos + 5] & 0x7Fu) < 0x16u) continue;
        uint32_t plen = hii_rd24(buf + pos);
        if (plen < 64 || pos + plen > len) continue;
        ++res->form_pkg_count;
        hii_parse_forms_package(buf + pos, plen, ws, res);
        pos += plen - 1;
    }
    return (res->form_pkg_count > 0 && res->varstore_count > 0);
}

#endif /* HII_IFR_PARSER_H */
