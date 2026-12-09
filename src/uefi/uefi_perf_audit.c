/*
 * uefi_perf_audit.c - Bare-Metal Pre-Boot UEFI Performance Auditor & Guarded Unlocker
 *
 * 1. PCIe Hardware Auditor (100% Read-Only):
 *    Enumerates EFI_PCI_IO_PROTOCOL Display Controllers (Class 0x03), reads BAR0..BAR5
 *    (detecting 64-bit Above-4G MMIO allocation), decodes PCIe Link Speed/Width,
 *    live ASPM (L0s/L1), DevControl Max Payload Size, and walks PCIe Extended
 *    Capabilities (0x100+) for Resizable BAR (ExtCap 0x0015).
 *
 * 2. Dynamic UEFI HII / IFR Discovery + NVRAM Live State:
 *    Queries EFI_HII_DATABASE_PROTOCOL->ExportPackageLists(NULL, ...), parses
 *    all HII String & Forms packages via shared hii_ifr_parser.h (zero hardcoded
 *    BIOS offsets), reads each discovered knob's live NVRAM value, and checks
 *    Dell EC 0x0E9A recovery latch status (read-only warning if active).
 *
 * 3. Guarded Interactive Toggle + Verified Readback + One-Key [R] Stock Restore:
 *    Before writing any VarStore (SaSetup / CpuSetup / PchSetup), backs up exact
 *    original bytes to dedicated NVRAM backup variables (PerfBak_<Name>), writes
 *    the modified VarStore with immediate full-buffer GetVariable readback, and
 *    supports [R] Stock Restore across all backed-up VarStores.
 */

#include "../common/hii_ifr_parser.h"
#include "../common/perf_job.h"

typedef uint64_t EFI_STATUS;
typedef uint64_t UINTN;
typedef uint16_t CHAR16;

typedef struct { uint32_t a; uint16_t b, c; uint8_t d[8]; } EFI_GUID;
typedef struct { uint64_t signature; uint32_t revision, size, crc, reserved; } EFI_HEADER;

/* Freestanding intrinsics in case compiler lowers struct zeroing/copying */
void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

typedef struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_OUTPUT;
struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    void *reset;
    EFI_STATUS (*output_string)(EFI_OUTPUT *, const CHAR16 *);
};

typedef struct { uint16_t scan_code, unicode_char; } EFI_KEY;
typedef struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL EFI_INPUT;
struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL {
    EFI_STATUS (*reset)(EFI_INPUT *, uint8_t);
    EFI_STATUS (*read_key)(EFI_INPUT *, EFI_KEY *);
    void *wait_for_key;
};

typedef struct {
    EFI_HEADER header;
    void *get_time, *set_time, *get_wakeup, *set_wakeup, *set_virtual_map, *convert_pointer;
    EFI_STATUS (*get_variable)(const CHAR16 *, const EFI_GUID *, uint32_t *, UINTN *, void *);
    void *next_variable;
    EFI_STATUS (*set_variable)(const CHAR16 *, const EFI_GUID *, uint32_t, UINTN, const void *);
    void *get_next_high_mono;
    void (*reset_system)(uint32_t reset_type, EFI_STATUS status, UINTN data_size, void *data);
} EFI_RUNTIME;

typedef struct {
    EFI_HEADER header;
    void *raise_tpl, *restore_tpl;
    void *allocate_pages, *free_pages, *get_memory_map;
    EFI_STATUS (*allocate_pool)(uint32_t pool_type, UINTN size, void **buffer);
    EFI_STATUS (*free_pool)(void *buffer);
    EFI_STATUS (*create_event)(uint32_t, UINTN, void *, void *, void **);
    EFI_STATUS (*set_timer)(void *, uint32_t, uint64_t);
    EFI_STATUS (*wait_for_event)(UINTN, void **, UINTN *);
    void *signal_event;
    EFI_STATUS (*close_event)(void *);
    void *check_event;
    void *install_proto, *reinstall_proto, *uninstall_proto;
    EFI_STATUS (*handle_protocol)(void *handle, const EFI_GUID *proto, void **iface);
    void *reserved_boot;
    void *register_proto_notify, *locate_handle, *locate_device_path, *install_cfg_table;
    void *load_image, *start_image, *exit_boot, *unload_image, *exit_boot_services;
    void *get_next_mono;
    EFI_STATUS (*stall)(UINTN);
    void *set_watchdog_timer;
    void *connect_ctrl, *disconnect_ctrl;
    void *open_proto, *close_proto, *open_proto_info;
    void *protos_per_handle;
    EFI_STATUS (*locate_handle_buffer)(uint32_t search_type, const EFI_GUID *proto, void *search_key, UINTN *no_handles, void ***buf);
    EFI_STATUS (*locate_protocol)(const EFI_GUID *, void *, void **);
} EFI_BOOT;

typedef struct {
    EFI_GUID vendor_guid;
    void *vendor_table;
} EFI_CONFIG_TABLE;

typedef struct {
    EFI_HEADER header;
    CHAR16 *vendor; uint32_t revision; uint32_t pad;
    void *con_in_handle; EFI_INPUT *con_in; void *con_out_handle;
    EFI_OUTPUT *con_out;
    void *stderr_handle, *stderr_output;
    EFI_RUNTIME *runtime;
    EFI_BOOT *boot;
    UINTN num_table_entries;
    EFI_CONFIG_TABLE *config_table;
} EFI_SYSTEM;

typedef struct EFI_PCI_IO EFI_PCI_IO;
typedef struct {
    EFI_STATUS (*read)(EFI_PCI_IO *, uint32_t width, uint32_t offset, UINTN count, void *buf);
    EFI_STATUS (*write)(EFI_PCI_IO *, uint32_t width, uint32_t offset, UINTN count, void *buf);
} EFI_PCI_IO_CONFIG_ACCESS;

struct EFI_PCI_IO {
    void *poll_mem, *poll_io;
    EFI_PCI_IO_CONFIG_ACCESS mem;
    EFI_PCI_IO_CONFIG_ACCESS io;
    EFI_PCI_IO_CONFIG_ACCESS pci;
    void *copy_mem, *map, *unmap, *alloc_buf, *free_buf, *flush;
    EFI_STATUS (*get_location)(EFI_PCI_IO *, UINTN *seg, UINTN *bus, UINTN *dev, UINTN *func);
};

typedef struct EFI_HII_DB EFI_HII_DB;
struct EFI_HII_DB {
    void *new_pkg_list;
    void *remove_pkg_list;
    void *update_pkg_list;
    void *list_pkg_lists;
    EFI_STATUS (*export_pkg_lists)(EFI_HII_DB *, void *handle, UINTN *buf_size, void *buf);
};

typedef struct DELL_EC_AGENT DELL_EC_AGENT;
struct DELL_EC_AGENT {
    void *reserved0, *reserved1;
    EFI_STATUS (*get_property)(DELL_EC_AGENT *, uint32_t prop_id, const EFI_GUID *ns, uint64_t *size, void *buf);
    EFI_STATUS (*set_property)(DELL_EC_AGENT *, uint32_t prop_id, const EFI_GUID *ns, uint64_t size, const void *buf);
};

typedef struct DELL_VAR2_PROTO DELL_VAR2_PROTO;
struct DELL_VAR2_PROTO {
    EFI_STATUS (*get_property)(DELL_VAR2_PROTO *, uint32_t prop_id, const EFI_GUID *ns, uint64_t *size, void *buf);
    EFI_STATUS (*set_property)(DELL_VAR2_PROTO *, uint32_t prop_id, const EFI_GUID *ns, uint64_t size, const void *buf);
};

typedef struct {
    uint32_t revision;
    uint32_t pad;
    void    *parent_handle;
    void    *system_table;
    void    *device_handle;
} EFI_LOADED_IMAGE;

typedef struct EFI_FILE EFI_FILE;
struct EFI_FILE {
    uint64_t revision;
    EFI_STATUS (*open)(EFI_FILE *, EFI_FILE **, CHAR16 *, uint64_t, uint64_t);
    EFI_STATUS (*close)(EFI_FILE *);
    EFI_STATUS (*delete_file)(EFI_FILE *);
    EFI_STATUS (*read)(EFI_FILE *, UINTN *, void *);
    EFI_STATUS (*write)(EFI_FILE *, UINTN *, const void *);
    void *get_pos;
    void *set_pos;
    void *get_info;
    void *set_info;
    EFI_STATUS (*flush)(EFI_FILE *);
};

typedef struct EFI_SIMPLE_FS EFI_SIMPLE_FS;
struct EFI_SIMPLE_FS {
    uint64_t revision;
    EFI_STATUS (*open_volume)(EFI_SIMPLE_FS *, EFI_FILE **);
};

#define EFI_FILE_MODE_READ   0x0000000000000001ULL
#define EFI_FILE_MODE_WRITE  0x0000000000000002ULL
#define EFI_FILE_MODE_CREATE 0x8000000000000000ULL

_Static_assert(sizeof(EFI_GUID) == 16 && sizeof(UINTN) == 8, "UEFI x64 ABI required");
_Static_assert(offsetof(EFI_LOADED_IMAGE, device_handle) == 24, "device_handle offset");
_Static_assert(offsetof(EFI_SIMPLE_FS, open_volume) == 8, "open_volume offset");
_Static_assert(offsetof(EFI_FILE, open) == 8, "file.open offset");
_Static_assert(offsetof(EFI_FILE, close) == 16, "file.close offset");
_Static_assert(offsetof(EFI_FILE, delete_file) == 24, "file.delete offset");
_Static_assert(offsetof(EFI_FILE, read) == 32, "file.read offset");
_Static_assert(offsetof(EFI_FILE, write) == 40, "file.write offset");
_Static_assert(offsetof(EFI_FILE, flush) == 80, "file.flush offset");
_Static_assert(offsetof(EFI_SYSTEM, con_out) == 64, "con_out offset");
_Static_assert(offsetof(EFI_SYSTEM, runtime) == 88, "runtime offset");
_Static_assert(offsetof(EFI_SYSTEM, boot) == 96, "boot offset");
_Static_assert(offsetof(EFI_SYSTEM, num_table_entries) == 104, "num_table_entries offset");
_Static_assert(offsetof(EFI_SYSTEM, config_table) == 112, "config_table offset");
_Static_assert(offsetof(EFI_BOOT, allocate_pool) == 64, "allocate_pool offset");
_Static_assert(offsetof(EFI_BOOT, free_pool) == 72, "free_pool offset");
_Static_assert(offsetof(EFI_BOOT, create_event) == 80, "create_event offset");
_Static_assert(offsetof(EFI_BOOT, handle_protocol) == 152, "handle_protocol offset");
_Static_assert(offsetof(EFI_BOOT, stall) == 248, "stall offset");
_Static_assert(offsetof(EFI_BOOT, locate_handle_buffer) == 312, "locate_handle_buffer offset");
_Static_assert(offsetof(EFI_BOOT, locate_protocol) == 320, "locate_protocol offset");
_Static_assert(offsetof(EFI_PCI_IO, pci) == 0x30, "pci.read offset");
_Static_assert(offsetof(EFI_PCI_IO, get_location) == 0x70, "get_location offset");
_Static_assert(offsetof(EFI_HII_DB, export_pkg_lists) == 0x20, "export_pkg_lists offset");

static const EFI_GUID pci_io_guid       = {0x4cf5b200, 0x68b8, 0x4ca5, {0x9e,0xec,0xb2,0x3e,0x3f,0x50,0x02,0x9a}};
static const EFI_GUID hii_db_guid       = {0xef9fc172, 0xa1b2, 0x4693, {0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static const EFI_GUID loaded_image_guid = {0x5b1b31a1, 0x9562, 0x11d2, {0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const EFI_GUID simple_fs_guid    = {0x0964e5b22, 0x6459, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const EFI_GUID ec_agent_guid     = {0x00c051df, 0x0e01, 0x4640, {0xbc,0xdb,0xfa,0xcb,0x21,0x78,0x85,0xb0}};
static const EFI_GUID dell_var2_guid    = {0x71db7b7e, 0x4165, 0x48fa, {0xac,0x9d,0xf9,0xaf,0x4c,0xef,0xc5,0x34}};
static const EFI_GUID dell_ns_guid      = {0x417acee0, 0x6fa9, 0x4a82, {0x99,0xd7,0xf9,0xb1,0xdd,0x27,0x1e,0x48}};
static const EFI_GUID hob_list_guid     = {0x7739f24c, 0x93d7, 0x11d4, {0x9a,0x3a,0x00,0x90,0x27,0x3f,0xc1,0x4d}};
/* Dedicated vendor backup GUID for PerfBak_<VarStore> snapshots */
static const EFI_GUID perf_bak_guid     = {0x9d7a31e2, 0x4b15, 0x4f0c, {0xa8,0x21,0x5e,0x73,0x91,0xc4,0x0b,0x55}};

/* Static buffers (~4 KB max VarStore size for PchSetup 0x8DE / Setup 0x864) */
#define MAX_VAR_BYTES 4096u
static hii_parser_ws_t    g_ws;
static hii_parse_result_t g_hii;
static perf_job_t         g_job;
static uint8_t            g_var_buf[MAX_VAR_BYTES];
static uint8_t            g_rb_buf[MAX_VAR_BYTES];
static uint8_t            g_bak_buf[MAX_VAR_BYTES];
static char               g_res_log[4096];
static size_t             g_res_len = 0;

static void puts16(EFI_SYSTEM *st, const CHAR16 *s) {
    st->con_out->output_string(st->con_out, s);
}

static void puts_ascii(EFI_SYSTEM *st, const char *s) {
    CHAR16 buf[96];
    size_t j = 0;
    for (size_t i = 0; s[i]; ++i) {
        buf[j++] = (CHAR16)(uint8_t)s[i];
        if (j + 1 >= 96) {
            buf[j] = 0;
            puts16(st, buf);
            j = 0;
        }
    }
    if (j > 0) {
        buf[j] = 0;
        puts16(st, buf);
    }
}

static void print_hex64(EFI_SYSTEM *st, uint64_t val, int nibbles) {
    CHAR16 buf[20];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < nibbles; ++i) {
        unsigned nib = (unsigned)((val >> ((nibbles - 1 - i) * 4)) & 0xFU);
        buf[2 + i] = (CHAR16)(nib < 10 ? ('0' + nib) : ('A' + nib - 10));
    }
    buf[2 + nibbles] = 0;
    puts16(st, buf);
}

static void print_dec(EFI_SYSTEM *st, uint64_t v) {
    CHAR16 buf[24];
    int i = 0;
    if (v == 0) { puts16(st, L"0"); return; }
    while (v > 0 && i < 22) {
        buf[i++] = (CHAR16)('0' + (v % 10));
        v /= 10;
    }
    CHAR16 rev[24];
    for (int j = 0; j < i; ++j) rev[j] = buf[i - 1 - j];
    rev[i] = 0;
    puts16(st, rev);
}

static void ascii_to_char16(const char *src, CHAR16 *dst, size_t max_cch) {
    size_t i = 0;
    for (; src[i] && i + 1 < max_cch; ++i) dst[i] = (CHAR16)(uint8_t)src[i];
    dst[i] = 0;
}

static void make_bak_name(const char *vs_name, CHAR16 *dst, size_t max_cch) {
    const CHAR16 *pfx = L"PerfBak_";
    size_t i = 0;
    while (pfx[i] && i + 1 < max_cch) { dst[i] = pfx[i]; ++i; }
    for (size_t k = 0; vs_name[k] && i + 1 < max_cch; ++k) dst[i++] = (CHAR16)(uint8_t)vs_name[k];
    dst[i] = 0;
}

static CHAR16 wait_key_60s(EFI_SYSTEM *st) {
    if (!st->con_in || !st->con_in->wait_for_key) return 0;
    if (st->con_in->reset) st->con_in->reset(st->con_in, 0);
    void *timer = 0, *events[2];
    UINTN idx = 0;
    EFI_KEY key = {0, 0};
    if (st->boot->create_event(0x80000000U, 0, 0, 0, &timer) != 0) return 0;
    if (st->boot->set_timer(timer, 2, 600000000ULL) != 0) {
        st->boot->close_event(timer);
        return 0;
    }
    events[0] = st->con_in->wait_for_key;
    events[1] = timer;
    EFI_STATUS ws = st->boot->wait_for_event(2, events, &idx);
    st->boot->close_event(timer);
    if (ws != 0 || idx != 0) return 0;
    if (st->con_in->read_key(st->con_in, &key) != 0) return 0;
    if (key.unicode_char >= 'a' && key.unicode_char <= 'z')
        return (CHAR16)(key.unicode_char - 'a' + 'A');
    return key.unicode_char;
}

static void print_bar_mb(EFI_SYSTEM *st, uint32_t mb) {
    if (mb >= 1024u) {
        print_dec(st, mb / 1024u);
        puts16(st, L" GB");
    } else {
        print_dec(st, mb);
        puts16(st, L" MB");
    }
}

static uint64_t rdmsr_safe(uint32_t reg) {
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    if ((eax & 0x0FFF0FF0U) != 0x000A0650U || (edx & (1U << 5)) == 0) return 0xFFFFFFFFFFFFFFFFULL;
    uint32_t lo = 0, hi = 0;
    __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(reg));
    return ((uint64_t)hi << 32) | lo;
}

static uint32_t read_pei_boot_mode(EFI_SYSTEM *st) {
    if (!st->config_table) return 0xFFFFFFFFU;
    for (UINTN i = 0; i < st->num_table_entries && i < 128; ++i) {
        if (memcmp(&st->config_table[i].vendor_guid, &hob_list_guid, 16) == 0 && st->config_table[i].vendor_table) {
            const uint8_t *p = (const uint8_t *)st->config_table[i].vendor_table;
            uint16_t htype = *(const uint16_t *)(p + 0);
            uint16_t hlen  = *(const uint16_t *)(p + 2);
            if (htype == 0x0001 && hlen >= 56) {
                return *(const uint32_t *)(p + 12); /* PHIT BootMode at +12 */
            }
        }
    }
    return 0xFFFFFFFFU;
}

static EFI_STATUS read_ec_0e9a(EFI_SYSTEM *st,
                               DELL_EC_AGENT **out_ec, DELL_VAR2_PROTO **out_v2,
                               uint8_t *out_val, int *via_which,
                               EFI_STATUS *out_ec_loc, EFI_STATUS *out_ec_get,
                               EFI_STATUS *out_v2_loc, EFI_STATUS *out_v2_get) {
    *out_ec = 0; *out_v2 = 0; *via_which = 0;
    *out_ec_loc = 0x800000000000000EULL; *out_ec_get = 0x800000000000000EULL;
    *out_v2_loc = 0x800000000000000EULL; *out_v2_get = 0x800000000000000EULL;

    DELL_EC_AGENT *ec = 0;
    *out_ec_loc = st->boot->locate_protocol(&ec_agent_guid, 0, (void **)&ec);
    if (*out_ec_loc == 0 && ec && ec->get_property && ec->set_property) {
        *out_ec = ec;
        uint64_t sz = 1; uint8_t v = 0xFF;
        *out_ec_get = ec->get_property(ec, 0x0E9A, &dell_ns_guid, &sz, &v);
        if (*out_ec_get == 0 && sz == 1) { *out_val = v; *via_which = 1; return 0; }
    }

    DELL_VAR2_PROTO *v2 = 0;
    *out_v2_loc = st->boot->locate_protocol(&dell_var2_guid, 0, (void **)&v2);
    if (*out_v2_loc == 0 && v2 && v2->get_property && v2->set_property) {
        *out_v2 = v2;
        uint64_t sz = 1; uint8_t v = 0xFF;
        *out_v2_get = v2->get_property(v2, 0x0E9A, &dell_ns_guid, &sz, &v);
        if (*out_v2_get == 0 && sz == 1) { *out_val = v; *via_which = 2; return 0; }
    }
    return 0x800000000000000EULL;
}

static EFI_STATUS clear_ec_0e9a(DELL_EC_AGENT *ec, DELL_VAR2_PROTO *v2, uint8_t *after_val) {
    uint8_t zero = 0;
    EFI_STATUS ws = 0x800000000000000EULL;
    if (ec && ec->set_property && ec->get_property) {
        ws = ec->set_property(ec, 0x0E9A, &dell_ns_guid, 1, &zero);
        if (ws == 0) {
            uint64_t sz = 1; uint8_t rb = 0xFF;
            EFI_STATUS rs = ec->get_property(ec, 0x0E9A, &dell_ns_guid, &sz, &rb);
            if (rs == 0 && sz == 1) { *after_val = rb; return rb == 0 ? 0 : 0x8000000000000007ULL; }
            return rs;
        }
    }
    if (v2 && v2->set_property && v2->get_property) {
        ws = v2->set_property(v2, 0x0E9A, &dell_ns_guid, 1, &zero);
        if (ws == 0) {
            uint64_t sz = 1; uint8_t rb = 0xFF;
            EFI_STATUS rs = v2->get_property(v2, 0x0E9A, &dell_ns_guid, &sz, &rb);
            if (rs == 0 && sz == 1) { *after_val = rb; return rb == 0 ? 0 : 0x8000000000000007ULL; }
            return rs;
        }
    }
    return ws;
}

/* ---------------- Section 1: Read-Only PCIe Display & ReBAR Audit ---------------- */

static void audit_pcie_displays(EFI_SYSTEM *st) {
    puts16(st, L"\r\n[1] PCIe Display & Resizable BAR Hardware Audit (Read-Only)\r\n");
    UINTN hcnt = 0;
    void **handles = 0;
    if (st->boot->locate_handle_buffer(2 /* ByProtocol */, &pci_io_guid, 0, &hcnt, &handles) != 0 || hcnt == 0) {
        puts16(st, L"  No EFI_PCI_IO_PROTOCOL handles found.\r\n");
        return;
    }

    int disp_found = 0;
    for (UINTN i = 0; i < hcnt; ++i) {
        EFI_PCI_IO *pci = 0;
        if (st->boot->handle_protocol(handles[i], &pci_io_guid, (void **)&pci) != 0 || !pci) continue;

        uint32_t hdr[16] = {0};
        /* Read first 16 DWORDs of PCI config header (EfiPciIoWidthUint32 = 2) */
        if (pci->pci.read(pci, 2, 0, 16, hdr) != 0) continue;

        uint16_t vid = (uint16_t)(hdr[0] & 0xFFFFu);
        uint16_t did = (uint16_t)(hdr[0] >> 16);
        uint8_t base_cls = (uint8_t)(hdr[2] >> 24);
        uint8_t sub_cls  = (uint8_t)((hdr[2] >> 16) & 0xFFu);
        uint8_t hdr_type = (uint8_t)((hdr[3] >> 16) & 0x7Fu);
        if (vid == 0xFFFFu || base_cls != 0x03u || hdr_type != 0x00u) continue;

        ++disp_found;
        UINTN seg = 0, bus = 0, dev = 0, fn = 0;
        if (pci->get_location) pci->get_location(pci, &seg, &bus, &dev, &fn);

        puts16(st, L"  GPU @ ");
        print_dec(st, bus); puts16(st, L":"); print_dec(st, dev); puts16(st, L"."); print_dec(st, fn);
        puts16(st, L"  VID:DID="); print_hex64(st, vid, 4); puts16(st, L":"); print_hex64(st, did, 4);
        puts16(st, sub_cls == 0x00u ? L" (VGA)" : sub_cls == 0x02u ? L" (3D)" : L" (Display)");
        puts16(st, L"\r\n");

        /* Check 64-bit MMIO BARs >= 4 GiB */
        int above4g_bar = 0;
        for (int b = 0; b < 6; ++b) {
            uint32_t bar = hdr[4 + b];
            if ((bar & 1u) == 0 && (bar & 6u) == 4u && b + 1 < 6) {
                uint64_t addr = ((uint64_t)hdr[4 + b + 1] << 32) | (bar & ~0xFULL);
                if (addr >= 0x100000000ULL) above4g_bar = 1;
                puts16(st, L"    64-bit BAR"); print_dec(st, (uint64_t)b);
                puts16(st, L" = "); print_hex64(st, addr, 12);
                puts16(st, addr >= 0x100000000ULL ? L" [ABOVE 4G]\r\n" : L" [BELOW 4G]\r\n");
                ++b;
            }
        }
        (void)above4g_bar;

        /* Walk standard PCI capability list from 0x34 for PCIe CapID 0x10 */
        uint32_t st_cmd = hdr[1];
        if ((st_cmd >> 16) & 0x10u) {
            uint8_t cap_ptr = (uint8_t)(hdr[13] & 0xFCu);
            for (int hop = 0; hop < 48 && cap_ptr >= 0x40u; ++hop) {
                uint32_t cap_dw = 0;
                if (pci->pci.read(pci, 2, cap_ptr, 1, &cap_dw) != 0) break;
                uint8_t cap_id = (uint8_t)(cap_dw & 0xFFu);
                uint8_t next   = (uint8_t)((cap_dw >> 8) & 0xFCu);
                if (cap_id == 0x10u) {
                    uint32_t devctl = 0, lnkctl_sts = 0;
                    pci->pci.read(pci, 2, cap_ptr + 0x08u, 1, &devctl);
                    pci->pci.read(pci, 2, cap_ptr + 0x10u, 1, &lnkctl_sts);
                    uint16_t lnkctl = (uint16_t)(lnkctl_sts & 0xFFFFu);
                    uint16_t lnksts = (uint16_t)(lnkctl_sts >> 16);
                    uint32_t spd = lnksts & 0x0Fu;
                    uint32_t wdt = (lnksts >> 4) & 0x3Fu;
                    uint32_t mps = 128u << ((devctl >> 5) & 7u);
                    uint32_t aspm = lnkctl & 3u;
                    puts16(st, L"    PCIe Link  : Gen"); print_dec(st, spd);
                    puts16(st, L" x"); print_dec(st, wdt);
                    puts16(st, L" | MPS="); print_dec(st, mps); puts16(st, L"B");
                    puts16(st, aspm == 0 ? L" | ASPM=Disabled\r\n" :
                               aspm == 1 ? L" | ASPM=L0s\r\n" :
                               aspm == 2 ? L" | ASPM=L1\r\n" : L" | ASPM=L0s+L1\r\n");
                    break;
                }
                cap_ptr = next;
            }

            /* Walk PCIe Extended Capabilities from 0x100 for Resizable BAR (0x0015) */
            uint16_t ext_off = 0x100u;
            int found_rebar = 0;
            for (int hop = 0; hop < 64 && ext_off >= 0x100u && ext_off < 0xFFCu; ++hop) {
                uint32_t ehdr = 0;
                if (pci->pci.read(pci, 2, ext_off, 1, &ehdr) != 0 || ehdr == 0 || ehdr == 0xFFFFFFFFu) break;
                uint16_t eid  = (uint16_t)(ehdr & 0xFFFFu);
                uint16_t enxt = (uint16_t)((ehdr >> 20) & 0xFFCu);
                if (eid == 0x0015u) {
                    found_rebar = 1;
                    uint32_t ctl0 = 0;
                    pci->pci.read(pci, 2, ext_off + 0x08u, 1, &ctl0);
                    uint32_t num_bars = (ctl0 >> 5) & 0x07u;
                    if (num_bars == 0) num_bars = 1;
                    if (num_bars > 6) num_bars = 6;
                    for (uint32_t entry = 0; entry < num_bars; ++entry) {
                        uint32_t cap = 0, ctl = 0;
                        pci->pci.read(pci, 2, ext_off + 0x04u + entry * 8u, 1, &cap);
                        pci->pci.read(pci, 2, ext_off + 0x08u + entry * 8u, 1, &ctl);
                        uint32_t bar_idx = ctl & 0x07u;
                        uint32_t cur_pow = (ctl >> 8) & 0x1Fu;
                        uint32_t cur_mb  = (cur_pow < 20u) ? (1u << cur_pow) : 0u;
                        uint32_t sup_mask = cap >> 4;
                        uint32_t max_mb = 0;
                        for (uint32_t b = 0; b < 20u; ++b) {
                            if ((sup_mask >> b) & 1u) max_mb = 1u << b;
                        }
                        puts16(st, L"    ReBAR Cap  : ACTIVE BAR"); print_dec(st, bar_idx);
                        puts16(st, L" = "); print_bar_mb(st, cur_mb);
                        puts16(st, L" (Max Supported = "); print_bar_mb(st, max_mb);
                        if (max_mb <= 64u) puts16(st, L" [MMIO REG])\r\n");
                        else if (cur_mb >= max_mb && cur_mb >= 512u) puts16(st, L" [UNLOCKED])\r\n");
                        else if (cur_mb < max_mb) puts16(st, L" [CAPPED])\r\n");
                        else puts16(st, L" [STANDARD])\r\n");
                    }
                    break;
                }
                ext_off = enxt;
            }
            if (!found_rebar) {
                puts16(st, L"    ReBAR Cap  : ExtCap 0x0015 not exposed by device\r\n");
            }
        }
    }
    if (!disp_found) puts16(st, L"  No PCI Display devices found.\r\n");
    st->boot->free_pool(handles);
}

static inline uint32_t mmio_rd32(uint64_t addr) {
    return *(const volatile uint32_t *)(uintptr_t)addr;
}

/* ---------------- Section 2: NVRAM Read / Backup / Restore Helpers ---------------- */

static uint64_t read_knob_val(const uint8_t *buf, const hii_knob_t *k) {
    if (k->width_bytes == 2) return hii_rd16(buf + k->var_offset);
    return buf[k->var_offset];
}

static void write_knob_val(uint8_t *buf, const hii_knob_t *k, uint16_t val) {
    if (k->width_bytes == 2) {
        buf[k->var_offset + 0] = (uint8_t)(val & 0xFFu);
        buf[k->var_offset + 1] = (uint8_t)((val >> 8) & 0xFFu);
    } else {
        buf[k->var_offset] = (uint8_t)(val & 0xFFu);
    }
}

static const char *find_opt_label(const hii_knob_t *k, uint64_t val) {
    return hii_find_opt_label(k, val);
}

static void puts_padded(EFI_SYSTEM *st, const char *s, size_t width) {
    char buf[48];
    size_t n = 0;
    if (width >= sizeof(buf)) width = sizeof(buf) - 1;
    while (s && s[n] && n < width) { buf[n] = s[n]; ++n; }
    while (n < width) buf[n++] = ' ';
    buf[n] = '\0';
    puts_ascii(st, buf);
}

static int read_varstore_nvram(EFI_SYSTEM *st, const hii_varstore_t *vs, uint8_t *buf, uint32_t *out_attrs, UINTN *out_sz) {
    CHAR16 wname[48];
    ascii_to_char16(vs->name, wname, 48);
    UINTN sz = MAX_VAR_BYTES;
    uint32_t attrs = 0;
    EFI_STATUS s = st->runtime->get_variable(wname, (const EFI_GUID *)&vs->guid, &attrs, &sz, buf);
    if (s != 0) return 0;
    if (out_attrs) *out_attrs = attrs;
    if (out_sz) *out_sz = sz;
    return 1;
}

static int ensure_backup_and_write_knob(EFI_SYSTEM *st, const hii_knob_t *k, uint16_t new_val) {
    if (!k->found || k->varstore_idx < 0) return 0;
    const hii_varstore_t *vs = &g_hii.varstores[k->varstore_idx];
    uint32_t attrs = 0;
    UINTN sz = 0;
    if (!read_varstore_nvram(st, vs, g_var_buf, &attrs, &sz) || k->var_offset + k->width_bytes > sz) {
        puts16(st, L"  ERROR: Failed to read target NVRAM VarStore.\r\n");
        return 0;
    }

    /* Save stock backup PerfBak_<VarStore> once before any modification */
    CHAR16 bak_name[64];
    make_bak_name(vs->name, bak_name, 64);
    UINTN bsz = MAX_VAR_BYTES;
    uint32_t battrs = 0;
    if (st->runtime->get_variable(bak_name, &perf_bak_guid, &battrs, &bsz, g_bak_buf) != 0) {
        puts16(st, L"  Saving one-time stock backup "); puts16(st, bak_name); puts16(st, L"... ");
        EFI_STATUS bs = st->runtime->set_variable(bak_name, &perf_bak_guid, 7 /* NV+BS+RT */, sz, g_var_buf);
        if (bs != 0) {
            puts16(st, L"FAILED (status="); print_hex64(st, bs, 16); puts16(st, L"). Aborting write.\r\n");
            return 0;
        }
        puts16(st, L"OK.\r\n");
    }

    write_knob_val(g_var_buf, k, new_val);

    CHAR16 wname[48];
    ascii_to_char16(vs->name, wname, 48);
    puts16(st, L"  Writing "); puts16(st, wname); puts16(st, L"["); print_hex64(st, k->var_offset, 3);
    puts16(st, L"] = "); print_hex64(st, new_val, k->width_bytes == 2 ? 4 : 2); puts16(st, L"... ");

    EFI_STATUS ws = st->runtime->set_variable(wname, (const EFI_GUID *)&vs->guid, attrs, sz, g_var_buf);
    UINTN rsz = MAX_VAR_BYTES;
    uint32_t rattrs = 0;
    EFI_STATUS rs = st->runtime->get_variable(wname, (const EFI_GUID *)&vs->guid, &rattrs, &rsz, g_rb_buf);
    if (ws == 0 && rs == 0 && rsz == sz && rattrs == attrs && memcmp(g_var_buf, g_rb_buf, (size_t)sz) == 0) {
        puts16(st, L"VERIFIED ("); print_dec(st, sz); puts16(st, L" B readback exact)!\r\n");
        return 1;
    }
    puts16(st, L"FAILED (write="); print_hex64(st, ws, 16); puts16(st, L", read="); print_hex64(st, rs, 16); puts16(st, L")\r\n");
    return 0;
}

static int restore_all_backups(EFI_SYSTEM *st) {
    int restored = 0;
    for (size_t i = 0; i < g_hii.varstore_count; ++i) {
        const hii_varstore_t *vs = &g_hii.varstores[i];
        CHAR16 bak_name[64], wname[48];
        make_bak_name(vs->name, bak_name, 64);
        ascii_to_char16(vs->name, wname, 48);

        UINTN bsz = MAX_VAR_BYTES, csz = MAX_VAR_BYTES;
        uint32_t battrs = 0, cattrs = 0;
        if (st->runtime->get_variable(bak_name, &perf_bak_guid, &battrs, &bsz, g_bak_buf) != 0) continue;
        if (st->runtime->get_variable(wname, (const EFI_GUID *)&vs->guid, &cattrs, &csz, g_var_buf) != 0 || csz != bsz) continue;

        puts16(st, L"  Restoring "); puts16(st, wname); puts16(st, L" ("); print_dec(st, bsz); puts16(st, L" B)... ");
        EFI_STATUS ws = st->runtime->set_variable(wname, (const EFI_GUID *)&vs->guid, cattrs, bsz, g_bak_buf);
        UINTN rsz = MAX_VAR_BYTES;
        uint32_t rattrs = 0;
        EFI_STATUS rs = st->runtime->get_variable(wname, (const EFI_GUID *)&vs->guid, &rattrs, &rsz, g_rb_buf);
        if (ws == 0 && rs == 0 && rsz == bsz && memcmp(g_bak_buf, g_rb_buf, (size_t)bsz) == 0) {
            puts16(st, L"VERIFIED!\r\n");
            ++restored;
        } else {
            puts16(st, L"FAILED!\r\n");
        }
    }
    if (!restored) puts16(st, L"  No PerfBak_* backups found in NVRAM (already stock).\r\n");
    return restored;
}

/* ---------------- Section 2B: ESP One-Shot Job & Result Logger ---------------- */

static void res_reset(void) {
    g_res_len = 0;
    g_res_log[0] = '\0';
}

static void res_append_str(const char *s) {
    if (!s) return;
    while (*s && g_res_len + 1 < sizeof(g_res_log)) {
        g_res_log[g_res_len++] = *s++;
    }
    g_res_log[g_res_len] = '\0';
}

static void res_append_dec(uint64_t v) {
    char tmp[24];
    int i = 0;
    if (v == 0) { res_append_str("0"); return; }
    while (v > 0 && i < 22) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0 && g_res_len + 1 < sizeof(g_res_log)) {
        g_res_log[g_res_len++] = tmp[--i];
    }
    g_res_log[g_res_len] = '\0';
}

static void res_append_hex(uint64_t val, int nibbles) {
    res_append_str("0x");
    for (int i = 0; i < nibbles; ++i) {
        unsigned nib = (unsigned)((val >> ((nibbles - 1 - i) * 4)) & 0xFU);
        char c[2] = { (char)(nib < 10 ? ('0' + nib) : ('A' + nib - 10)), '\0' };
        res_append_str(c);
    }
}

static void audit_intel_mchbar(EFI_SYSTEM *st, int log_to_res) {
    UINTN hcnt = 0;
    void **handles = 0;
    uint64_t mchbar = 0;
    uint32_t mch_lo = 0, mch_hi = 0;
    uint16_t host_did = 0;
    int found_hb = 0;

    if (st->boot->locate_handle_buffer(2, &pci_io_guid, 0, &hcnt, &handles) == 0 && hcnt > 0) {
        for (UINTN i = 0; i < hcnt; ++i) {
            EFI_PCI_IO *pci = 0;
            if (st->boot->handle_protocol(handles[i], &pci_io_guid, (void **)&pci) != 0 || !pci) continue;
            UINTN seg = 0, bus = 0, dev = 0, fn = 0;
            if (!pci->get_location || pci->get_location(pci, &seg, &bus, &dev, &fn) != 0) continue;
            if (bus != 0 || dev != 0 || fn != 0) continue;
            uint32_t id = 0;
            if (pci->pci.read(pci, 2, 0, 1, &id) != 0) continue;
            if ((id & 0xFFFFu) != 0x8086u) continue;
            host_did = (uint16_t)(id >> 16);
            pci->pci.read(pci, 2, 0x48u, 1, &mch_lo);
            pci->pci.read(pci, 2, 0x4Cu, 1, &mch_hi);
            mchbar = (((uint64_t)mch_hi << 32) | (uint64_t)mch_lo) & ~0x7FFFULL;
            found_hb = 1;
            break;
        }
        st->boot->free_pool(handles);
    }

    puts16(st, L"\r\n[IMC] Intel MCHBAR Hardware Audit (Read-Only)\r\n");
    if (!found_hb || (mch_lo & 1u) == 0 || mchbar < 0x80000000ULL || mchbar > 0xFFFF0000ULL) {
        puts16(st, L"  MCHBAR unavailable or disabled by host bridge.\r\n");
        if (log_to_res) res_append_str("IMC Audit: MCHBAR unavailable or out of safe MMIO bounds.\r\n");
        return;
    }

    uint32_t mc_lock = mmio_rd32(mchbar + 0x50FCu);
    uint32_t mad_ic  = mmio_rd32(mchbar + 0x5000u);
    uint32_t c0_pre  = mmio_rd32(mchbar + 0x4000u);
    uint32_t c0_act  = mmio_rd32(mchbar + 0x4004u);
    uint32_t c0_rflo = mmio_rd32(mchbar + 0x4298u);
    uint32_t c0_rfhi = mmio_rd32(mchbar + 0x429Cu);
    uint32_t c1_pre  = mmio_rd32(mchbar + 0x4400u);
    uint32_t c1_act  = mmio_rd32(mchbar + 0x4404u);
    uint32_t c1_rflo = mmio_rd32(mchbar + 0x4698u);
    uint32_t c1_rfhi = mmio_rd32(mchbar + 0x469Cu);

    uint32_t c0_trefi   = c0_rflo & 0xFFFFu;
    uint32_t c0_trfc    = (c0_rflo >> 16) & 0x3FFu;
    uint32_t c0_trefix9 = ((c0_rflo >> 26) & 0x3Fu) | ((c0_rfhi & 0x3u) << 6);
    uint32_t c1_trefi   = c1_rflo & 0xFFFFu;
    uint32_t c1_trfc    = (c1_rflo >> 16) & 0x3FFu;
    uint32_t c1_trefix9 = ((c1_rflo >> 26) & 0x3Fu) | ((c1_rfhi & 0x3u) << 6);

    puts16(st, L"  Host 0:0.0 DID="); print_hex64(st, host_did, 4);
    puts16(st, L" | MCHBAR="); print_hex64(st, mchbar, 12);
    puts16(st, L" | MC_LOCK(0x50FC)="); print_hex64(st, mc_lock, 8);
    puts16(st, (mc_lock & 1u) ? L" [LOCKED]\r\n" : L" [UNLOCKED]\r\n");

    puts16(st, L"  Ch0 TC_RFTP(0x4298): tREFI="); print_dec(st, c0_trefi);
    puts16(st, L" tRFC="); print_dec(st, c0_trfc);
    puts16(st, L" tREFIx9="); print_dec(st, c0_trefix9);
    puts16(st, L"\r\n");
    puts16(st, L"  Ch1 TC_RFTP(0x4698): tREFI="); print_dec(st, c1_trefi);
    puts16(st, L" tRFC="); print_dec(st, c1_trfc);
    puts16(st, L" tREFIx9="); print_dec(st, c1_trefix9);
    puts16(st, L"\r\n");

    if (log_to_res) {
        res_append_str("Host Bridge 0:0.0 DID="); res_append_hex(host_did, 4);
        res_append_str(" MCHBAR="); res_append_hex(mchbar, 8); res_append_str("\r\n");
        res_append_str("MC_LOCK (0x50FC) = "); res_append_hex(mc_lock, 8);
        res_append_str((mc_lock & 1u) ? " [LOCKED - volatile MCHBAR writes blocked]\r\n" : " [UNLOCKED - live MMIO timing tests possible!]\r\n");
        res_append_str("MAD_INTER_CH (0x5000) = "); res_append_hex(mad_ic, 8); res_append_str("\r\n");
        res_append_str("Ch0: 0x4000="); res_append_hex(c0_pre, 8);
        res_append_str(" 0x4004="); res_append_hex(c0_act, 8);
        res_append_str(" 0x4298="); res_append_hex(c0_rflo, 8);
        res_append_str(" 0x429C="); res_append_hex(c0_rfhi, 8); res_append_str("\r\n");
        res_append_str("  Decoded Ch0: tREFI="); res_append_dec(c0_trefi);
        res_append_str(" tRFC="); res_append_dec(c0_trfc);
        res_append_str(" tREFIx9="); res_append_dec(c0_trefix9); res_append_str("\r\n");
        res_append_str("Ch1: 0x4400="); res_append_hex(c1_pre, 8);
        res_append_str(" 0x4404="); res_append_hex(c1_act, 8);
        res_append_str(" 0x4698="); res_append_hex(c1_rflo, 8);
        res_append_str(" 0x469C="); res_append_hex(c1_rfhi, 8); res_append_str("\r\n");
        res_append_str("  Decoded Ch1: tREFI="); res_append_dec(c1_trefi);
        res_append_str(" tRFC="); res_append_dec(c1_trfc);
        res_append_str(" tREFIx9="); res_append_dec(c1_trefix9); res_append_str("\r\n");
    }
}

static int esp_open_root(EFI_SYSTEM *st, void *image, EFI_FILE **out_root) {
    *out_root = 0;
    EFI_LOADED_IMAGE *li = 0;
    if (st->boot->handle_protocol(image, &loaded_image_guid, (void **)&li) != 0 || !li || !li->device_handle) return 0;
    EFI_SIMPLE_FS *sfs = 0;
    if (st->boot->handle_protocol(li->device_handle, &simple_fs_guid, (void **)&sfs) != 0 || !sfs || !sfs->open_volume) return 0;
    EFI_FILE *root = 0;
    if (sfs->open_volume(sfs, &root) != 0 || !root) return 0;
    *out_root = root;
    return 1;
}

static int esp_read_and_delete_pending_job(EFI_FILE *root, perf_job_t *job_out) {
    if (!root || !root->open) return 0;
    EFI_FILE *f = 0;
    static CHAR16 path[] = L"\\EFI\\UEFI-PERF-UNLOCK\\pending.bin";
    if (root->open(root, &f, path, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0) != 0 || !f) {
        return 0;
    }
    UINTN rsz = sizeof(perf_job_t);
    memset(job_out, 0, sizeof(*job_out));
    EFI_STATUS rs = f->read(f, &rsz, job_out);
    /* Always delete pending.bin immediately (and never call close after delete_file per UEFI spec) */
    f->delete_file(f);
    if (rs != 0 || rsz != sizeof(perf_job_t)) return 0;
    return perf_job_validate(job_out);
}

static void esp_write_result_txt(EFI_FILE *root, const char *text, size_t len) {
    if (!root || !root->open) return;
    static CHAR16 path[] = L"\\EFI\\UEFI-PERF-UNLOCK\\last-result.txt";
    EFI_FILE *oldf = 0;
    if (root->open(root, &oldf, path, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0) == 0 && oldf) {
        oldf->delete_file(oldf);
    }
    EFI_FILE *f = 0;
    if (root->open(root, &f, path, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0) == 0 && f) {
        UINTN wsz = (UINTN)len;
        f->write(f, &wsz, text);
        if (f->flush) f->flush(f);
        f->close(f);
    }
}

static void run_pending_job_and_reboot(EFI_SYSTEM *st, EFI_FILE *root, const perf_job_t *job,
                                       int ec_ok, uint8_t ec_val, int via_which,
                                       DELL_EC_AGENT *ec, DELL_VAR2_PROTO *v2,
                                       EFI_STATUS ec_loc, EFI_STATUS ec_get,
                                       EFI_STATUS v2_loc, EFI_STATUS v2_get) {
    puts16(st, L"\r\n[AUTO ONE-SHOT JOB DETECTED]\r\n");
    res_reset();
    res_append_str("UEFI Hidden Performance Unlocker v1.0.1 - Pre-Boot Job Report\r\n");

    uint32_t boot_mode = read_pei_boot_mode(st);
    res_append_str("PEI BootMode: "); res_append_hex(boot_mode, 8);
    res_append_str(boot_mode == 4u ? " (BOOT_WITH_DEFAULT_SETTINGS)\r\n" :
                   boot_mode == 0u ? " (NORMAL)\r\n" : "\r\n");

    uint64_t msr194 = rdmsr_safe(0x194u);
    uint64_t msre2  = rdmsr_safe(0xE2u);
    if (msr194 != 0xFFFFFFFFFFFFFFFFULL) {
        res_append_str("MSR 0x194: "); res_append_hex(msr194, 16);
        res_append_str(((msr194 >> 20) & 1u) ? " [OC_LOCK=1]\r\n" : " [OC_LOCK=0 UNLOCKED]\r\n");
    }
    if (msre2 != 0xFFFFFFFFFFFFFFFFULL) {
        res_append_str("MSR 0xE2 : "); res_append_hex(msre2, 16);
        res_append_str(((msre2 >> 15) & 1u) ? " [CFG_LOCK=1]\r\n" : " [CFG_LOCK=0 UNLOCKED]\r\n");
    }

    if (ec_ok) {
        res_append_str("Dell EC 0x0E9A: ");
        res_append_dec(ec_val);
        res_append_str(via_which == 1 ? " via EcStorageAgentDxe" : " via DellVariable2Dxe");
        res_append_str(ec_val != 0 ? " (RECOVERY LATCH SET)\r\n" : " (Clean)\r\n");
    } else {
        res_append_str("Dell EC 0x0E9A: UNAVAILABLE (ec_loc=");
        res_append_hex(ec_loc, 16); res_append_str(" ec_get="); res_append_hex(ec_get, 16);
        res_append_str(" v2_loc="); res_append_hex(v2_loc, 16); res_append_str(" v2_get="); res_append_hex(v2_get, 16);
        res_append_str(")\r\n");
    }

    if (job->action == PERF_JOB_ACTION_APPLY) {
        res_append_str("Action: APPLY (");
        res_append_dec(job->op_count);
        res_append_str(" ops)\r\n");
        if (ec_ok && ec_val != 0) {
            uint8_t ec_after = 0xFF;
            EFI_STATUS clr = clear_ec_0e9a(ec, v2, &ec_after);
            if (clr == 0) {
                puts16(st, L"  [OK] Cleared Dell EC 0x0E9A -> 0x00 (verified)\r\n");
                res_append_str("  [OK]   Cleared Dell EC 0x0E9A -> 0x00 (verified)\r\n");
            } else {
                puts16(st, L"  [FAIL] Clear EC 0x0E9A failed\r\n");
                res_append_str("  [FAIL] Clear EC 0x0E9A failed (status=");
                res_append_hex(clr, 16); res_append_str(" readback="); res_append_hex(ec_after, 2);
                res_append_str(")\r\n");
            }
        }
        uint32_t ok_cnt = 0, skip_cnt = 0, fail_cnt = 0;
        for (uint32_t i = 0; i < job->op_count; ++i) {
            const perf_job_op_t *op = &job->ops[i];
            if (op->knob_id >= (uint32_t)KNOB_COUNT) { ++fail_cnt; continue; }
            const hii_knob_t *k = &g_hii.knobs[op->knob_id];
            const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)op->knob_id);
            const char *name = m ? m->display_name : k->prompt;
            if (!k->found || k->varstore_idx < 0 || !k->safe_writable) {
                res_append_str("  [FAIL] "); res_append_str(name); res_append_str(" (not found/unsafe)\r\n");
                ++fail_cnt; continue;
            }
            const hii_varstore_t *vs = &g_hii.varstores[k->varstore_idx];
            if (k->var_offset != op->expected_off || k->width_bytes != op->width_bytes || !hii_strieq(vs->name, op->varstore)) {
                res_append_str("  [FAIL] "); res_append_str(name); res_append_str(" (HII offset mismatch)\r\n");
                ++fail_cnt; continue;
            }
            uint32_t attrs = 0; UINTN sz = 0;
            if (!read_varstore_nvram(st, vs, g_var_buf, &attrs, &sz) || k->var_offset + k->width_bytes > sz) {
                res_append_str("  [FAIL] "); res_append_str(name); res_append_str(" (NVRAM read failed)\r\n");
                ++fail_cnt; continue;
            }
            uint64_t cur = read_knob_val(g_var_buf, k);
            if (cur == op->new_val) {
                res_append_str("  [SKIP] "); res_append_str(name); res_append_str(" already ");
                res_append_dec(cur); res_append_str("\r\n");
                ++skip_cnt; continue;
            }
            if (ensure_backup_and_write_knob(st, k, op->new_val)) {
                res_append_str("  [OK]   "); res_append_str(name); res_append_str(": ");
                res_append_dec(cur); res_append_str(" -> "); res_append_dec(op->new_val);
                res_append_str(" (verified)\r\n");
                ++ok_cnt;
            } else {
                res_append_str("  [FAIL] "); res_append_str(name); res_append_str(" (write/verify failed)\r\n");
                ++fail_cnt;
            }
        }
        res_append_str("Summary: applied="); res_append_dec(ok_cnt);
        res_append_str(" skipped="); res_append_dec(skip_cnt);
        res_append_str(" failed="); res_append_dec(fail_cnt);
        res_append_str("\r\n");
    } else if (job->action == PERF_JOB_ACTION_RESTORE) {
        res_append_str("Action: RESTORE STOCK (PerfBak_*)\r\n");
        int restored = restore_all_backups(st);
        res_append_str("Summary: restored_varstores="); res_append_dec((uint64_t)restored);
        res_append_str("\r\n");
    } else if (job->action == PERF_JOB_ACTION_AUDIT_IMC) {
        res_append_str("Action: READ-ONLY INTEL IMC / MCHBAR AUDIT\r\n");
        audit_intel_mchbar(st, 1);
    }

    esp_write_result_txt(root, g_res_log, g_res_len);
    if (root->close) root->close(root);
    puts16(st, L"\r\nOne-shot job complete. Cold-rebooting to Windows in 2 seconds...\r\n");
    st->boot->stall(2000000);
    st->runtime->reset_system(0, 0, 0, 0);
}

/* ---------------- Section 3: Main UEFI Entry & Dynamic HII Audit ---------------- */

static void apply_desktop_tier1(EFI_SYSTEM *st, int *did_write) {
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &g_hii.knobs[i];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        if (!k->found || k->varstore_idx < 0 || k->safe_writable != 1 || !m || !m->has_desktop_target || m->tier != 1) {
            continue;
        }
        uint32_t attrs = 0; UINTN sz = 0;
        if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz) &&
            k->var_offset + k->width_bytes <= sz) {
            uint64_t cur = read_knob_val(g_var_buf, k);
            if (cur == m->desktop_val) {
                puts16(st, L"  [Skip] "); puts_ascii(st, m->display_name);
                puts16(st, L" already "); print_dec(st, cur); puts16(st, L"\r\n");
                continue;
            }
            *did_write |= ensure_backup_and_write_knob(st, k, m->desktop_val);
        }
    }
}

EFI_STATUS EfiMain(void *image, EFI_SYSTEM *st) {
    puts16(st, L"\r\n=================================================================\r\n");
    puts16(st, L" UEFI Hidden Performance Auditor & Unlocker v1.0.1 (Dynamic HII)\r\n");
    puts16(st, L"=================================================================\r\n");

    uint32_t boot_mode = read_pei_boot_mode(st);
    puts16(st, L"PEI BootMode    : "); print_hex64(st, boot_mode, 8);
    puts16(st, boot_mode == 4u ? L" (BOOT_WITH_DEFAULT_SETTINGS)\r\n" :
               boot_mode == 0u ? L" (NORMAL)\r\n" : L"\r\n");

    /* Check Dell EC 0x0E9A recovery latch with EcStorageAgentDxe -> DellVariable2Dxe fallback */
    DELL_EC_AGENT *ec = 0;
    DELL_VAR2_PROTO *v2 = 0;
    uint8_t ec_val = 0xFF;
    int via_which = 0;
    EFI_STATUS ec_loc = 0, ec_get = 0, v2_loc = 0, v2_get = 0;
    int ec_ok = (read_ec_0e9a(st, &ec, &v2, &ec_val, &via_which, &ec_loc, &ec_get, &v2_loc, &v2_get) == 0);
    if (ec_ok) {
        puts16(st, L"Dell EC 0x0E9A  : ");
        print_hex64(st, ec_val, 2);
        puts16(st, via_which == 1 ? L" (EcStorageAgentDxe)" : L" (DellVariable2Dxe)");
        puts16(st, ec_val != 0 ? L" [WARNING: Recovery latch SET]\r\n" : L" (Clean)\r\n");
    } else {
        puts16(st, L"Dell EC 0x0E9A  : UNAVAILABLE\r\n");
    }

    audit_pcie_displays(st);

    /* Export live HII package database and discover VarStores/Offsets dynamically */
    puts16(st, L"\r\n[2] Dynamic UEFI HII/IFR Discovery & Live NVRAM State\r\n");
    EFI_HII_DB *hii = 0;
    if (st->boot->locate_protocol(&hii_db_guid, 0, (void **)&hii) != 0 || !hii || !hii->export_pkg_lists) {
        puts16(st, L"  ERROR: EFI_HII_DATABASE_PROTOCOL not available on this firmware.\r\n");
        st->boot->stall(10000000);
        return 0x800000000000000EULL;
    }

    UINTN pkg_sz = 0;
    hii->export_pkg_lists(hii, 0, &pkg_sz, 0);
    if (pkg_sz < 32) {
        puts16(st, L"  ERROR: HII ExportPackageLists returned unexpected size.\r\n");
        st->boot->stall(10000000);
        return 0x800000000000000EULL;
    }

    void *pkg_buf = 0;
    if (st->boot->allocate_pool(4 /* EfiBootServicesData */, pkg_sz, &pkg_buf) != 0 || !pkg_buf) {
        puts16(st, L"  ERROR: AllocatePool failed for HII dump.\r\n");
        return 0x8000000000000009ULL;
    }

    EFI_STATUS es = hii->export_pkg_lists(hii, 0, &pkg_sz, pkg_buf);
    if (es != 0) {
        puts16(st, L"  ERROR: ExportPackageLists failed: "); print_hex64(st, es, 16); puts16(st, L"\r\n");
        st->boot->free_pool(pkg_buf);
        st->boot->stall(10000000);
        return es;
    }

    hii_parse_package_list((const uint8_t *)pkg_buf, (size_t)pkg_sz, &g_ws, &g_hii);
    st->boot->free_pool(pkg_buf);

    puts16(st, L"  Exported HII : "); print_dec(st, pkg_sz);
    puts16(st, L" B | VarStores="); print_dec(st, g_hii.varstore_count);
    puts16(st, L" | Questions="); print_dec(st, g_hii.total_questions);
    puts16(st, L"\r\n\r\n");

    /* Check ESP for a queued one-shot job BEFORE entering interactive menu */
    EFI_FILE *esp_root = 0;
    if (esp_open_root(st, image, &esp_root)) {
        if (esp_read_and_delete_pending_job(esp_root, &g_job)) {
            run_pending_job_and_reboot(st, esp_root, &g_job, ec_ok, ec_val, via_which, ec, v2,
                                       ec_loc, ec_get, v2_loc, v2_get);
            return 0;
        }
        if (esp_root->close) esp_root->close(esp_root);
    }

    audit_intel_mchbar(st, 0);
    puts16(st, L"\r\n");

    int found_any = 0;
    for (int i = 0; i < (int)KNOB_COUNT; ++i) {
        const hii_knob_t *k = &g_hii.knobs[i];
        if (!k->found || k->varstore_idx < 0) continue;
        found_any = 1;
        const hii_varstore_t *vs = &g_hii.varstores[k->varstore_idx];
        const hii_knob_meta_t *m = hii_knob_meta((hii_knob_id_t)i);
        puts16(st, m && m->tier == 1 ? L"  [T1 ] " : L"  [AUD] ");
        puts_padded(st, m ? m->display_name : k->prompt, 24);
        puts_padded(st, vs->name, 8);
        puts16(st, L"["); print_hex64(st, k->var_offset, 3); puts16(st, L"]=");
        uint32_t attrs = 0; UINTN sz = 0;
        if (read_varstore_nvram(st, vs, g_var_buf, &attrs, &sz) && k->var_offset + k->width_bytes <= sz) {
            uint64_t val = read_knob_val(g_var_buf, k);
            print_dec(st, val);
            const char *lbl = find_opt_label(k, val);
            if (lbl && lbl[0]) {
                puts16(st, L"("); puts_ascii(st, lbl); puts16(st, L")");
            }
        } else {
            puts16(st, L"(N/A)");
        }
        puts16(st, k->safe_writable == 1 ? L" [SAFE]\r\n" : L" [RO]\r\n");
    }
    if (!found_any) {
        puts16(st, L"  No hidden setup knobs matched in HII export (OEM may strip Setup forms in release).\r\n");
    }

    puts16(st, L"\r\nActions (60s timeout):\r\n");
    puts16(st, L"  [D] Apply Desktop Low-Latency Profile (Tier 1: 11 safe knobs)\r\n");
    if (g_hii.knobs[KNOB_RT_MEM_TIMING].found)
        puts16(st, L"  [M] Toggle Realtime Memory Timing (0=Disabled <-> 1=Enabled)\r\n");
    if (g_hii.knobs[KNOB_ABOVE_4G_MMIO].found)
        puts16(st, L"  [1] Toggle Above 4GB MMIO BIOS assignment (0 <-> 1)\r\n");
    if (g_hii.knobs[KNOB_DMI_ASPM_SA].found || g_hii.knobs[KNOB_DMI_ASPM_PCH].found)
        puts16(st, L"  [2] Toggle DMI Link ASPM Control (Disabled <-> L0sL1)\r\n");
    if (g_hii.knobs[KNOB_CFG_LOCK].found || g_hii.knobs[KNOB_OC_LOCK].found)
        puts16(st, L"  [3] Unlock CFG Lock & Overclocking Lock (-> 0)\r\n");
    if (g_hii.knobs[KNOB_SAGV].found)
        puts16(st, L"  [4] Toggle SA GV (0=Disabled <-> 3=Enabled)\r\n");
    puts16(st, L"  [R] Restore Stock NVRAM Backups (PerfBak_*)\r\n");
    puts16(st, L"  [Q] Quit with zero writes\r\n> ");

    CHAR16 act = wait_key_60s(st);
    puts16(st, L"\r\n");
    int did_write = 0;

    if (act == 'D') {
        if (ec_ok && ec_val != 0) {
            uint8_t ec_after = 0xFF;
            if (clear_ec_0e9a(ec, v2, &ec_after) == 0) {
                puts16(st, L"  [OK] Cleared Dell EC 0x0E9A -> 0x00 (verified)\r\n");
            } else {
                puts16(st, L"  [WARN] Could not clear EC 0x0E9A\r\n");
            }
        }
        apply_desktop_tier1(st, &did_write);
    } else if (act == 'M' && g_hii.knobs[KNOB_RT_MEM_TIMING].found) {
        const hii_knob_t *k = &g_hii.knobs[KNOB_RT_MEM_TIMING];
        uint32_t attrs = 0; UINTN sz = 0;
        if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz)) {
            uint16_t cur = (uint16_t)read_knob_val(g_var_buf, k);
            did_write = ensure_backup_and_write_knob(st, k, cur == 0 ? 1u : 0u);
        }
    } else if (act == '1' && g_hii.knobs[KNOB_ABOVE_4G_MMIO].found) {
        const hii_knob_t *k = &g_hii.knobs[KNOB_ABOVE_4G_MMIO];
        uint32_t attrs = 0; UINTN sz = 0;
        if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz)) {
            uint16_t cur = (uint16_t)read_knob_val(g_var_buf, k);
            did_write = ensure_backup_and_write_knob(st, k, cur == 0 ? 1u : 0u);
        }
    } else if (act == '2' && (g_hii.knobs[KNOB_DMI_ASPM_SA].found || g_hii.knobs[KNOB_DMI_ASPM_PCH].found)) {
        if (g_hii.knobs[KNOB_DMI_ASPM_SA].found) {
            const hii_knob_t *k = &g_hii.knobs[KNOB_DMI_ASPM_SA];
            uint32_t attrs = 0; UINTN sz = 0;
            if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz)) {
                uint16_t cur = (uint16_t)read_knob_val(g_var_buf, k);
                did_write |= ensure_backup_and_write_knob(st, k, cur == 0 ? 3u : 0u);
            }
        }
        if (g_hii.knobs[KNOB_DMI_ASPM_PCH].found) {
            const hii_knob_t *k = &g_hii.knobs[KNOB_DMI_ASPM_PCH];
            uint32_t attrs = 0; UINTN sz = 0;
            if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz)) {
                uint16_t cur = (uint16_t)read_knob_val(g_var_buf, k);
                did_write |= ensure_backup_and_write_knob(st, k, cur == 0 ? 3u : 0u);
            }
        }
    } else if (act == '3' && (g_hii.knobs[KNOB_CFG_LOCK].found || g_hii.knobs[KNOB_OC_LOCK].found)) {
        if (g_hii.knobs[KNOB_CFG_LOCK].found)
            did_write |= ensure_backup_and_write_knob(st, &g_hii.knobs[KNOB_CFG_LOCK], 0u);
        if (g_hii.knobs[KNOB_OC_LOCK].found)
            did_write |= ensure_backup_and_write_knob(st, &g_hii.knobs[KNOB_OC_LOCK], 0u);
    } else if (act == '4' && g_hii.knobs[KNOB_SAGV].found) {
        const hii_knob_t *k = &g_hii.knobs[KNOB_SAGV];
        uint32_t attrs = 0; UINTN sz = 0;
        if (read_varstore_nvram(st, &g_hii.varstores[k->varstore_idx], g_var_buf, &attrs, &sz)) {
            uint16_t cur = (uint16_t)read_knob_val(g_var_buf, k);
            did_write = ensure_backup_and_write_knob(st, k, cur == 0 ? 3u : 0u);
        }
    } else if (act == 'R') {
        restore_all_backups(st);
        did_write = 1;
    } else {
        puts16(st, L"Exited read-only (zero NVRAM writes performed).\r\n");
    }

    (void)did_write;
    puts16(st, L"\r\nReboot options (60s timeout):\r\n");
    puts16(st, L"  [C] Cold Reset (Recommended)\r\n  [W] Warm Reset\r\n  [Any other key] Return to firmware\r\n> ");
    CHAR16 rkey = wait_key_60s(st);
    puts16(st, L"\r\n");
    if (rkey == 'C') st->runtime->reset_system(0, 0, 0, 0);
    else if (rkey == 'W') st->runtime->reset_system(1, 0, 0, 0);
    return 0;
}
