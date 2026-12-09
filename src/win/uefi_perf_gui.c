/*
 * uefi_perf_gui.c - Light Tabbed Win32 GUI + One-Shot Pre-Boot Bridge (v1.0.1)
 *
 * Tabs:
 *   0: PCIe & GPU      - Tier 1 GPU/DMI/PCIe link latency knobs
 *   1: CPU & C-States  - Tier 1 Package/Core C-state, Turbo & Ring knobs
 *   2: RAM & System    - Read-only DDR4 Memory Timings & System Hardware Audit
 *   3: Pre-Boot & Log  - BootNext status, backups, ESP last-result.txt & activity log
 */

#include "uefi_boot_bridge.h"
#include <commctrl.h>
#include <commdlg.h>

#define IDC_BTN_ADMIN        1001
#define IDC_TAB_CTRL         1002

/* Tab 3 Pre-Boot & Maintenance buttons */
#define IDC_BTN_LOAD_HII     1010
#define IDC_BTN_BACKUP_STOCK 1011
#define IDC_BTN_CANCEL_JOB   1012
#define IDC_BTN_RESTORE      1013
#define IDC_EDIT_LAST_RES    1014
#define IDC_EDIT_LOG         1015
#define IDC_BTN_AUDIT_IMC    1016

/* Persistent Bottom Action Bar */
#define IDC_BTN_PRESET_T1    1020
#define IDC_BTN_RESET        1022
#define IDC_BTN_REFRESH      1023
#define IDC_BTN_QUEUE        1024
#define IDC_BTN_REBOOT_NOW   1025

#define IDC_COMBO_BASE       2000

#define NUM_TABS             4
#define ROW_HEIGHT           34
#define HDR_HEIGHT           26

typedef struct {
    int           is_header;
    int           tab_idx;
    hii_knob_id_t kid;
    HWND          lbl_name;
    HWND          lbl_loc;
    HWND          lbl_cur;
    HWND          combo;
    HWND          lbl_state;
    HWND          lbl_desc;
    int           has_combo;
    uint16_t      opt_vals[HII_MAX_OPTIONS];
    int           opt_cnt;
    COLORREF      state_color;
    int           is_pending;
} gui_row_t;

typedef struct {
    HWND               hwnd_main;
    HWND               lbl_sys;
    HWND               lbl_hii;
    HWND               lbl_admin;
    HWND               btn_admin;
    HWND               tab_ctrl;
    HWND               pages[NUM_TABS];
    HWND               col_hdrs[3][6];

    /* Tab 3 controls */
    HWND               lbl_bridge;
    HWND               btn_load_hii;
    HWND               btn_backup;
    HWND               btn_audit_imc;
    HWND               btn_cancel_job;
    HWND               btn_restore;
    HWND               lbl_last_hdr;
    HWND               edit_last_res;
    HWND               lbl_log_hdr;
    HWND               edit_log;

    /* Bottom bar */
    HWND               btn_preset_t1;
    HWND               btn_reset;
    HWND               btn_refresh;
    HWND               lbl_pending;
    HWND               btn_queue;
    HWND               btn_reboot_now;

    HFONT              font_ui;
    HFONT              font_bold;
    HFONT              font_mono;
    HBRUSH             br_bg;
    HBRUSH             br_white;

    hii_parse_result_t hii;
    int                hii_loaded;
    nvram_live_state_t live;
    bridge_status_t    bridge;
    smbios_info_t      smbios;
    char               hii_src[260];

    gui_row_t          rows[KNOB_COUNT + 4];
    int                row_count;
    int                tab2_content_h;
    int                tab2_scroll_y;
    int                active_tab;
} gui_app_t;

static gui_app_t g_app;

static void gui_redraw_all(void) {
    if (g_app.hwnd_main) {
        RedrawWindow(g_app.hwnd_main, NULL, NULL,
                     RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }
}

static const COLORREF CLR_BG      = RGB(245, 247, 250);
static const COLORREF CLR_WHITE   = RGB(255, 255, 255);
static const COLORREF CLR_TEXT    = RGB(26, 32, 44);
static const COLORREF CLR_MUTED   = RGB(95, 106, 122);
static const COLORREF CLR_PENDING = RGB(15, 98, 210);
static const COLORREF CLR_DESKTOP = RGB(18, 128, 64);
static const COLORREF CLR_AMBER   = RGB(178, 92, 0);

static void gui_log_cb(void *ctx, const char *line) {
    (void)ctx;
    if (!g_app.edit_log || !line) return;
    wchar_t wline[1100];
    _snwprintf(wline, 1098, L"%hs\r\n", line);
    wline[1099] = L'\0';
    int len = GetWindowTextLengthW(g_app.edit_log);
    if (len > 48000) {
        SendMessageW(g_app.edit_log, WM_SETTEXT, 0, (LPARAM)L"");
        len = 0;
    }
    SendMessageW(g_app.edit_log, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(g_app.edit_log, EM_REPLACESEL, FALSE, (LPARAM)wline);
    SendMessageW(g_app.edit_log, EM_SCROLLCARET, 0, 0);
}

static void gui_logf(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    gui_log_cb(NULL, buf);
}

static void gui_update_header_and_bridge(void) {
    int sb = -1;
    bridge_get_secure_boot(&sb);
    int has_bat = 0, pct = -1;
    int ac_on = is_ac_power_online(&has_bat, &pct);

    wchar_t wsys[256];
    _snwprintf(wsys, 256, L"%hs  |  BIOS %hs  |  AC: %s (%d%%)  |  Secure Boot: %s",
               g_app.smbios.sys_product[0] ? g_app.smbios.sys_product : "PC",
               g_app.smbios.bios_version[0] ? g_app.smbios.bios_version : "?",
               ac_on ? L"Plugged In" : L"ON BATTERY",
               pct >= 0 ? pct : 0,
               sb == 0 ? L"DISABLED" : (sb == 1 ? L"ENABLED" : L"Unknown"));
    SetWindowTextW(g_app.lbl_sys, wsys);

    wchar_t whii[320];
    if (g_app.hii_loaded) {
        size_t cnt = 0;
        for (int i = 0; i < (int)KNOB_COUNT; ++i) if (g_app.hii.knobs[i].found) ++cnt;
        _snwprintf(whii, 320, L"HII Map: %hs (%zu knobs)", g_app.hii_src, cnt);
    } else {
        _snwprintf(whii, 320, L"HII Map: Not loaded (open Pre-Boot & Log -> Load Setup.efi)");
    }
    SetWindowTextW(g_app.lbl_hii, whii);

    int admin = is_running_as_admin();
    if (admin) {
        SetWindowTextW(g_app.lbl_admin, L"Administrator Active");
        ShowWindow(g_app.btn_admin, SW_HIDE);
    } else {
        SetWindowTextW(g_app.lbl_admin, L"Standard User (Read-Only)");
        ShowWindow(g_app.btn_admin, SW_SHOW);
    }
    InvalidateRect(g_app.lbl_admin, NULL, TRUE);

    bridge_get_status(&g_app.bridge);
    wchar_t wbr[320];
    if (!admin) {
        _snwprintf(wbr, 320, L"Pre-Boot Bridge: Relaunch as Admin to inspect ESP / queue UEFI BootNext jobs.");
    } else if (g_app.bridge.pending_exists && g_app.bridge.pending_valid) {
        const char *act_str = (g_app.bridge.pending_job.action == PERF_JOB_ACTION_RESTORE) ? "RESTORE STOCK" :
                              (g_app.bridge.pending_job.action == PERF_JOB_ACTION_AUDIT_IMC) ? "AUDIT IMC" : "APPLY";
        _snwprintf(wbr, 320, L"Pre-Boot Status: QUEUED (%hs, %u ops) | BootNext = 0x%04X (%s)",
                   act_str,
                   g_app.bridge.pending_job.op_count,
                   g_app.bridge.bootnext_val,
                   g_app.bridge.bootnext_set ? L"ARMED" : L"NOT SET");
    } else {
        _snwprintf(wbr, 320, L"Pre-Boot Status: Idle (no pending job) | ESP Binary: %s",
                   g_app.bridge.efi_staged ? L"Staged" : L"Not staged yet (auto-staged on Queue/Apply)");
    }
    SetWindowTextW(g_app.lbl_bridge, wbr);
    EnableWindow(g_app.btn_cancel_job, (admin && (g_app.bridge.pending_exists || g_app.bridge.bootnext_set)) ? TRUE : FALSE);

    if (g_app.bridge.last_result_exists) {
        wchar_t wres[4096];
        _snwprintf(wres, 4096, L"%hs", g_app.bridge.last_result_text);
        wres[4095] = L'\0';
        SetWindowTextW(g_app.edit_last_res, wres);
    } else {
        SetWindowTextW(g_app.edit_last_res,
                       admin ? L"No pre-boot one-shot report recorded yet."
                             : L"Relaunch as Administrator to read \\EFI\\UEFI-PERF-UNLOCK\\last-result.txt.");
    }
}

static void gui_refresh_row_states(void) {
    int pending_cnt = 0;
    for (int i = 0; i < g_app.row_count; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->is_header) continue;
        const hii_knob_t *k = &g_app.hii.knobs[r->kid];
        const hii_knob_meta_t *m = hii_knob_meta(r->kid);
        r->is_pending = 0;

        if (!k->safe_writable) {
            r->state_color = CLR_MUTED;
            SetWindowTextW(r->lbl_state, L"Audit");
        } else if (r->has_combo && g_app.live.knob_valid[r->kid]) {
            int sel = (int)SendMessageW(r->combo, CB_GETCURSEL, 0, 0);
            uint64_t cur = g_app.live.knob_val[r->kid];
            if (sel >= 0 && sel < r->opt_cnt && r->opt_vals[sel] != cur) {
                r->is_pending = 1;
                r->state_color = CLR_PENDING;
                SetWindowTextW(r->lbl_state, L"Pending *");
                ++pending_cnt;
            } else if (m && m->has_desktop_target && cur == m->desktop_val) {
                r->state_color = CLR_DESKTOP;
                SetWindowTextW(r->lbl_state, L"Desktop");
            } else {
                r->state_color = CLR_MUTED;
                SetWindowTextW(r->lbl_state, L"Stock");
            }
        } else {
            r->state_color = CLR_MUTED;
            SetWindowTextW(r->lbl_state, L"-");
        }
        InvalidateRect(r->lbl_state, NULL, TRUE);
    }

    wchar_t wp[64];
    _snwprintf(wp, 64, L"Pending: %d change%s", pending_cnt, pending_cnt == 1 ? L"" : L"s");
    SetWindowTextW(g_app.lbl_pending, wp);
    InvalidateRect(g_app.lbl_pending, NULL, TRUE);
}

static void gui_layout_tab_page(int tab) {
    RECT rc;
    GetClientRect(g_app.pages[tab], &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w < 680) w = 680;

    if (tab == 3) {
        MoveWindow(g_app.lbl_bridge,    14, 12, w - 28, 22, TRUE);
        int bw = (w - 28 - 40) / 5;
        if (bw < 110) bw = 110;
        MoveWindow(g_app.btn_load_hii,   14,              40, bw, 28, TRUE);
        MoveWindow(g_app.btn_backup,     14 + (bw+10)*1,  40, bw, 28, TRUE);
        MoveWindow(g_app.btn_audit_imc,  14 + (bw+10)*2,  40, bw, 28, TRUE);
        MoveWindow(g_app.btn_cancel_job, 14 + (bw+10)*3,  40, bw, 28, TRUE);
        MoveWindow(g_app.btn_restore,    14 + (bw+10)*4,  40, bw, 28, TRUE);

        MoveWindow(g_app.lbl_last_hdr,  14, 80, w - 28, 18, TRUE);
        int last_h = (h - 120) / 2;
        if (last_h < 90) last_h = 90;
        if (last_h > 180) last_h = 180;
        MoveWindow(g_app.edit_last_res, 14, 100, w - 28, last_h, TRUE);

        int log_hdr_y = 100 + last_h + 10;
        MoveWindow(g_app.lbl_log_hdr,   14, log_hdr_y, w - 28, 18, TRUE);
        MoveWindow(g_app.edit_log,      14, log_hdr_y + 20, w - 28, h - (log_hdr_y + 20) - 12, TRUE);
        return;
    }

    int scroll_y = (tab == 2) ? g_app.tab2_scroll_y : 0;
    int col_w_name = 190;
    int col_w_loc  = 118;
    int col_w_cur  = 136;
    int col_w_tgt  = 168;
    int col_w_st   = 76;
    int x_name = 14;
    int x_loc  = x_name + col_w_name + 8;
    int x_cur  = x_loc + col_w_loc + 8;
    int x_tgt  = x_cur + col_w_cur + 8;
    int x_st   = x_tgt + col_w_tgt + 10;
    int x_desc = x_st + col_w_st + 8;
    int desc_w = w - x_desc - 16;
    if (desc_w < 120) desc_w = 120;

    MoveWindow(g_app.col_hdrs[tab][0], x_name, 8, col_w_name, 18, TRUE);
    MoveWindow(g_app.col_hdrs[tab][1], x_loc,  8, col_w_loc,  18, TRUE);
    MoveWindow(g_app.col_hdrs[tab][2], x_cur,  8, col_w_cur,  18, TRUE);
    MoveWindow(g_app.col_hdrs[tab][3], x_tgt,  8, col_w_tgt,  18, TRUE);
    MoveWindow(g_app.col_hdrs[tab][4], x_st,   8, col_w_st,   18, TRUE);
    MoveWindow(g_app.col_hdrs[tab][5], x_desc, 8, desc_w,     18, TRUE);

    int y = 32 - scroll_y;
    for (int i = 0; i < g_app.row_count; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->tab_idx != tab) continue;
        if (r->is_header) {
            MoveWindow(r->lbl_name, x_name, y + 4, w - 32, 20, TRUE);
            y += HDR_HEIGHT;
        } else {
            MoveWindow(r->lbl_name,  x_name, y + 7, col_w_name, 20, TRUE);
            MoveWindow(r->lbl_loc,   x_loc,  y + 7, col_w_loc,  20, TRUE);
            MoveWindow(r->lbl_cur,   x_cur,  y + 7, col_w_cur,  20, TRUE);
            if (r->has_combo) {
                MoveWindow(r->combo, x_tgt, y + 4, col_w_tgt, 240, TRUE);
            } else {
                MoveWindow(r->combo, x_tgt, y + 7, col_w_tgt, 20, TRUE);
            }
            MoveWindow(r->lbl_state, x_st,   y + 7, col_w_st,   20, TRUE);
            MoveWindow(r->lbl_desc,  x_desc, y + 7, desc_w,     20, TRUE);
            y += ROW_HEIGHT;
        }
    }

    if (tab == 2) {
        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0;
        si.nMax = (g_app.tab2_content_h > 0) ? g_app.tab2_content_h : 1;
        si.nPage = (UINT)h;
        if (g_app.tab2_scroll_y > si.nMax - (int)si.nPage) {
            g_app.tab2_scroll_y = si.nMax - (int)si.nPage;
            if (g_app.tab2_scroll_y < 0) g_app.tab2_scroll_y = 0;
        }
        si.nPos = g_app.tab2_scroll_y;
        SetScrollInfo(g_app.pages[2], SB_VERT, &si, TRUE);
    }
}

static void gui_clear_rows(void) {
    for (int i = 0; i < g_app.row_count; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->lbl_name)  DestroyWindow(r->lbl_name);
        if (r->lbl_loc)   DestroyWindow(r->lbl_loc);
        if (r->lbl_cur)   DestroyWindow(r->lbl_cur);
        if (r->combo)     DestroyWindow(r->combo);
        if (r->lbl_state) DestroyWindow(r->lbl_state);
        if (r->lbl_desc)  DestroyWindow(r->lbl_desc);
    }
    memset(g_app.rows, 0, sizeof(g_app.rows));
    g_app.row_count = 0;
    g_app.tab2_content_h = 36;
    g_app.tab2_scroll_y = 0;
}

static void gui_add_tab_header(int tab, const char *title) {
    if (g_app.row_count >= (int)(sizeof(g_app.rows) / sizeof(g_app.rows[0]))) return;
    gui_row_t *r = &g_app.rows[g_app.row_count++];
    r->is_header = 1;
    r->tab_idx = tab;
    wchar_t wt[128];
    _snwprintf(wt, 128, L"%hs", title);
    r->lbl_name = CreateWindowW(L"STATIC", wt, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX,
                                0, 0, 400, 20, g_app.pages[tab], NULL, NULL, NULL);
    SendMessageW(r->lbl_name, WM_SETFONT, (WPARAM)g_app.font_bold, TRUE);
    if (tab == 2) g_app.tab2_content_h += HDR_HEIGHT;
}

static void gui_add_knob_to_tab(int tab, hii_knob_id_t kid) {
    const hii_knob_t *k = &g_app.hii.knobs[kid];
    const hii_knob_meta_t *m = hii_knob_meta(kid);
    if (!k->found || k->varstore_idx < 0 || !m) return;
    if (g_app.row_count >= (int)(sizeof(g_app.rows) / sizeof(g_app.rows[0]))) return;

    const hii_varstore_t *vs = &g_app.hii.varstores[k->varstore_idx];
    gui_row_t *r = &g_app.rows[g_app.row_count++];
    r->is_header = 0;
    r->tab_idx = tab;
    r->kid = kid;
    r->state_color = CLR_MUTED;

    wchar_t wname[80], wloc[48], wdesc[200];
    _snwprintf(wname, 80, L"%hs", m->display_name);
    _snwprintf(wloc, 48, L"%hs[0x%03X]", vs->name, k->var_offset);
    _snwprintf(wdesc, 200, L"%hs", m->summary);

    r->lbl_name  = CreateWindowW(L"STATIC", wname, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,100,20, g_app.pages[tab], NULL, NULL, NULL);
    r->lbl_loc   = CreateWindowW(L"STATIC", wloc,  WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,100,20, g_app.pages[tab], NULL, NULL, NULL);
    r->lbl_cur   = CreateWindowW(L"STATIC", L"(unloaded)", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,100,20, g_app.pages[tab], NULL, NULL, NULL);
    r->lbl_state = CreateWindowW(L"STATIC", L"-", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,70,20, g_app.pages[tab], NULL, NULL, NULL);
    r->lbl_desc  = CreateWindowW(L"STATIC", wdesc, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_ENDELLIPSIS | SS_NOPREFIX, 0,0,200,20, g_app.pages[tab], NULL, NULL, NULL);

    if (k->safe_writable >= 1 && k->opt_count > 0) {
        r->has_combo = 1;
        r->combo = CreateWindowW(L"COMBOBOX", NULL,
                                 WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
                                 0, 0, 168, 240, g_app.pages[tab],
                                 (HMENU)(UINT_PTR)(IDC_COMBO_BASE + (int)kid), NULL, NULL);
        for (uint8_t o = 0; o < k->opt_count && r->opt_cnt < HII_MAX_OPTIONS; ++o) {
            wchar_t wopt[64];
            _snwprintf(wopt, 64, L"%u - %hs", k->opts[o].val, k->opts[o].label);
            SendMessageW(r->combo, CB_ADDSTRING, 0, (LPARAM)wopt);
            r->opt_vals[r->opt_cnt++] = k->opts[o].val;
        }
        if (r->opt_cnt > 0) SendMessageW(r->combo, CB_SETCURSEL, 0, 0);
    } else {
        r->has_combo = 0;
        r->combo = CreateWindowW(L"STATIC", L"[Read-Only]", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX,
                                 0, 0, 168, 20, g_app.pages[tab], NULL, NULL, NULL);
    }

    SendMessageW(r->lbl_name,  WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);
    SendMessageW(r->lbl_loc,   WM_SETFONT, (WPARAM)g_app.font_mono, TRUE);
    SendMessageW(r->lbl_cur,   WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);
    SendMessageW(r->combo,     WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);
    SendMessageW(r->lbl_state, WM_SETFONT, (WPARAM)g_app.font_bold, TRUE);
    SendMessageW(r->lbl_desc,  WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);

    if (tab == 2) g_app.tab2_content_h += ROW_HEIGHT;
}

static void gui_rebuild_rows(void) {
    gui_clear_rows();
    if (!g_app.hii_loaded) return;

    /* Tab 0: PCIe & GPU (5 Tier 1 knobs) */
    const hii_knob_id_t tab0_ids[] = {
        KNOB_PEG0_ASPM, KNOB_NATIVE_ASPM, KNOB_DMI_ASPM_SA, KNOB_DMI_ASPM_PCH, KNOB_PCIE_CLK_GATING
    };
    gui_add_tab_header(0, "PCIe & GPU Link Power-Saving (Tier 1 - Zero Brick Risk)");
    for (size_t i = 0; i < sizeof(tab0_ids)/sizeof(tab0_ids[0]); ++i) gui_add_knob_to_tab(0, tab0_ids[i]);

    /* Tab 1: CPU & C-States (6 Tier 1 knobs) */
    const hii_knob_id_t tab1_ids[] = {
        KNOB_PKG_CSTATE_LIMIT, KNOB_C1E, KNOB_C6DRAM, KNOB_EE_TURBO, KNOB_RTH, KNOB_RING_DOWN_BIN
    };
    gui_add_tab_header(1, "CPU C-States, Turbo & Ring Latency (Tier 1 - Zero Brick Risk)");
    for (size_t i = 0; i < sizeof(tab1_ids)/sizeof(tab1_ids[0]); ++i) gui_add_knob_to_tab(1, tab1_ids[i]);

    /* Tab 2: RAM & System */
    const hii_knob_id_t tab2_ram[] = {
        KNOB_MEMORY_PROFILE, KNOB_MEM_TREFI, KNOB_MEM_TRFC, KNOB_MEM_TFAW, KNOB_MEM_TRRD_L,
        KNOB_MEM_TRRD_S, KNOB_MEM_TWR, KNOB_MEM_TCL, KNOB_MEM_TRCD_TRP, KNOB_MEM_TRAS, KNOB_MEM_NMODE
    };
    gui_add_tab_header(2, "DDR4 Memory Timings (Read-Only Audit - BIOS MRC Training Protected)");
    for (size_t i = 0; i < sizeof(tab2_ram)/sizeof(tab2_ram[0]); ++i) gui_add_knob_to_tab(2, tab2_ram[i]);

    const hii_knob_id_t tab2_sys[] = {
        KNOB_RT_MEM_TIMING, KNOB_ABOVE_4G_MMIO, KNOB_CFG_LOCK, KNOB_OC_LOCK, KNOB_SAGV,
        KNOB_PEG0_MPS, KNOB_TCC_OFFSET
    };
    gui_add_tab_header(2, "System Firmware Unlocks & Read-Only Audit");
    for (size_t i = 0; i < sizeof(tab2_sys)/sizeof(tab2_sys[0]); ++i) gui_add_knob_to_tab(2, tab2_sys[i]);

    for (int t = 0; t < 3; ++t) gui_layout_tab_page(t);
}

static void gui_sync_rows_from_live(int reset_inputs) {
    for (int i = 0; i < g_app.row_count; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->is_header) continue;
        const hii_knob_t *k = &g_app.hii.knobs[r->kid];
        if (g_app.live.knob_valid[r->kid]) {
            uint64_t val = g_app.live.knob_val[r->kid];
            const char *lbl = hii_find_opt_label(k, val);
            wchar_t wcur[80];
            if (lbl) _snwprintf(wcur, 80, L"%llu (%hs)", (unsigned long long)val, lbl);
            else _snwprintf(wcur, 80, L"%llu", (unsigned long long)val);
            SetWindowTextW(r->lbl_cur, wcur);

            if (reset_inputs && r->has_combo) {
                for (int o = 0; o < r->opt_cnt; ++o) {
                    if (r->opt_vals[o] == val) {
                        SendMessageW(r->combo, CB_SETCURSEL, (WPARAM)o, 0);
                        break;
                    }
                }
            }
        } else {
            SetWindowTextW(r->lbl_cur, is_running_as_admin() ? L"(N/A)" : L"(Need Admin)");
        }
    }
    gui_refresh_row_states();
    if (g_app.pages[g_app.active_tab]) {
        RedrawWindow(g_app.pages[g_app.active_tab], NULL, NULL,
                     RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }
}

static void gui_refresh_nvram(void) {
    if (!g_app.hii_loaded) {
        gui_logf("[Info] Load Setup_body.efi on the Pre-Boot & Log tab first.");
        return;
    }
    nvram_load_all_live(&g_app.hii, &g_app.live, gui_log_cb, NULL);
    gui_sync_rows_from_live(1);
    gui_update_header_and_bridge();
    gui_redraw_all();
}

static void gui_select_preset(void) {
    if (!g_app.hii_loaded) return;
    int selected = 0;
    for (int i = 0; i < g_app.row_count; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->is_header || !r->has_combo) continue;
        const hii_knob_meta_t *m = hii_knob_meta(r->kid);
        if (!m || !m->has_desktop_target || m->tier != 1) continue;
        for (int o = 0; o < r->opt_cnt; ++o) {
            if (r->opt_vals[o] == m->desktop_val) {
                SendMessageW(r->combo, CB_SETCURSEL, (WPARAM)o, 0);
                ++selected;
                break;
            }
        }
    }
    gui_refresh_row_states();
    gui_redraw_all();
    gui_logf("[Preset] Selected Tier 1 Desktop targets (%d knobs). Click 'Queue for Next Reboot' or 'Apply & Reboot Now'.", selected);
}

static void gui_queue_or_reboot(int reboot_now) {
    if (!g_app.hii_loaded) return;
    if (!is_running_as_admin()) {
        MessageBoxW(g_app.hwnd_main,
                    L"Administrator privileges are required to stage ESP jobs and set UEFI BootNext.\nClick 'Relaunch as Admin' in the top-right first.",
                    L"Elevation Required", MB_OK | MB_ICONWARNING);
        return;
    }

    nvram_change_req_t reqs[PERF_JOB_MAX_OPS];
    size_t req_cnt = 0;
    wchar_t summary[2048];
    _snwprintf(summary, 2048, L"%s\n\n",
               reboot_now ? L"The following UEFI NVRAM changes will be queued and applied on reboot NOW:"
                          : L"The following UEFI NVRAM changes will be queued for your NEXT reboot:");

    for (int i = 0; i < g_app.row_count && req_cnt < PERF_JOB_MAX_OPS; ++i) {
        gui_row_t *r = &g_app.rows[i];
        if (r->is_header || !r->has_combo) continue;
        const hii_knob_t *k = &g_app.hii.knobs[r->kid];
        const hii_knob_meta_t *m = hii_knob_meta(r->kid);

        int sel = (int)SendMessageW(r->combo, CB_GETCURSEL, 0, 0);
        if (sel < 0 || sel >= r->opt_cnt) continue;
        uint16_t target = r->opt_vals[sel];
        if (g_app.live.knob_valid[r->kid] && g_app.live.knob_val[r->kid] == target) continue;

        const char *old_lbl = g_app.live.knob_valid[r->kid] ? hii_find_opt_label(k, g_app.live.knob_val[r->kid]) : NULL;
        const char *new_lbl = hii_find_opt_label(k, target);

        wchar_t line[180];
        _snwprintf(line, 180, L"  - %hs: %llu (%hs) -> %u (%hs)\n",
                   m ? m->display_name : k->prompt,
                   g_app.live.knob_valid[r->kid] ? (unsigned long long)g_app.live.knob_val[r->kid] : 0ULL,
                   old_lbl ? old_lbl : "?",
                   target,
                   new_lbl ? new_lbl : "Custom");
        if (wcslen(summary) + wcslen(line) + 260 < 2048) wcscat(summary, line);
        reqs[req_cnt].id = r->kid;
        reqs[req_cnt].new_val = target;
        ++req_cnt;
    }

    if (req_cnt == 0) {
        MessageBoxW(g_app.hwnd_main,
                    L"No pending changes selected.\nClick 'Tier 1 Desktop' or adjust a Target dropdown first.",
                    L"Nothing to Queue", MB_OK | MB_ICONINFORMATION);
        return;
    }

    wcscat(summary, reboot_now
                    ? L"\nSave your open work! Your PC will restart, apply changes in ~2s pre-boot, and return to Windows."
                    : L"\nStock backups will be saved. On your next Windows Restart, changes will apply automatically in ~2s.");

    if (MessageBoxW(g_app.hwnd_main, summary,
                    reboot_now ? L"Confirm Apply & Reboot Now" : L"Confirm Queue for Next Reboot",
                    MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }

    wchar_t backup_dir[MAX_PATH];
    nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
    int ok = bridge_queue_apply(&g_app.hii, reqs, req_cnt, backup_dir, gui_log_cb, NULL);
    gui_update_header_and_bridge();

    if (!ok) {
        MessageBoxW(g_app.hwnd_main,
                    L"Failed to queue pre-boot job. See the Pre-Boot & Log tab for details.",
                    L"Queue Error", MB_OK | MB_ICONERROR);
        return;
    }

    if (reboot_now) {
        if (!bridge_reboot_windows(gui_log_cb, NULL)) {
            MessageBoxW(g_app.hwnd_main,
                        L"Job queued cleanly! Automatic reboot call failed; please restart Windows manually.",
                        L"Restart Manually", MB_OK | MB_ICONWARNING);
        }
    } else {
        MessageBoxW(g_app.hwnd_main,
                    L"One-shot pre-boot job queued! Your changes will apply automatically on your next Windows Restart.",
                    L"Queued", MB_OK | MB_ICONINFORMATION);
    }
}

static void gui_restore_stock_preboot(void) {
    if (!is_running_as_admin()) {
        MessageBoxW(g_app.hwnd_main,
                    L"Administrator privileges are required to queue a stock restore.",
                    L"Elevation Required", MB_OK | MB_ICONWARNING);
        return;
    }
    int ans = MessageBoxW(g_app.hwnd_main,
                          L"Queue one-shot pre-boot Stock Restore (PerfBak_*)?\n\n"
                          L"Yes = Queue & Reboot Now\n"
                          L"No  = Queue for Next Reboot\n"
                          L"Cancel = Do nothing",
                          L"Restore Stock BIOS Defaults", MB_YESNOCANCEL | MB_ICONWARNING);
    if (ans == IDCANCEL) return;

    int ok = bridge_queue_restore(gui_log_cb, NULL);
    gui_update_header_and_bridge();
    if (!ok) {
        MessageBoxW(g_app.hwnd_main, L"Failed to queue stock restore. Check the Log box.", L"Error", MB_OK | MB_ICONERROR);
        return;
    }
    if (ans == IDYES) {
        bridge_reboot_windows(gui_log_cb, NULL);
    } else {
        MessageBoxW(g_app.hwnd_main, L"Stock restore queued for next Windows Restart.", L"Queued", MB_OK | MB_ICONINFORMATION);
    }
}

static void gui_audit_imc_preboot(void) {
    if (!is_running_as_admin()) {
        MessageBoxW(g_app.hwnd_main,
                    L"Administrator privileges are required to queue the read-only Intel IMC / MCHBAR audit.",
                    L"Elevation Required", MB_OK | MB_ICONWARNING);
        return;
    }
    int ans = MessageBoxW(g_app.hwnd_main,
                          L"Queue a 100% Read-Only Intel IMC / MCHBAR Hardware Audit?\n"
                          L"(Checks MC_LOCK 0x50FC & live Ch0/Ch1 tREFI/tRFC registers with zero NVRAM/MMIO writes)\n\n"
                          L"Yes = Audit & Reboot Now (~2s pre-boot)\n"
                          L"No  = Queue for Next Reboot\n"
                          L"Cancel = Do nothing",
                          L"Read-Only IMC / MCHBAR Audit", MB_YESNOCANCEL | MB_ICONQUESTION);
    if (ans == IDCANCEL) return;

    int ok = bridge_queue_imc_audit(gui_log_cb, NULL);
    gui_update_header_and_bridge();
    if (!ok) {
        MessageBoxW(g_app.hwnd_main, L"Failed to queue IMC audit. Check the Log box.", L"Error", MB_OK | MB_ICONERROR);
        return;
    }
    if (ans == IDYES) {
        bridge_reboot_windows(gui_log_cb, NULL);
    } else {
        MessageBoxW(g_app.hwnd_main, L"Read-only IMC audit queued for next Windows Restart.", L"Queued", MB_OK | MB_ICONINFORMATION);
    }
}

static void gui_load_hii_dialog(void) {
    wchar_t file_buf[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_app.hwnd_main;
    ofn.lpstrFilter = L"UEFI Setup EFI / HII Dump (*.efi;*.bin)\0*.efi;*.bin\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = L"Select Extracted Setup Driver (e.g. Setup_body.efi)";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;

    hii_parse_result_t parsed;
    if (!nvram_parse_hii_file_w(file_buf, &parsed)) {
        MessageBoxW(g_app.hwnd_main, L"No valid UEFI HII String/Form packages found in selected file.",
                    L"Parse Failed", MB_OK | MB_ICONERROR);
        return;
    }
    g_app.hii = parsed;
    g_app.hii_loaded = 1;
    wchar_t cache_path[MAX_PATH];
    if (nvram_get_default_paths(cache_path, MAX_PATH, NULL, 0)) {
        hii_cache_save(cache_path, &g_app.smbios, &g_app.hii);
    }
    snprintf(g_app.hii_src, sizeof(g_app.hii_src), "Loaded & cached (%s)", g_app.smbios.bios_version);
    gui_logf("[HII] Parsed %ls -> cached hii-map.bin", file_buf);
    gui_rebuild_rows();
    gui_refresh_nvram();
}

static void gui_switch_tab(int idx) {
    if (idx < 0 || idx >= NUM_TABS) return;
    g_app.active_tab = idx;
    for (int i = 0; i < NUM_TABS; ++i) {
        ShowWindow(g_app.pages[i], (i == idx) ? SW_SHOW : SW_HIDE);
    }
    RedrawWindow(g_app.pages[idx], NULL, NULL,
                 RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

static void gui_layout_main(void) {
    RECT rc;
    GetClientRect(g_app.hwnd_main, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;

    MoveWindow(g_app.lbl_sys,   14, 10, w - 330, 20, TRUE);
    MoveWindow(g_app.lbl_hii,   14, 32, w - 330, 18, TRUE);
    if (is_running_as_admin()) {
        MoveWindow(g_app.lbl_admin, w - 200, 14, 184, 20, TRUE);
    } else {
        MoveWindow(g_app.lbl_admin, w - 320, 14, 174, 20, TRUE);
        MoveWindow(g_app.btn_admin, w - 140, 10, 126, 26, TRUE);
    }

    int tab_y = 58;
    int bot_h = 46;
    int tab_h = h - tab_y - bot_h - 10;
    if (tab_h < 240) tab_h = 240;

    MoveWindow(g_app.tab_ctrl, 12, tab_y, w - 24, tab_h, TRUE);

    RECT page_rc;
    GetClientRect(g_app.tab_ctrl, &page_rc);
    SendMessageW(g_app.tab_ctrl, TCM_ADJUSTRECT, FALSE, (LPARAM)&page_rc);
    for (int i = 0; i < NUM_TABS; ++i) {
        MoveWindow(g_app.pages[i],
                   page_rc.left + 2, page_rc.top + 2,
                   (page_rc.right - page_rc.left) - 4,
                   (page_rc.bottom - page_rc.top) - 4,
                   TRUE);
        gui_layout_tab_page(i);
    }

    int bar_y = tab_y + tab_h + 10;
    MoveWindow(g_app.btn_preset_t1, 14,  bar_y, 124, 30, TRUE);
    MoveWindow(g_app.btn_reset,     146, bar_y, 80,  30, TRUE);
    MoveWindow(g_app.btn_refresh,   234, bar_y, 86,  30, TRUE);

    MoveWindow(g_app.btn_reboot_now, w - 168, bar_y, 154, 30, TRUE);
    MoveWindow(g_app.btn_queue,      w - 336, bar_y, 160, 30, TRUE);
    MoveWindow(g_app.lbl_pending,    w - 494, bar_y + 6, 150, 20, TRUE);
}

static LRESULT CALLBACK tab_page_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wParam;
            HWND ctl = (HWND)lParam;
            SetBkColor(hdc, CLR_WHITE);
            COLORREF txt = CLR_TEXT;

            if (ctl == g_app.lbl_last_hdr || ctl == g_app.lbl_log_hdr) {
                txt = CLR_TEXT;
            } else {
                for (int i = 0; i < g_app.row_count; ++i) {
                    const gui_row_t *r = &g_app.rows[i];
                    if (r->is_header) continue;
                    if (ctl == r->lbl_state) { txt = r->state_color; break; }
                    if (ctl == r->lbl_loc || ctl == r->lbl_desc || ctl == r->combo) { txt = CLR_MUTED; break; }
                }
            }
            SetTextColor(hdc, txt);
            return (LRESULT)g_app.br_white;
        }
        case WM_COMMAND:
            if (HIWORD(wParam) == BN_CLICKED || HIWORD(wParam) == CBN_SELCHANGE) {
                return SendMessageW(g_app.hwnd_main, WM_COMMAND, wParam, lParam);
            }
            break;
        case WM_VSCROLL:
            if (hwnd == g_app.pages[2]) {
                SCROLLINFO si;
                memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si);
                si.fMask = SIF_ALL;
                GetScrollInfo(hwnd, SB_VERT, &si);
                int y = si.nPos;
                switch (LOWORD(wParam)) {
                    case SB_TOP:        y = si.nMin; break;
                    case SB_BOTTOM:     y = si.nMax; break;
                    case SB_LINEUP:     y -= ROW_HEIGHT; break;
                    case SB_LINEDOWN:   y += ROW_HEIGHT; break;
                    case SB_PAGEUP:     y -= (int)si.nPage; break;
                    case SB_PAGEDOWN:   y += (int)si.nPage; break;
                    case SB_THUMBTRACK: y = si.nTrackPos; break;
                    default: break;
                }
                if (y < 0) y = 0;
                if (y > si.nMax - (int)si.nPage) y = si.nMax - (int)si.nPage;
                if (y < 0) y = 0;
                g_app.tab2_scroll_y = y;
                gui_layout_tab_page(2);
                RedrawWindow(g_app.pages[2], NULL, NULL,
                             RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
                return 0;
            }
            break;
        case WM_MOUSEWHEEL:
            if (hwnd == g_app.pages[2]) {
                int delta = GET_WHEEL_DELTA_WPARAM(wParam);
                g_app.tab2_scroll_y -= (delta / WHEEL_DELTA) * (ROW_HEIGHT * 2);
                if (g_app.tab2_scroll_y < 0) g_app.tab2_scroll_y = 0;
                gui_layout_tab_page(2);
                RedrawWindow(g_app.pages[2], NULL, NULL,
                             RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
                return 0;
            }
            break;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_GETMINMAXINFO: {
            MINMAXINFO *mmi = (MINMAXINFO *)lParam;
            mmi->ptMinTrackSize.x = 880;
            mmi->ptMinTrackSize.y = 560;
            return 0;
        }
        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wParam;
            HWND ctl = (HWND)lParam;
            SetBkColor(hdc, CLR_BG);
            if (ctl == g_app.lbl_admin) {
                SetTextColor(hdc, is_running_as_admin() ? CLR_DESKTOP : CLR_AMBER);
            } else if (ctl == g_app.lbl_pending) {
                SetTextColor(hdc, CLR_PENDING);
            } else if (ctl == g_app.lbl_hii) {
                SetTextColor(hdc, CLR_MUTED);
            } else {
                SetTextColor(hdc, CLR_TEXT);
            }
            return (LRESULT)g_app.br_bg;
        }
        case WM_SIZE:
            gui_layout_main();
            gui_redraw_all();
            return 0;
        case WM_MOUSEWHEEL:
            if (g_app.active_tab == 2) {
                return SendMessageW(g_app.pages[2], msg, wParam, lParam);
            }
            return 0;
        case WM_NOTIFY: {
            LPNMHDR nm = (LPNMHDR)lParam;
            if (nm && nm->idFrom == IDC_TAB_CTRL && nm->code == TCN_SELCHANGE) {
                int idx = (int)SendMessageW(g_app.tab_ctrl, TCM_GETCURSEL, 0, 0);
                gui_switch_tab(idx);
            }
            return 0;
        }
        case WM_COMMAND: {
            int cid = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (cid >= IDC_COMBO_BASE && cid < IDC_COMBO_BASE + (int)KNOB_COUNT && code == CBN_SELCHANGE) {
                gui_refresh_row_states();
                return 0;
            }
            switch (cid) {
                case IDC_BTN_ADMIN:
                    if (relaunch_as_admin(L"")) DestroyWindow(hwnd);
                    break;
                case IDC_BTN_LOAD_HII:
                    gui_load_hii_dialog();
                    break;
                case IDC_BTN_BACKUP_STOCK:
                    if (!g_app.hii_loaded) gui_logf("[Info] Load Setup.efi first.");
                    else {
                        wchar_t backup_dir[MAX_PATH];
                        nvram_get_default_paths(NULL, 0, backup_dir, MAX_PATH);
                        nvram_backup_all_live(&g_app.hii, backup_dir, gui_log_cb, NULL);
                    }
                    break;
                case IDC_BTN_CANCEL_JOB:
                    bridge_cancel_pending(gui_log_cb, NULL);
                    gui_update_header_and_bridge();
                    break;
                case IDC_BTN_RESTORE:
                    gui_restore_stock_preboot();
                    break;
                case IDC_BTN_AUDIT_IMC:
                    gui_audit_imc_preboot();
                    break;
                case IDC_BTN_PRESET_T1:
                    gui_select_preset();
                    break;
                case IDC_BTN_RESET:
                    gui_sync_rows_from_live(1);
                    gui_logf("[Reset] Dropdown selections reverted to live NVRAM values.");
                    break;
                case IDC_BTN_REFRESH:
                    gui_refresh_nvram();
                    break;
                case IDC_BTN_QUEUE:
                    gui_queue_or_reboot(0);
                    break;
                case IDC_BTN_REBOOT_NOW:
                    gui_queue_or_reboot(1);
                    break;
                default:
                    break;
            }
            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nShowCmd) {
    (void)hPrev; (void)lpCmdLine;
    SetProcessDPIAware();

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    read_smbios_info(&g_app.smbios);
    g_app.br_bg    = CreateSolidBrush(CLR_BG);
    g_app.br_white = CreateSolidBrush(CLR_WHITE);

    WNDCLASSEXW wcp = {0};
    wcp.cbSize = sizeof(wcp);
    wcp.style = CS_HREDRAW | CS_VREDRAW;
    wcp.lpfnWndProc = tab_page_proc;
    wcp.hInstance = hInst;
    wcp.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    wcp.hbrBackground = g_app.br_white;
    wcp.lpszClassName = L"UefiPerfTabPage";
    RegisterClassExW(&wcp);

    WNDCLASSEXW wcm = {0};
    wcm.cbSize = sizeof(wcm);
    wcm.style = CS_HREDRAW | CS_VREDRAW;
    wcm.lpfnWndProc = main_wnd_proc;
    wcm.hInstance = hInst;
    wcm.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    wcm.hbrBackground = g_app.br_bg;
    wcm.lpszClassName = L"UefiPerfMainWinV2";
    RegisterClassExW(&wcm);

    g_app.font_ui   = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_app.font_bold = CreateFontW(-13, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_app.font_mono = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");

    RECT wa;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int win_w = 1000, win_h = 680;
    int pos_x = wa.left + ((wa.right - wa.left - win_w) / 2);
    int pos_y = wa.top + ((wa.bottom - wa.top - win_h) / 2);

    g_app.hwnd_main = CreateWindowExW(0, L"UefiPerfMainWinV2",
                                      L"UEFI Hidden Performance Unlocker v1.0.1 (One-Shot Pre-Boot Bridge)",
                                      WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, pos_x, pos_y, win_w, win_h,
                                      NULL, NULL, hInst, NULL);
    if (!g_app.hwnd_main) return 1;

    g_app.lbl_sys   = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,100,20, g_app.hwnd_main, NULL, hInst, NULL);
    g_app.lbl_hii   = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOPREFIX, 0,0,100,20, g_app.hwnd_main, NULL, hInst, NULL);
    g_app.lbl_admin = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_RIGHT | SS_NOPREFIX, 0,0,100,20, g_app.hwnd_main, NULL, hInst, NULL);
    g_app.btn_admin = CreateWindowW(L"BUTTON", L"Relaunch as Admin", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON, 0,0,100,26, g_app.hwnd_main, (HMENU)IDC_BTN_ADMIN, hInst, NULL);

    g_app.tab_ctrl = CreateWindowW(WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                                   0, 0, 100, 100, g_app.hwnd_main, (HMENU)IDC_TAB_CTRL, hInst, NULL);
    SendMessageW(g_app.tab_ctrl, WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);

    const wchar_t *tab_names[NUM_TABS] = {
        L"  PCIe && GPU  ", L"  CPU && C-States  ", L"  RAM && System  ", L"  Pre-Boot && Log  "
    };
    for (int i = 0; i < NUM_TABS; ++i) {
        TCITEMW tie;
        memset(&tie, 0, sizeof(tie));
        tie.mask = TCIF_TEXT;
        tie.pszText = (LPWSTR)tab_names[i];
        SendMessageW(g_app.tab_ctrl, TCM_INSERTITEMW, (WPARAM)i, (LPARAM)&tie);

        DWORD style = WS_CHILD | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | ((i == 0) ? WS_VISIBLE : 0);
        if (i == 2) style |= WS_VSCROLL;
        g_app.pages[i] = CreateWindowExW(0, L"UefiPerfTabPage", L"", style,
                                         0, 0, 100, 100, g_app.tab_ctrl, NULL, hInst, NULL);
    }

    const wchar_t *col_titles[6] = { L"Knob", L"VarStore", L"Current", L"Target", L"State", L"Effect" };
    for (int t = 0; t < 3; ++t) {
        for (int c = 0; c < 6; ++c) {
            g_app.col_hdrs[t][c] = CreateWindowW(L"STATIC", col_titles[c], WS_CHILD | WS_VISIBLE | SS_LEFT,
                                                 0, 0, 80, 18, g_app.pages[t], NULL, hInst, NULL);
            SendMessageW(g_app.col_hdrs[t][c], WM_SETFONT, (WPARAM)g_app.font_bold, TRUE);
        }
    }

    /* Tab 3: Pre-Boot & Log controls */
    g_app.lbl_bridge     = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 0,0,100,22, g_app.pages[3], NULL, hInst, NULL);
    g_app.btn_load_hii   = CreateWindowW(L"BUTTON", L"Load Setup.efi...",        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0,0,100,28, g_app.pages[3], (HMENU)IDC_BTN_LOAD_HII, hInst, NULL);
    g_app.btn_backup     = CreateWindowW(L"BUTTON", L"Backup Stock NVRAM",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0,0,100,28, g_app.pages[3], (HMENU)IDC_BTN_BACKUP_STOCK, hInst, NULL);
    g_app.btn_audit_imc  = CreateWindowW(L"BUTTON", L"Audit IMC (RO)",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0,0,100,28, g_app.pages[3], (HMENU)IDC_BTN_AUDIT_IMC, hInst, NULL);
    g_app.btn_cancel_job = CreateWindowW(L"BUTTON", L"Cancel Pending Job",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0,0,100,28, g_app.pages[3], (HMENU)IDC_BTN_CANCEL_JOB, hInst, NULL);
    g_app.btn_restore    = CreateWindowW(L"BUTTON", L"Restore Stock (Pre-Boot)", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0,0,100,28, g_app.pages[3], (HMENU)IDC_BTN_RESTORE, hInst, NULL);
    g_app.lbl_last_hdr   = CreateWindowW(L"STATIC", L"Last Pre-Boot Job Report (ESP \\EFI\\UEFI-PERF-UNLOCK\\last-result.txt):",
                                         WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 0,0,400,18, g_app.pages[3], NULL, hInst, NULL);
    g_app.edit_last_res  = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                                         0,0,100,100, g_app.pages[3], (HMENU)IDC_EDIT_LAST_RES, hInst, NULL);
    g_app.lbl_log_hdr    = CreateWindowW(L"STATIC", L"Session Activity Log:", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                                         0,0,300,18, g_app.pages[3], NULL, hInst, NULL);
    g_app.edit_log       = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                         0,0,100,100, g_app.pages[3], (HMENU)IDC_EDIT_LOG, hInst, NULL);

    /* Bottom Persistent Bar */
    g_app.btn_preset_t1   = CreateWindowW(L"BUTTON", L"Tier 1 Desktop",          WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON, 0,0,100,30, g_app.hwnd_main, (HMENU)IDC_BTN_PRESET_T1, hInst, NULL);
    g_app.btn_reset       = CreateWindowW(L"BUTTON", L"Reset",                   WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON, 0,0,100,30, g_app.hwnd_main, (HMENU)IDC_BTN_RESET, hInst, NULL);
    g_app.btn_refresh     = CreateWindowW(L"BUTTON", L"Refresh",                 WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON, 0,0,100,30, g_app.hwnd_main, (HMENU)IDC_BTN_REFRESH, hInst, NULL);
    g_app.lbl_pending     = CreateWindowW(L"STATIC", L"Pending: 0 changes",      WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_RIGHT | SS_NOPREFIX, 0,0,140,20, g_app.hwnd_main, NULL, hInst, NULL);
    g_app.btn_queue       = CreateWindowW(L"BUTTON", L"Queue for Next Reboot",   WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON, 0,0,160,30, g_app.hwnd_main, (HMENU)IDC_BTN_QUEUE, hInst, NULL);
    g_app.btn_reboot_now  = CreateWindowW(L"BUTTON", L"Apply && Reboot Now",     WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_DEFPUSHBUTTON, 0,0,150,30, g_app.hwnd_main, (HMENU)IDC_BTN_REBOOT_NOW, hInst, NULL);

    HWND ui_ctrls[] = {
        g_app.lbl_hii, g_app.btn_admin, g_app.btn_load_hii, g_app.btn_backup, g_app.btn_audit_imc, g_app.btn_cancel_job, g_app.btn_restore,
        g_app.btn_preset_t1, g_app.btn_reset, g_app.btn_refresh, g_app.btn_queue, g_app.btn_reboot_now
    };
    for (size_t i = 0; i < sizeof(ui_ctrls)/sizeof(ui_ctrls[0]); ++i) {
        SendMessageW(ui_ctrls[i], WM_SETFONT, (WPARAM)g_app.font_ui, TRUE);
    }
    HWND bold_ctrls[] = {
        g_app.lbl_sys, g_app.lbl_admin, g_app.lbl_bridge, g_app.lbl_last_hdr, g_app.lbl_log_hdr, g_app.lbl_pending
    };
    for (size_t i = 0; i < sizeof(bold_ctrls)/sizeof(bold_ctrls[0]); ++i) {
        SendMessageW(bold_ctrls[i], WM_SETFONT, (WPARAM)g_app.font_bold, TRUE);
    }
    SendMessageW(g_app.edit_last_res, WM_SETFONT, (WPARAM)g_app.font_mono, TRUE);
    SendMessageW(g_app.edit_log,      WM_SETFONT, (WPARAM)g_app.font_mono, TRUE);

    int from_cache = 0, bios_mismatch = 0;
    if (nvram_load_hii_map_auto(NULL, &g_app.hii, &from_cache, &bios_mismatch, g_app.hii_src, sizeof(g_app.hii_src))) {
        g_app.hii_loaded = 1;
        gui_rebuild_rows();
        gui_logf("[Init] Loaded HII map: %s (%zu VarStores).", g_app.hii_src, g_app.hii.varstore_count);
    } else {
        gui_logf("[Init] No hii-map.bin found; open Pre-Boot & Log -> Load Setup.efi.");
    }

    gui_switch_tab(0);
    gui_layout_main();
    gui_update_header_and_bridge();
    ShowWindow(g_app.hwnd_main, nShowCmd);
    UpdateWindow(g_app.hwnd_main);

    if (g_app.hii_loaded) {
        if (is_running_as_admin()) {
            gui_refresh_nvram();
        } else {
            gui_sync_rows_from_live(1);
            gui_logf("[Init] Running as Standard User - click 'Relaunch as Admin' to inspect live NVRAM and queue jobs.");
        }
    }
    gui_redraw_all();

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
