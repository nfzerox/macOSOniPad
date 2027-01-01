/*
 * stick_replug_wrap.c - Zero-XIP-shift white-LED REPLUG wrapper for Waveshare RP2350-USB-A/C.
 *
 * Linked LAST with -Wl,--wrap=boot_run so all functions live in .rodata.replugcode
 * and 100% of baseline Stage 1 .text/.rodata symbols stay at +0 byte delta.
 *
 * Why: on A12Z (j421) behind a Waveshare RP2350-USB-A/C board, cutting VBUS+CC on the
 * iPad once between Stage 1 and Stage 2 prevents intermittent XNU hand-over resets
 * (especially on power banks and USB-C phones). All wait timing uses sleep_ms /
 * make_timeout_time_ms / time_reached so __aeabi_uldivmod is never pulled in.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pico/stdlib.h"
#include "pio_usb.h"
#include "pio_usb_ll.h"
#include "usb_definitions.h"
#include "xz.h"

#include "bus.h"
#include "led.h"
#include "usb.h"

#define REPLUG_CODE __attribute__((used, noinline, section(".rodata.replugcode")))

#define REPLUG_XZ_DICT   (64 * 1024)
#define REPLUG_DFU_CHUNK 2048
#define REPLUG_REC_ADDR  1
#define REPLUG_REQ_DNLD  1
#define REPLUG_REQ_ABORT 6
#define REPLUG_REQ_BOOT  8

#ifndef USBLITER8_STICK_AUTOSTART
#define USBLITER8_STICK_AUTOSTART 0
#endif

extern int device_identify(uint16_t *cpid, bool *pwnd);
extern volatile bool pio_usb_host_burst;
extern const uint8_t ibss_start[], ibss_end[];
extern int __real_boot_run(bool in_recovery);

/* SRAM-resident transfer buffers (PIO-USB bit-bangs from IRQ; never read XIP flash). */
static uint8_t s_dfu_chunk[REPLUG_DFU_CHUNK];
static uint8_t s_cfg_buf[256];
static uint8_t s_cmd_bootx[6] = {'b', 'o', 'o', 't', 'x', 0};
static struct xz_dec *s_xz;
static struct xz_buf s_xz_in;
static bool s_xz_done;

/* Keep __real_boot_run (boot.o) alive under --gc-sections so baseline .text/.rodata stays at +0 B. */
static volatile bool s_keep_real = false;

REPLUG_CODE static int replug_ctrl(bus_t *b, uint8_t type, uint8_t req, uint16_t value,
                                   uint16_t index, const void *data, uint16_t len,
                                   uint32_t timeout_ms)
{
    uint8_t setup[8] = {
        type, req, (uint8_t)value, (uint8_t)(value >> 8),
        (uint8_t)index, (uint8_t)(index >> 8), (uint8_t)len, (uint8_t)(len >> 8)
    };
    return bus_control_xfer(b, setup, (uint8_t *)data, len, (type & 0x80u) != 0, timeout_ms);
}

REPLUG_CODE static int replug_usb_configure(bus_t *b)
{
    if (replug_ctrl(b, 0x00, 5, REPLUG_REC_ADDR, 0, NULL, 0, 500))
        return -1;
    sleep_ms(2);
    pio_usb_host_endpoint_close(0, 0, 0x00);
    b->dev->address = REPLUG_REC_ADDR;
    if (!bus_open_ep0(b, 64))
        return -1;
    return replug_ctrl(b, 0x00, 9, 1, 0, NULL, 0, 500);
}

REPLUG_CODE static bool replug_unxz_start(const uint8_t *start, const uint8_t *end)
{
    if (!s_xz) {
        xz_crc32_init();
        s_xz = xz_dec_init(XZ_PREALLOC, REPLUG_XZ_DICT);
        if (!s_xz)
            return false;
    }
    xz_dec_reset(s_xz);
    s_xz_in = (struct xz_buf){.in = start, .in_size = (size_t)(end - start)};
    s_xz_done = false;
    return true;
}

REPLUG_CODE static int replug_unxz_next(uint8_t *out, size_t len)
{
    if (s_xz_done)
        return 0;
    s_xz_in.out = out;
    s_xz_in.out_pos = 0;
    s_xz_in.out_size = len;
    enum xz_ret r = xz_dec_run(s_xz, &s_xz_in);
    s_xz_done = (r == XZ_STREAM_END);
    if (r != XZ_STREAM_END && (r != XZ_OK || s_xz_in.out_pos < len))
        return -1;
    return (int)s_xz_in.out_pos;
}

REPLUG_CODE static int replug_upload_ibss(bus_t *b, __unused void *ctx)
{
    if (replug_usb_configure(b))
        return -1;
    if (!replug_unxz_start(ibss_start, ibss_end))
        return -1;
    int n;
    for (; (n = replug_unxz_next(s_dfu_chunk, REPLUG_DFU_CHUNK)) > 0; ) {
        if (replug_ctrl(b, 0x21, REPLUG_REQ_DNLD, 0, 0, s_dfu_chunk, (uint16_t)n, 5000))
            return -1;
    }
    if (n < 0)
        return -1;
    (void)replug_ctrl(b, 0x21, REPLUG_REQ_DNLD, 0, 0, NULL, 0, 1000);
    if (!replug_ctrl(b, 0x21, REPLUG_REQ_BOOT, 0, 0, NULL, 0, 1000) && b->root->connected)
        (void)replug_ctrl(b, 0x21, REPLUG_REQ_ABORT, 0, 0, NULL, 0, 1000);
    return 0;
}

REPLUG_CODE static bool replug_wait_recovery(bus_t *b, uint32_t timeout_ms)
{
    absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    for (;;) {
        if (b->root->connected) {
            bus_reset_ep0_reopen(b);
            uint8_t desc[18];
            if (!replug_ctrl(b, 0x80, 6, 0x0100, 0, desc, sizeof(desc), 200) &&
                (((uint16_t)desc[10] | ((uint16_t)desc[11] << 8)) & 0xFFF0u) == 0x1280u)
                return true;
        }
        if (time_reached(deadline))
            return false;
        sleep_ms(1000);
    }
}

REPLUG_CODE static int replug_recovery_open(bus_t *b)
{
    uint8_t desc[18];
    if (replug_ctrl(b, 0x80, 6, 0x0100, 0, desc, sizeof(desc), 500))
        return -1;
    uint16_t vid = (uint16_t)desc[8] | ((uint16_t)desc[9] << 8);
    uint16_t pid = (uint16_t)desc[10] | ((uint16_t)desc[11] << 8);
    if (vid != 0x05ACu || (pid & 0xFFF0u) != 0x1280u)
        return -1;
    if (replug_usb_configure(b))
        return -1;
    if (replug_ctrl(b, 0x80, 6, 0x0200, 0, s_cfg_buf, 9, 500))
        return -1;
    uint16_t total = (uint16_t)s_cfg_buf[2] | ((uint16_t)s_cfg_buf[3] << 8);
    if (total > sizeof(s_cfg_buf))
        total = (uint16_t)sizeof(s_cfg_buf);
    if (replug_ctrl(b, 0x80, 6, 0x0200, 0, s_cfg_buf, total, 500))
        return -1;
    int iface = -1, alt = 0;
    for (int i = 0; i + 1 < total && s_cfg_buf[i]; i += s_cfg_buf[i]) {
        if (s_cfg_buf[i + 1] == DESC_TYPE_INTERFACE) {
            iface = s_cfg_buf[i + 2];
            alt = s_cfg_buf[i + 3];
        } else if (s_cfg_buf[i + 1] == DESC_TYPE_ENDPOINT && iface == 0 && alt == 0 &&
                   !pio_usb_host_endpoint_open(0, REPLUG_REC_ADDR, &s_cfg_buf[i], false)) {
            return -1;
        }
    }
    return 0;
}

REPLUG_CODE static int replug_recovery_boot(bus_t *b, __unused void *ctx)
{
    if (!replug_wait_recovery(b, 30000))
        return -1;
    if (replug_recovery_open(b))
        return -1;

    /* Settle nvme0, issue SET_INTERFACE(0,0), then SRAM "bootx" to trigger iBSS fsboot. */
    sleep_ms(1200);
    (void)replug_ctrl(b, 0x01, 11, 0, 0, NULL, 0, 500);
    (void)replug_ctrl(b, 0x40, 1, 0, 0, s_cmd_bootx, sizeof(s_cmd_bootx), 5000);

    /* Hold solid GREEN passively (SOF only, zero bus resets) until XNU takes over or 30 s. */
    led_set_state(LED_STATE_SUCCESS);
    for (int w = 0; w < 300; w++) {
        sleep_ms(100);
        if (w >= 25 && !b->root->connected)
            break;
    }
    return 0;
}

REPLUG_CODE static void wait_ipad_replug(void)
{
    /* Blinking WHITE: unplug iPad USB-C cable for 1-2 s to cycle VBUS+CC, then replug. */
    led_set_state(LED_STATE_REPLUG);

    /* 1. Wait until iPad is genuinely unplugged (3 consecutive misses, safe with R13 pull-up). */
    int gone = 0;
    while (gone < 3) {
        sleep_ms(300);
        uint16_t cpid = 0;
        bool pwnd = false;
        usb_bus_reset_open_ep0();
        gone = (device_identify(&cpid, &pwnd) != 0) ? (gone + 1) : 0;
    }

    /* 2. Wait until iPad is replugged (still in post-Stage-1 state). */
    for (;;) {
        sleep_ms(300);
        uint16_t cpid = 0;
        bool pwnd = false;
        usb_bus_reset_open_ep0();
        if (device_identify(&cpid, &pwnd) == 0 && pwnd)
            break;
    }
    usb_bus_reset_open_ep0();
}

REPLUG_CODE int __wrap_boot_run(bool in_recovery)
{
    if (s_keep_real)
        return __real_boot_run(in_recovery);

    if (!in_recovery)
        wait_ipad_replug();

    pio_usb_host_burst = true;
    led_set_state(LED_STATE_SENDING);

    if ((!in_recovery && usb_bus_execute(replug_upload_ibss, NULL, 0)) ||
        ((in_recovery || !USBLITER8_STICK_AUTOSTART) &&
         usb_bus_execute(replug_recovery_boot, NULL, 0))) {
        return -1;
    }
#if USBLITER8_STICK_AUTOSTART
    led_set_state(LED_STATE_SUCCESS);
    sleep_ms(60000);
#endif
    return 0;
}
