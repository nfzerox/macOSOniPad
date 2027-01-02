#!/usr/bin/env bash
# build-rp2350-stick.sh - Build standalone RP2350 USB-stick firmware (.uf2)
# that boots macOS directly from the iPad's internal NVMe (via patched 22G100 iBSS fsboot)
# without needing a Mac connected.
#
# Flash layout:
#   - usbliter8-t8027 (commit 432018c) + XZ decoder (~90 KiB)
#   - iBSS-stick.patched.raw compressed with xz --lzma2=preset=9e,dict=64KiB (~1.47 MiB)
#   - Total: ~1.56 MiB (fits within 2 MiB flash on Waveshare RP2350-USB-A and larger RP2350 boards)
#   - All macOS boot objects (DT, TrustCache, KernelCache, 6 coprocessor FWs) live on
#     the iPad's macOS Preboot volume (disk1s15), staged via scripts/stage-nvme-boot.sh.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"
# shellcheck disable=SC1091
source "$REPO/scripts/rp2350-board.sh"

SET=""
while [ $# -gt 0 ]; do
    case "$1" in
        --board) RP2350_BOARD="${2:?--board requires a board name}"; shift 2 ;;
        --board=*)
            RP2350_BOARD="${1#*=}"
            [ -n "$RP2350_BOARD" ] || { echo "Error: --board requires a non-empty board name" >&2; exit 1; }
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [bootset] [--board <rp2350_board>]"
            exit 0
            ;;
        -*) echo "Error: Unknown option: $1" >&2; exit 1 ;;
        *)
            [ -z "$SET" ] && SET="$1" || { echo "Error: Unexpected argument: $1" >&2; exit 1; }
            shift
            ;;
    esac
done
SET="${SET:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
rp2350_resolve_board "${RP2350_BOARD:-waveshare_rp2350_usb_a}"
if [ "$RP2350_BOARD" != "$RP2350_PICO_BOARD" ]; then
    echo "[*] RP2350 board: $RP2350_BOARD (Pico SDK target: $RP2350_PICO_BOARD)"
else
    echo "[*] RP2350 board: $RP2350_BOARD"
fi
IBSS_STICK="$REPO/out/boot/$SET/iBSS-stick.patched.raw"
[ -s "$IBSS_STICK" ] || {
    echo "Error: Missing $IBSS_STICK — run scripts/build-bootset.sh $SET first." >&2
    exit 1
}

USBLITER8_REPO="${USBLITER8_REPO:-https://github.com/Pauli1Go/usbliter8-t8027.git}"
USBLITER8_BRANCH="${USBLITER8_BRANCH:-passthrough}"
USBLITER8_STICK_COMMIT="${USBLITER8_STICK_COMMIT:-432018c}"
PICO_SDK_TAG="${PICO_SDK_TAG:-2.2.0}"
ARM_GCC_VER="${ARM_GCC_VER:-15.2.rel1}"

SRC_ROOT="$SCRATCH_DIR/src"
TOOLS_ROOT="${RP2350_TOOLS_ROOT:-$HOME/.cache/macosonipad/tools}"
mkdir -p "$SRC_ROOT" "$TOOLS_ROOT"
UPSTREAM_SRC="${USBLITER8_SRC:-$SRC_ROOT/usbliter8-t8027}"
OUT="$REPO/out/rp2350"
mkdir -p "$OUT"

# 1. Ensure upstream repo has stick commit 432018c
if [ ! -d "$UPSTREAM_SRC/.git" ]; then
    echo "[*] Cloning usbliter8-t8027 ($USBLITER8_BRANCH) into $UPSTREAM_SRC..."
    git clone -b "$USBLITER8_BRANCH" "$USBLITER8_REPO" "$UPSTREAM_SRC"
fi
find "$UPSTREAM_SRC/.git" -name '._*' -delete 2>/dev/null || true
if ! git -C "$UPSTREAM_SRC" cat-file -e "${USBLITER8_STICK_COMMIT}^{commit}" 2>/dev/null; then
    git -C "$UPSTREAM_SRC" fetch --unshallow origin "$USBLITER8_BRANCH" 2>/dev/null || \
        git -C "$UPSTREAM_SRC" fetch origin "$USBLITER8_BRANCH"
fi

# 2. Export a clean working copy on local APFS (avoid ExFAT / dirtying passthrough checkout)
WORK_SRC="$(mktemp -d "${TMPDIR:-/tmp}/usbliter8-stick-src.XXXXXX")"
WORK_IMG="$(mktemp -d "${TMPDIR:-/tmp}/usbliter8-stick-img.XXXXXX")"
WORK_BLD="$(mktemp -d "${TMPDIR:-/tmp}/usbliter8-stick-bld.XXXXXX")"
trap 'rm -rf "$WORK_SRC" "$WORK_IMG" "$WORK_BLD"' EXIT

git -C "$UPSTREAM_SRC" archive "$USBLITER8_STICK_COMMIT" | tar -C "$WORK_SRC" -xf -
rp2350_add_boards "$WORK_SRC"
cp "$IBSS_STICK" "$WORK_IMG/iBSS.patched.raw"
echo "[*] usbliter8-t8027 stick base commit: $USBLITER8_STICK_COMMIT"

# 2b. A12X behind a board with a pull-up on D+ (R13): the iBSS does not answer on USB, so `bootx` never arrives.
#     Let it start macOS by itself
"$PYTHON" - "$REPO" "$BOARD" "$RP2350_BOARD" "$IBSS_STICK" "$WORK_IMG/iBSS.patched.raw" "$WORK_SRC/CMakeLists.txt" <<'PY'
import sys
repo, board, rp2350, ibss, out, cmake = sys.argv[1:]
sys.path.insert(0, repo)
from patcher.boards import get_board
from patcher.iboot_patch import patch_stick_autostart

if get_board(board).soc == "A12X" and rp2350 in ("waveshare_rp2350_usb_a", "waveshare_rp2350_usb_c"):
    patch_stick_autostart(ibss, out)
    with open(cmake, "a") as f:
        f.write("target_compile_definitions(usbliter8 PRIVATE USBLITER8_STICK_AUTOSTART=1)\n")
    print("[*] A12X: the iBSS starts macOS by itself")
PY

# 3. Patch stick source for dual-mode (BOOT button persisted in flash) + macOS NVMe fsboot + fast auto-rearm
python3 - "$WORK_SRC/CMakeLists.txt" "$WORK_SRC/boot.c" "$WORK_SRC/main.c" "$WORK_SRC/passthrough.c" "$WORK_SRC/led.c" "$WORK_SRC/exploit.c" "$WORK_SRC/usb.c" "$WORK_SRC/led.h" <<'PY'
import sys
from pathlib import Path

cmake_p, boot_p, main_p, pt_p, led_p, exp_p, usb_p, led_h_p = [Path(p) for p in sys.argv[1:9]]

# 3a. CMakeLists.txt: only require iBSS.patched.raw in STICK_IMAGES (rest loads from NVMe Preboot)
csrc = cmake_p.read_text()
old_req = """    foreach(f iBSS.patched.raw devicetree.img4 trustcache.img4 kernelcache.img4)
        if (NOT EXISTS "${STICK_IMAGES}/${f}")
            message(FATAL_ERROR "STICK_IMAGES needs ${f}")
        endif()
    endforeach()
    set(IMG_IBSS "${STICK_IMAGES}/iBSS.patched.raw")
    set(IMG_DEVICETREE "${STICK_IMAGES}/devicetree.img4")
    set(IMG_TRUSTCACHE "${STICK_IMAGES}/trustcache.img4")
    set(IMG_KERNELCACHE "${STICK_IMAGES}/kernelcache.img4")"""
new_req = """    if (NOT EXISTS "${STICK_IMAGES}/iBSS.patched.raw")
        message(FATAL_ERROR "STICK_IMAGES needs iBSS.patched.raw")
    endif()
    set(IMG_IBSS "${STICK_IMAGES}/iBSS.patched.raw")
    if (EXISTS "${STICK_IMAGES}/devicetree.img4")
        set(IMG_DEVICETREE "${STICK_IMAGES}/devicetree.img4")
    endif()
    if (EXISTS "${STICK_IMAGES}/trustcache.img4")
        set(IMG_TRUSTCACHE "${STICK_IMAGES}/trustcache.img4")
    endif()
    if (EXISTS "${STICK_IMAGES}/kernelcache.img4")
        set(IMG_KERNELCACHE "${STICK_IMAGES}/kernelcache.img4")
    endif()"""
assert old_req in csrc, "Could not match STICK_IMAGES block in CMakeLists.txt"
csrc = csrc.replace(old_req, new_req, 1)
old_libs = """target_link_libraries(usbliter8
    pico_stdlib
    pico_status_led
    hardware_pwm
    pio_usb
)"""
new_libs = """target_link_libraries(usbliter8
    pico_stdlib
    hardware_flash
    hardware_pwm
    pio_usb
)
if (PICO_BOARD STREQUAL "waveshare_rp2350_usb_a" OR PICO_BOARD STREQUAL "waveshare_rp2350_zero")
    target_link_libraries(usbliter8 pico_status_led)
endif()"""
assert old_libs in csrc, "Could not match target_link_libraries in CMakeLists.txt"
cmake_p.write_text(csrc.replace(old_libs, new_libs, 1))

# 3b. boot.c: when no bulk images are embedded, send EP0 "bootx" (bRequest=1) to trigger patched iBSS fsboot
bsrc = boot_p.read_text()
old_rec = """    for (size_t i = 0; i < count_of(images); i++) {
        if (images[i].start == images[i].end)
            continue;

        INFO("sending %s", images[i].name);
        if (recovery_send(b, images[i].start, images[i].end))
            return -1;

        INFO("%s", images[i].cmd);
        // Like irecovery, bootx goes as request 1. iBoot runs request 0 before
        // it finishes the transfer, and for bootx that left its USB stack busy
        // and the boot hung in iBoot's teardown. The phone leaves the bus, so
        // the status of request 1 may never come either.
        bool bootx = !strcmp(images[i].cmd, "bootx");
        if (ctrl(b, 0x40, bootx, 0, 0, images[i].cmd, strlen(images[i].cmd) + 1, 2000) &&
            !bootx) {
            INFO("command failed");
            return -1;
        }
        // the host runner leaves iBoot a moment after each firmware
        if (!bootx)
            sleep_ms(300);
    }
    return 0;"""
new_rec = """    bool sent_any = false;
    for (size_t i = 0; i < count_of(images); i++) {
        if (images[i].start == images[i].end)
            continue;
        sent_any = true;

        INFO("sending %s", images[i].name);
        if (recovery_send(b, images[i].start, images[i].end))
            return -1;

        INFO("%s", images[i].cmd);
        bool bootx = !strcmp(images[i].cmd, "bootx");
        if (ctrl(b, 0x40, bootx, 0, 0, images[i].cmd, strlen(images[i].cmd) + 1, 2000) &&
            !bootx) {
            INFO("command failed");
            return -1;
        }
        if (!bootx)
            sleep_ms(300);
    }
    if (!sent_any) {
        // macOSOniPad NVMe fsboot mode: iBSS-stick redirects Recovery 'bootx' to do_fsboot.
        //
        // BUG 1 (XIP "bootx" corruption): the command string MUST live in SRAM (.data,
        // non-const), never an XIP flash literal. PIO-USB bit-bangs EP0 at 12 Mbps
        // (83 ns/bit) from inside the host IRQ; an XIP cache miss while fetching a flash
        // literal stalls the bit-banger and corrupts the DATA1 payload, so iBSS never
        // sees a clean "bootx".
        static uint8_t cmd_bootx[6] = {'b', 'o', 'o', 't', 'x', 0};
        // BUG 2 (nvme0 settle + SET_INTERFACE): Recovery USB enumerates before iBoot has
        // finished registering nvme0, and libirecovery issues SET_INTERFACE(0, 0) before
        // the vendor EP0 bootx. Let nvme0 settle, select interface 0 / alt 0, then send
        // the SRAM bootx with a generous 5 s timeout.
        INFO("NVMe fsboot: settle nvme0, SET_INTERFACE(0,0), then bootx");
        sleep_ms(1200);
        ctrl(b, 0x01, 11, 0, 0, NULL, 0, 500);   // SET_INTERFACE(iface=0, alt=0)
        ctrl(b, 0x40, 1, 0, 0, cmd_bootx, sizeof(cmd_bootx), 5000);
        // BUG 3 (bus reset mid-NVMe-load): iBSS-stick now streams ~46 MB off NVMe. Do NOT
        // let stick_boot() tear PIO-USB down — hold the bus passively (SOF only, ZERO bus
        // resets) until iBoot drops D+ in quiesce_and_jump -> XNU, or up to 30 s.
        led_set_state(LED_STATE_SUCCESS);
        for (int w = 0; w < 300; w++) {
            sleep_ms(100);
            if (w >= 25 && !b->root->connected)
                break;
        }
    }
    return 0;"""
assert old_rec in bsrc, "Could not match recovery_boot loop in boot.c"
bsrc = bsrc.replace(old_rec, new_rec, 1)

# Keep LED_STATE_SENDING (blinking cyan, watchdog disabled) during the ~12s DFU iBSS upload
old_led = "    led_set_state(LED_STATE_RUNNING);"
new_led = "    led_set_state(LED_STATE_SENDING);"
assert old_led in bsrc, "Could not match led_set_state in boot_run"
bsrc = bsrc.replace(old_led, new_led, 1)
boot_p.write_text(bsrc)

# 3c. main.c, passthrough.c, led.h, led.c, usb.c:
#     - Persistent dual-mode (Stick Mode = AMBER, Dev Passthrough Mode = MAGENTA), toggled by pressing BOOT button
#       and persisted in the last 4 KiB flash sector (PICO_FLASH_SIZE_BYTES - FLASH_SECTOR_SIZE) via SRAM core1 park.
#     - Continuous DFU listening (never trapped in passthrough on booted iPadOS/macOS 05ac:12ab).
#     - Fast auto-rearm + 7.5s HW watchdog on LED_STATE_RUNNING only.
msrc = main_p.read_text()
old_inc = '#include "led.h"'
new_inc = """#include "led.h"
#include "hardware/flash.h"
#include "hardware/sync.h"
#include "hardware/structs/io_qspi.h"
#include "hardware/structs/sio.h"

#define DUAL_MODE_FLASH_OFFSET (PICO_FLASH_SIZE_BYTES - FLASH_SECTOR_SIZE)
#define DUAL_MODE_MAGIC        0x4D4F4950u  /* 'MOIP' */

typedef struct {
    uint32_t magic;
    uint32_t passthrough; /* 0 = Stick Mode (AMBER), 1 = Dev Passthrough Mode (MAGENTA) */
} dual_mode_cfg_t;

static bool dev_passthrough_mode = false;
extern void usb_bus_ram_exec(void (*fn)(void *), void *arg);
extern bool usb_bus_is_connected(void);   /* BUG 4: lock-free root-port attach probe */

static bool read_persisted_passthrough_mode(void) {
    const dual_mode_cfg_t *cfg = (const dual_mode_cfg_t *)(XIP_BASE + DUAL_MODE_FLASH_OFFSET);
    if (cfg->magic == DUAL_MODE_MAGIC)
        return cfg->passthrough != 0;
    return false;
}

static void __no_inline_not_in_flash_func(read_bootsel_cb)(void *param) {
    /* Official RP2350 BOOTSEL sample in RAM: Hi-Z QSPI_SS (io[1]), settle ~15us, read SIO_GPIO_HI_IN_QSPI_CSN */
    hw_write_masked(&io_qspi_hw->io[1].ctrl,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_VALUE_DISABLE << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    for (volatile int i = 0; i < 1000; ++i) {}
    bool pressed = !(sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS);
    hw_write_masked(&io_qspi_hw->io[1].ctrl,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_VALUE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    *(bool *)param = pressed;
}

static void __no_inline_not_in_flash_func(write_mode_cb)(void *param) {
    uint8_t page[FLASH_PAGE_SIZE];
    memset(page, 0xFF, sizeof(page));
    dual_mode_cfg_t cfg = {
        .magic = DUAL_MODE_MAGIC,
        .passthrough = (*(bool *)param) ? 1u : 0u,
    };
    memcpy(page, &cfg, sizeof(cfg));
    flash_range_erase(DUAL_MODE_FLASH_OFFSET, FLASH_SECTOR_SIZE);
    flash_range_program(DUAL_MODE_FLASH_OFFSET, page, FLASH_PAGE_SIZE);
}

static bool sample_bootsel_early(void) {
    bool pressed = false;
    uint32_t flags = save_and_disable_interrupts();
    read_bootsel_cb(&pressed);
    restore_interrupts(flags);
    return pressed;
}

static bool sample_bootsel_safe(void) {
    bool pressed = false;
    usb_bus_ram_exec(read_bootsel_cb, &pressed);
    return pressed;
}

static void toggle_mode_and_persist(bool core1_active) {
    dev_passthrough_mode = !dev_passthrough_mode;
    if (core1_active) {
        usb_bus_ram_exec(write_mode_cb, &dev_passthrough_mode);
    } else {
        uint32_t flags = save_and_disable_interrupts();
        write_mode_cb(&dev_passthrough_mode);
        restore_interrupts(flags);
    }
    /* Immediate visual feedback in new mode color, wait for button release, then clean reboot */
    led_set_state(dev_passthrough_mode ? LED_STATE_DEV_IDLE : LED_STATE_IDLE);
    for (int i = 0; i < 60; i++) {
        sleep_ms(50);
        bool still = core1_active ? sample_bootsel_safe() : sample_bootsel_early();
        if (!still)
            break;
    }
    sleep_ms(150);
    watchdog_reboot(0, SRAM_END, 1);
    while (1) {}
}"""
assert old_inc in msrc, "Could not match led.h include in main.c"
msrc = msrc.replace(old_inc, new_inc, 1)

old_idle = """__attribute__((noreturn))
static void idle_forever(void) {
    while (1) {
        sleep_ms(1000);
        uint64_t since = pt_gone_since_us;
        if (since && time_us_64() - since > 420ull * 1000 * 1000) {
            // core1 may be stuck in a host transfer; hand the board to picotool
            reset_usb_boot(0, 0);
        }
    }
}"""
new_idle = """__attribute__((noreturn))
static void idle_forever(void) {
    while (1) {
        sleep_ms(100);
        uint64_t since = pt_gone_since_us;
        if (since && time_us_64() - since > 300ull * 1000) {
            watchdog_reboot(0, SRAM_END, 1);
            while (1) {}
        }
    }
}"""
assert old_idle in msrc, "Could not match idle_forever in main.c"
msrc = msrc.replace(old_idle, new_idle, 1)

old_status = """__attribute__((noreturn))
static void go_status(void) {
    printf("\\nSTATUS: exploit failed, status device only (log + BOOTSEL)\\n");
    usb_bus_start(status_run, NULL);
    idle_forever();
}"""
new_status = """__attribute__((noreturn))
static void go_status(void) {
    printf("\\nSTATUS: failed, auto-rearming in 1.5s\\n");
    sleep_ms(1500);
    watchdog_reboot(0, SRAM_END, 1);
    while (1) {}
}"""
assert old_status in msrc, "Could not match go_status in main.c"
msrc = msrc.replace(old_status, new_status, 1)

# 3c-1. BUG 3 (go_passthrough() bus reset mid-NVMe-load): stick_boot() must NOT call
#       go_passthrough() after boot_run() returns. boot_run() -> recovery_boot() now holds
#       PIO-USB open with SOF only (zero bus resets) until iBoot drops D+ and jumps to XNU,
#       so macOS already owns the iPad. Tearing PIO-USB down via go_passthrough() here would
#       reset the bus mid kernel-load. Cold-reboot the stick back to armed Amber Stick idle.
#       (stick_boot() only runs in Stick Mode; Dev Passthrough Mode reaches go_passthrough()
#       on its own paths, left unchanged.)
old_stick_boot = """    if (rc)
        stick_failed("boot images", true);
    led_set_state(LED_STATE_SUCCESS);
    go_passthrough();
}"""
new_stick_boot = """    if (rc)
        stick_failed("boot images", true);
    // macOS now owns the iPad: boot_run() held the bus (SOF only) until the hand-over
    // to XNU, so do NOT go_passthrough() (that resets PIO-USB mid kernel-load). Cold-
    // reboot cleanly back to armed Amber Stick idle.
    led_set_state(LED_STATE_SUCCESS);
    sleep_ms(500);
    watchdog_reboot(0, SRAM_END, 1);
    while (1) {}
}"""
assert old_stick_boot in msrc, "Could not match stick_boot tail in main.c"
msrc = msrc.replace(old_stick_boot, new_stick_boot, 1)

# 3c-2. Keep listening in do_auto() for both modes; poll BOOT button while idle to toggle & persist mode.
old_auto_ret2 = """        if (ret == -2) {
#if USBLITER8_PASSTHROUGH
            // exploit_run's own identify said "no DFU" or "already PWNED".
            // Only now ask why, so a fresh DFU sees exactly the original
            // request sequence before the exploit (RUN449/451/452 failed
            // with an extra identify in front).
            {
                uint16_t cpid = 0; bool pwnd = false;
                usb_bus_reset_open_ep0();
                int idr = device_identify(&cpid, &pwnd);
                printf("PASSTHROUGH_CHECK identify=%d cpid=0x%04x pwnd=%d\\n", idr, cpid, (int)pwnd);
#if USBLITER8_STICK
                if (stick_have_images) {
                    if (idr == 0 && pwnd)
                        stick_boot(false);
                    // an iBSS left in recovery by a run that stopped there
                    if (idr == -1 && boot_in_recovery())
                        stick_boot(true);
#if USBLITER8_STICK_PD
                    // not in DFU after the AutoDFU request: ask again
                    if (idr == -1 || ++no_dfu > 40)
                        stick_failed("no DFU device", idr == -1);
#endif
                }
#endif
                if ((idr == 0 && pwnd) || idr == -1) {
                    // pwned DFU, or an Apple non-DFU device (iBSS recovery)
                    go_passthrough();
                }
            }
#endif
            sleep_ms(CONNECTION_FAIL_SLEEP_MS);
            usb_bus_reset_open_ep0();
            continue;
        }"""
new_auto_ret2 = """        if (ret == -2) {
            extern volatile uint16_t stick_last_vid, stick_last_pid;
            extern volatile bool stick_last_pwnd;
            if (stick_last_vid == 0x05AC && stick_last_pid == 0x1227 && stick_last_pwnd) {
                if (!dev_passthrough_mode && stick_have_images)
                    stick_boot(false);
                led_set_state(LED_STATE_SUCCESS);
                go_passthrough();
            }
            /* Poll BOOT button in 50ms slices during the 500ms idle wait for responsive mode toggle */
            for (int sl = 0; sl < 10; sl++) {
                if (sample_bootsel_safe())
                    toggle_mode_and_persist(true);
                sleep_ms(50);
            }
            usb_bus_reset_open_ep0();
            continue;
        }"""
assert old_auto_ret2 in msrc, "Could not match do_auto ret==-2 block in main.c"
msrc = msrc.replace(old_auto_ret2, new_auto_ret2, 1)

# 3c-2b. After exploit_run() succeeds: Stick Mode runs stick_boot(false); Dev Passthrough Mode goes straight to GREEN passthrough!
old_post_exp = """#if USBLITER8_STICK
    if (stick_have_images)
        stick_boot(false);
#endif
#if USBLITER8_PASSTHROUGH
    go_passthrough();
#endif"""
new_post_exp = """#if USBLITER8_STICK
    if (!dev_passthrough_mode && stick_have_images)
        stick_boot(false);
#endif
#if USBLITER8_PASSTHROUGH
    led_set_state(LED_STATE_SUCCESS);
    go_passthrough();
#endif"""
assert old_post_exp in msrc, "Could not match post-exploit stick/passthrough branch in main.c"
msrc = msrc.replace(old_post_exp, new_post_exp, 1)

# 3c-2c. In main(): load persisted mode before LED init, show AMBER (Stick) vs MAGENTA (Dev Passthrough),
#        and also allow toggling via BOOT button during the 2s boot blink!
old_main_boot = """    led_init();
    led_set_state(LED_STATE_BOOTING);"""
new_main_boot = """    dev_passthrough_mode = read_persisted_passthrough_mode();
    led_init();
    led_set_state(dev_passthrough_mode ? LED_STATE_DEV_BOOTING : LED_STATE_BOOTING);"""
assert old_main_boot in msrc, "Could not match led_init block in main.c"
msrc = msrc.replace(old_main_boot, new_main_boot, 1)

old_main_delay = """    // this delay being long enough, seems to have
    // a HUGE impact on the exploit reliability
    sleep_ms(2000);

    led_set_state(LED_STATE_IDLE);"""
new_main_delay = """    // this delay being long enough, seems to have
    // a HUGE impact on the exploit reliability (also check BOOT button for mode toggle)
    for (int i = 0; i < 40; i++) {
        if (i >= 4 && sample_bootsel_early())
            toggle_mode_and_persist(false);
        sleep_ms(50);
    }

    led_set_state(dev_passthrough_mode ? LED_STATE_DEV_IDLE : LED_STATE_IDLE);"""
assert old_main_delay in msrc, "Could not match 2s delay block in main.c"
msrc = msrc.replace(old_main_delay, new_main_delay, 1)
main_p.write_text(msrc)

# 3c-3. usb.c: add USB_CMD_PARK_RAM so core0 can park core1 cleanly in SRAM without SIO_IRQ_FIFO conflict
usrc = usb_p.read_text()
old_usb_inc = '#include "pico/multicore.h"'
new_usb_inc = '#include "pico/multicore.h"\n#include "hardware/sync.h"'
assert old_usb_inc in usrc, "Could not match multicore.h include in usb.c"
usrc = usrc.replace(old_usb_inc, new_usb_inc, 1)

old_usb_enum = """    USB_CMD_RESET_OPEN_EP0,
    USB_CMD_EXECUTE_FUNC
};"""
new_usb_enum = """    USB_CMD_RESET_OPEN_EP0,
    USB_CMD_EXECUTE_FUNC,
    USB_CMD_PARK_RAM
};

static volatile bool core1_park_req = false;
static volatile bool core1_parked = false;

static void __no_inline_not_in_flash_func(core1_park_spin)(void) {
    uint32_t irq = save_and_disable_interrupts();
    core1_parked = true;
    __sev();
    while (core1_park_req) {
        tight_loop_contents();
    }
    core1_parked = false;
    restore_interrupts(irq);
}"""
assert old_usb_enum in usrc, "Could not match USB_CMD enum in usb.c"
usrc = usrc.replace(old_usb_enum, new_usb_enum, 1)

old_usb_case = """            case USB_CMD_EXECUTE_FUNC: {
                ret = usb_exec_ctx.func(&gBus, usb_exec_ctx.ctx);
                break;
            }"""
new_usb_case = """            case USB_CMD_EXECUTE_FUNC: {
                ret = usb_exec_ctx.func(&gBus, usb_exec_ctx.ctx);
                break;
            }

            case USB_CMD_PARK_RAM: {
                core1_park_spin();
                ret = 0;
                break;
            }"""
assert old_usb_case in usrc, "Could not match USB_CMD_EXECUTE_FUNC case in usb.c"
usrc = usrc.replace(old_usb_case, new_usb_case, 1)

old_usb_end = """void usb_bus_start(usb_executee_t func, void *ctx) {
    usb_exec_ctx.func = func;
    usb_exec_ctx.ctx = ctx;
    multicore_fifo_push_blocking(USB_CMD_EXECUTE_FUNC);
}"""
new_usb_end = """void usb_bus_start(usb_executee_t func, void *ctx) {
    usb_exec_ctx.func = func;
    usb_exec_ctx.ctx = ctx;
    multicore_fifo_push_blocking(USB_CMD_EXECUTE_FUNC);
}

void usb_bus_ram_exec(void (*fn)(void *), void *arg) {
    core1_parked = false;
    core1_park_req = true;
    multicore_fifo_push_blocking(USB_CMD_PARK_RAM);
    while (!core1_parked) {
        tight_loop_contents();
    }
    uint32_t irq = save_and_disable_interrupts();
    fn(arg);
    restore_interrupts(irq);
    core1_park_req = false;
    (void)multicore_fifo_pop_blocking();
}

// BUG 4: cheap, lock-free view of the PIO-USB root connection, safe to poll from
// core0 while core1's usb_task is idle. gBus.root is set once in bus_init() and
// root->connected is a volatile bool maintained by the PIO-USB host SOF IRQ on
// core1, so it tracks attach/detach even with no bus reset and no core1 park.
bool usb_bus_is_connected(void) {
    return gBus.root && gBus.root->connected;
}"""
assert old_usb_end in usrc, "Could not match usb_bus_start in usb.c"
usb_p.write_text(usrc.replace(old_usb_end, new_usb_end, 1))

# 3c-4. exploit.c: record last seen VID/PID/pwnd and return -2 on non-DFU so do_auto() keeps polling
esrc = exp_p.read_text()
old_id_hdr = """static
int device_identify_internal(bus_t *b, void *_ctx) {"""
new_id_hdr = """volatile uint16_t stick_last_vid = 0;
volatile uint16_t stick_last_pid = 0;
volatile bool stick_last_pwnd = false;

static
int device_identify_internal(bus_t *b, void *_ctx) {"""
assert old_id_hdr in esrc, "Could not match device_identify_internal header in exploit.c"
esrc = esrc.replace(old_id_hdr, new_id_hdr, 1)

old_id_chk = """    rc = bus_control_xfer(b, (uint8_t *)&dev_desc_req, (uint8_t *)&dev_desc, sizeof(dev_desc), true, 100);
    if (rc != 0) {
        return -2;
    }

    if (dev_desc.idVendor != 0x5AC || dev_desc.idProduct != 0x1227) {
        INFO("VID:0x%04X PID:0x%04X is not an Apple DFU device", dev_desc.idVendor, dev_desc.idProduct);
        return -1;
    }"""
new_id_chk = """    stick_last_vid = 0;
    stick_last_pid = 0;
    stick_last_pwnd = false;
    rc = bus_control_xfer(b, (uint8_t *)&dev_desc_req, (uint8_t *)&dev_desc, sizeof(dev_desc), true, 100);
    if (rc != 0) {
        return -2;
    }
    stick_last_vid = dev_desc.idVendor;
    stick_last_pid = dev_desc.idProduct;

    if (dev_desc.idVendor != 0x5AC || dev_desc.idProduct != 0x1227) {
        INFO("VID:0x%04X PID:0x%04X is not an Apple DFU device", dev_desc.idVendor, dev_desc.idProduct);
        return -1;
    }"""
assert old_id_chk in esrc, "Could not match device_identify_internal desc check in exploit.c"
esrc = esrc.replace(old_id_chk, new_id_chk, 1)

old_pwnd_set = """    ctx->pwnd = strstr(serial, " PWND:[") != NULL;

    return 0;"""
new_pwnd_set = """    ctx->pwnd = strstr(serial, " PWND:[") != NULL;
    stick_last_pwnd = ctx->pwnd;

    return 0;"""
assert old_pwnd_set in esrc, "Could not match ctx->pwnd in exploit.c"
esrc = esrc.replace(old_pwnd_set, new_pwnd_set, 1)

old_exp_ret = """    int ret = device_identify(&cpid, &pwnd);

    if (ret != 0) {
        return ret;
    }

    if (pwnd) {
        INFO("already PWNED!");
        return -2;
    }

    led_set_state(LED_STATE_RUNNING);"""
new_exp_ret = """    int ret = device_identify(&cpid, &pwnd);

    if (ret != 0) {
        return -2;
    }

    if (pwnd) {
        INFO("already PWNED!");
        return -2;
    }

    /* No post-device_identify sleep here: sleeping after sending EP0 descriptors leaves the
       iPad SecureROM USB session stale and hangs PIO-USB mid-exploit in solid Blue. */

    led_set_state(LED_STATE_RUNNING);"""
assert old_exp_ret in esrc, "Could not match exploit_run device_identify check in exploit.c"
esrc = esrc.replace(old_exp_ret, new_exp_ret, 1)
exp_p.write_text(esrc)

# 3c-5. led.h: add LED_STATE_DEV_BOOTING and LED_STATE_DEV_IDLE (MAGENTA for Dev Passthrough Mode)
lhsrc = led_h_p.read_text()
old_lh = "    LED_STATE_AUTODFU   // USB-PD: asking the iPad to enter DFU"
new_lh = """    LED_STATE_AUTODFU,  // USB-PD: asking the iPad to enter DFU
    LED_STATE_DEV_BOOTING,
    LED_STATE_DEV_IDLE"""
assert old_lh in lhsrc, "Could not match LED_STATE_AUTODFU in led.h"
led_h_p.write_text(lhsrc.replace(old_lh, new_lh, 1))

psrc = pt_p.read_text()
assert "#define PROBE_MS        1000" in psrc
psrc = psrc.replace("#define PROBE_MS        1000", "#define PROBE_MS        250", 1)
old_loop = """        // nothing else notices a phone that left while idle
        if (time_reached(probe_at)) {"""
new_loop = """        if (!bus->root->connected) {
            phone_lost();
        } else if (time_reached(probe_at)) {"""
assert old_loop in psrc, "Could not match probe check in passthrough.c"
pt_p.write_text(psrc.replace(old_loop, new_loop, 1))

lsrc = led_p.read_text()
assert '#include "led.h"' in lsrc
lsrc = lsrc.replace('#include "led.h"', '#include "led.h"\n#include "hardware/watchdog.h"', 1)
old_states = """        case LED_STATE_RUNNING: {
            led_set_color(BLUE);
            // blinking here breaks reliability, IDK
            led_set_blinking(0);
            break;
        }

        case LED_STATE_SUCCESS: {
            led_set_color(GREEN);
            led_set_blinking(0);
            break;
        }

        case LED_STATE_ERROR: {
            led_set_color(RED);
            led_set_blinking(0);
            break;
        }

        case LED_STATE_SENDING: {
            led_set_color(CYAN);
            led_set_blinking(100);
            break;
        }"""
new_states = """        case LED_STATE_RUNNING: {
            led_set_color(BLUE);
            // blinking here breaks reliability, IDK
            led_set_blinking(0);
            watchdog_enable(7500, true);
            break;
        }

        case LED_STATE_SUCCESS: {
            watchdog_disable();
            led_set_color(GREEN);
            led_set_blinking(0);
            break;
        }

        case LED_STATE_ERROR: {
            watchdog_disable();
            led_set_color(RED);
            led_set_blinking(0);
            break;
        }

        case LED_STATE_SENDING: {
            watchdog_disable();
            led_set_color(CYAN);
            led_set_blinking(100);
            break;
        }

        case LED_STATE_DEV_BOOTING: {
            watchdog_disable();
            led_set_color(MAGENTA);
            led_set_blinking(200);
            break;
        }

        case LED_STATE_DEV_IDLE: {
            watchdog_disable();
            led_set_color(MAGENTA);
            led_set_blinking(0);
            break;
        }"""
assert old_states in lsrc, "Could not match LED states in led.c"
lsrc = lsrc.replace(old_states, new_states, 1)

old_single = """        case LED_STATE_RUNNING: {
            led_set_breathing(false);
            led_set_blinking(100);
            break;
        }

        case LED_STATE_SUCCESS: {
            led_set_blinking(0);
            led_toggle(ENABLED);
            break;
        }

        case LED_STATE_ERROR: {
            led_set_blinking(0);
            led_toggle(DISABLED);
            break;
        }"""
new_single = """        case LED_STATE_RUNNING: {
            led_set_breathing(false);
            led_set_blinking(100);
            watchdog_enable(7500, true);
            break;
        }

        case LED_STATE_SUCCESS: {
            watchdog_disable();
            led_set_blinking(0);
            led_toggle(ENABLED);
            break;
        }

        case LED_STATE_ERROR: {
            watchdog_disable();
            led_set_blinking(0);
            led_toggle(DISABLED);
            break;
        }

        case LED_STATE_SENDING: {
            watchdog_disable();
            led_set_breathing(false);
            led_set_blinking(50);
            break;
        }

        case LED_STATE_DEV_BOOTING: {
            watchdog_disable();
            led_set_breathing(false);
            led_set_blinking(200);
            break;
        }

        case LED_STATE_DEV_IDLE: {
            watchdog_disable();
            led_set_breathing(false);
            led_set_blinking(500);
            break;
        }"""
assert old_single in lsrc, "Could not match LED_SINGLE_COLOR states in led.c"
lsrc = lsrc.replace(old_single, new_single, 1)

old_none = """#else

void led_init(void) {
}

void led_set_state(int state) {
}

#endif"""
new_none = """#else

void led_init(void) {
}

void led_set_state(int state) {
    switch (state) {
        case LED_STATE_RUNNING:
            watchdog_enable(7500, true);
            break;
        case LED_STATE_SUCCESS:
        case LED_STATE_ERROR:
        case LED_STATE_SENDING:
        case LED_STATE_DEV_BOOTING:
        case LED_STATE_DEV_IDLE:
            watchdog_disable();
            break;
        default:
            break;
    }
}

#endif"""
assert old_none in lsrc, "Could not match no-LED fallback in led.c"
led_p.write_text(lsrc.replace(old_none, new_none, 1))
print("[*] Patched dual-mode stick firmware sources (BOOT-toggle persisted in flash + NVMe fsboot + fast auto-rearm)")
PY

# 3d. BOOT tap = LED guide for button DFU, BOOT 3 s = mode toggle; power-cut step for boards with USBLITER8_STICK_REPLUG
patch -d "$WORK_SRC" -p1 -s --no-backup-if-mismatch < "$REPO/scripts/rp2350-stick-dfu-guide.patch"
echo "[*] Added the LED guide for button DFU"

# 3e. A12X: wake the USB-C controller while the ROM starts again, otherwise it hangs and the iPad cannot charge
BOARD="$BOARD" MACOSONIPAD_ACE_WAKE="${MACOSONIPAD_ACE_WAKE:-auto}" \
    "$PYTHON" "$REPO/tools/usbliter8_ace_wake.py" "$WORK_SRC"

# 3f. Waveshare RP2350-USB-A/C: zero-XIP-shift white-LED REPLUG wrapper (VBUS+CC cycle after Stage 1)
RP2350_BOARD="$RP2350_BOARD" MACOSONIPAD_STICK_REPLUG_WRAP="${MACOSONIPAD_STICK_REPLUG_WRAP:-auto}" \
    "$PYTHON" "$REPO/tools/rp2350_replug_hook.py" "$WORK_SRC" usbliter8

# 4. Locate Pico SDK 2.2.0, pinned Arm GNU Toolchain 15.2.rel1, and xz
command -v xz >/dev/null 2>&1 || {
    echo "Error: 'xz' is required to compress iBSS-stick for RP2350 flash (install with: brew install xz)" >&2
    exit 1
}

PICO_SDK_PATH="${PICO_SDK_PATH:-}"
if [ -z "$PICO_SDK_PATH" ]; then
    for cand in "$SRC_ROOT/pico-sdk" "$HOME/pico-sdk"; do
        [ -f "$cand/pico_sdk_init.cmake" ] && { PICO_SDK_PATH="$cand"; break; }
    done
fi

TOOLCHAIN="${PICO_TOOLCHAIN_PATH:-}"
if [ -z "$TOOLCHAIN" ]; then
    for cand in "$TOOLS_ROOT/arm-gnu-toolchain-${ARM_GCC_VER}"* /Applications/ArmGNUToolchain/15.2*/arm-none-eabi; do
        [ -x "$cand/bin/arm-none-eabi-gcc" ] && { TOOLCHAIN="$cand"; break; }
    done
fi

if [ ! -f "${PICO_SDK_PATH:-}/pico_sdk_init.cmake" ] || [ ! -x "${TOOLCHAIN:-}/bin/arm-none-eabi-gcc" ]; then
    echo "[*] Pico SDK 2.2.0 or pinned Arm GCC ${ARM_GCC_VER} not cached yet — bootstrapping via scripts/build-rp2350.sh..."
    "$REPO/scripts/build-rp2350.sh" --board "$RP2350_BOARD"
    for cand in "$SRC_ROOT/pico-sdk" "$HOME/pico-sdk"; do
        [ -f "$cand/pico_sdk_init.cmake" ] && { PICO_SDK_PATH="$cand"; break; }
    done
    for cand in "$TOOLS_ROOT/arm-gnu-toolchain-${ARM_GCC_VER}"* /Applications/ArmGNUToolchain/15.2*/arm-none-eabi; do
        [ -x "$cand/bin/arm-none-eabi-gcc" ] && { TOOLCHAIN="$cand"; break; }
    done
fi

[ -f "${PICO_SDK_PATH:-}/pico_sdk_init.cmake" ] || { echo "Error: Pico SDK 2.2.0 not found." >&2; exit 1; }
[ -x "${TOOLCHAIN:-}/bin/arm-none-eabi-gcc" ] || { echo "Error: Pinned Arm GCC ${ARM_GCC_VER} not found." >&2; exit 1; }

GCC_VER_STR="$("$TOOLCHAIN/bin/arm-none-eabi-gcc" --version | head -n 1)"
echo "[*] Toolchain: $GCC_VER_STR ($TOOLCHAIN)"
if [[ "$GCC_VER_STR" != *"15.2"* ]] && [ "${ALLOW_UNVERIFIED_GCC:-0}" != "1" ]; then
    echo "Error: Refusing to build with unverified compiler: $GCC_VER_STR (need 15.2.rel1)" >&2
    exit 1
fi

# 5. Build stick UF2s (vdm & fallback layouts) and verify < board flash limit
FLASH_SZ="$(rp2350_validate_sdk_board "$PICO_SDK_PATH" "$RP2350_PICO_BOARD")"
MAX_SZ=$(( FLASH_SZ - 4096 ))
for pair in "vdm:1" "fallback:0"; do
    tag="${pair%%:*}"
    lay="${pair#*:}"
    bdir="$WORK_BLD/$tag"
    echo "[*] Building usbliter8-t8027 macOS NVMe stick firmware ($RP2350_BOARD, $tag, T8027_RELAY_DFU_LAYOUT=$lay)..."
    cmake -S "$WORK_SRC" -B "$bdir" -G Ninja \
        -DPICO_BOARD="$RP2350_PICO_BOARD" \
        -DUSBLITER8_BOARD="$RP2350_USBLITER8_BOARD" \
        -DPICO_SDK_PATH="$PICO_SDK_PATH" \
        -DPICO_TOOLCHAIN_PATH="$TOOLCHAIN" \
        -DUSBLITER8_RP2350_SYS_KHZ=264000 \
        -DUSBLITER8_STICK=1 \
        -DSTICK_IMAGES="$WORK_IMG" \
        -DUSBLITER8_RUN446_DEMOTE_CHECK=0 \
        -DREDISCOVER_ATTEMPTS=4 \
        -DT8027_RELAY_DFU_LAYOUT="$lay"
    cmake --build "$bdir" -j8
    BIN_SZ="$(stat -f%z "$bdir/usbliter8.bin" 2>/dev/null || stat -c%s "$bdir/usbliter8.bin")"
    echo "[*] Binary size ($tag): $BIN_SZ bytes / $MAX_SZ bytes ($(( MAX_SZ - BIN_SZ )) bytes free before 4 KiB mode sector)"
    if [ "$BIN_SZ" -gt "$MAX_SZ" ]; then
        printf 'Error: Stick binary (%s B) overlaps 4 KiB persistent mode sector at 0x%x!\n' "$BIN_SZ" "$MAX_SZ" >&2
        exit 1
    fi
    cp "$bdir/usbliter8.uf2" "$OUT/usbliter8.${RP2350_BOARD}.stick264.${tag}.uf2"
done

echo "[OK] Built standalone macOS RP2350 stick UF2s (board=$RP2350_BOARD):"
ls -lh "$OUT"/usbliter8."${RP2350_BOARD}".stick264.*.uf2
shasum -a 256 "$OUT"/usbliter8."${RP2350_BOARD}".stick264.*.uf2
