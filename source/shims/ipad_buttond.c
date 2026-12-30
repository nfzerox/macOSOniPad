/*
 * ipad_buttond.c — Intercept iPad AppleM68Buttons hardware button chords.
 *
 * AppleM68Buttons is an IOHIDEventService (not an IOHIDDevice), so IOHIDManager
 * does not receive its button presses. Use IOHIDEventSystemClient (Monitor=1)
 * with kIOHIDEventTypeKeyboard to watch Consumer page (0x0C) events:
 *   - Volume Up   (0x0C:0xE9)
 *   - Power/Hold  (0x0C:0x30)
 *
 * When both are pressed within 400 ms, spawns `/usr/sbin/screencapture` in the
 * active console user's GUI session via `launchctl asuser`.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOMessage.h>
#include <IOKit/IOReturn.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach_init.h>
#include <mach/mach_time.h>
#include <mach/thread_act.h>
#include <mach/thread_policy.h>
#include <notify.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* Private IOHIDEventSystemClient / IOHIDEvent SPI (matches mt_probe.m). */
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef void (*IOHIDEventSystemClientEventCallback)(
    void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event);
typedef void (*IOHIDEventSystemClientResetCallback)(void *target, void *refcon);
/* Returns true to drop the event before anyone else sees it */
typedef bool (*HIDEventFilterCallback)(void *target, void *refcon, void *sender, IOHIDEventRef event);

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(
    CFAllocatorRef allocator, int clientType, CFDictionaryRef attributes);
extern void IOHIDEventSystemClientSetMatching(
    IOHIDEventSystemClientRef client, CFDictionaryRef match);
extern void IOHIDEventSystemClientRegisterEventCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientEventCallback cb,
    void *target, void *refcon);
extern void IOHIDEventSystemClientRegisterResetCallback(
    IOHIDEventSystemClientRef client, IOHIDEventSystemClientResetCallback cb,
    void *target, void *refcon);
extern void IOHIDEventSystemClientScheduleWithRunLoop(
    IOHIDEventSystemClientRef client, CFRunLoopRef runloop, CFStringRef mode);
extern void IOHIDEventSystemClientUnscheduleWithRunLoop(
    IOHIDEventSystemClientRef client, CFRunLoopRef runloop, CFStringRef mode);
extern void IOHIDEventSystemClientRegisterEventFilterCallback(
    IOHIDEventSystemClientRef client, HIDEventFilterCallback cb, void *target, void *refcon);
extern void IOHIDEventSystemClientUnregisterEventFilterCallback(
    IOHIDEventSystemClientRef client, HIDEventFilterCallback cb, void *target, void *refcon);
extern Boolean IOHIDEventSystemClientSetProperty(
    IOHIDEventSystemClientRef client, CFStringRef key, CFTypeRef value);
extern CFTypeRef IOHIDEventSystemClientCopyProperty(
    IOHIDEventSystemClientRef client, CFStringRef key);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef client);
extern Boolean IOHIDServiceClientSetProperty(IOHIDServiceClientRef service, CFStringRef key, CFTypeRef value);

extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);

#define kIOHIDEventSystemClientTypeAdmin   0
#define kIOHIDEventSystemClientTypeMonitor 1
#define kIOHIDEventTypeKeyboard            3
#define kIOHIDEventTypeDigitizer           11
#define kIOHIDEventFieldDigitizerTouch     ((11u << 16) | 9u)
#define kIOHIDEventFieldKeyboardUsagePage  ((3u << 16) | 0u)
#define kIOHIDEventFieldKeyboardUsage      ((3u << 16) | 1u)
#define kIOHIDEventFieldKeyboardDown       ((3u << 16) | 2u)

#define USAGE_PAGE_CONSUMER 0x0C
#define USAGE_POWER         0x30
#define USAGE_VOL_UP        0xE9
#define USAGE_VOL_DOWN      0xEA

#define CHORD_WINDOW_NS     (800ULL * 1000000ULL)
#define COOLDOWN_NS         (1200ULL * 1000000ULL)
#define SHORT_PRESS_MAX_NS  (1000ULL * 1000000ULL)
#define SLEEP_COOLDOWN_NS   (2500ULL * 1000000ULL)
#define WAKE_GRACE_NS       (3000ULL * 1000000ULL)
#define USAGE_PAGE_COVER    0xFF09
#define USAGE_COVER_CLOSED  0x02    /* magnet of a closed cover; usage 1 is always on */
#define USAGE_PAGE_DESKTOP  0x01
#define USAGE_KEYBOARD      0x06
#define USAGE_PAGE_KEYS     0x07
#define USAGE_PAGE_DIGITIZER 0x0D
#define USAGE_TOUCHSCREEN   0x04
#define USAGE_TRACKPAD      0x0C
#define COVER_DEBOUNCE_NS   (120LL * 1000000LL)
#define COVER_SETTLE_NS     (700LL * 1000000LL)
#define COVER_SETTLE_DISP_NS (250LL * 1000000LL)
#define COVER_RETRY_NS      (5LL * 1000000000LL)
#define COVER_NOTIFICATION  "com.macosonipad.cover-closed"      /* its state is 1 while closed */
#define TOUCH_ON            0       /* InputDetectionMode, 255 is also the state after boot */
#define TOUCH_OFF           255
#define RELEASE_NS          (300ULL * 1000000ULL)
#define DISPLAY_WAKE_NS     (450LL * 1000000LL)
#define DISPLAY_OFF_GAP_NS  (300ULL * 1000000ULL)
#define SLEEP_HOLD_NS       (5500LL * 1000000LL)

static mach_timebase_info_data_t g_tb;
static io_connect_t g_pm_root = 0;
static IOPMAssertionID g_wake_aid = 0;
static CFDictionaryRef g_consumer_match = NULL;
static bool g_in_sleep = false;
static uint64_t g_last_wake_ts = 0;
static bool g_vol_up_down = false;
static bool g_vol_down_down = false;
static bool g_power_down = false;
static bool g_power_chord_used = false;
static uint64_t g_vol_ts = 0;
static uint64_t g_power_ts = 0;
static uint64_t g_last_shot_ts = 0;
static uint64_t g_last_sleep_ts = 0;
static _Atomic bool g_cover_closed = false;
static _Atomic uint64_t g_cover_closed_ts = 0;
static unsigned g_cover_gen = 0;
static _Atomic unsigned g_dropped_keys, g_dropped_touches;
static CFRunLoopRef g_filter_loop;      /* the next two belong to its thread */
static bool g_key_dropped[256];
static IOHIDEventSystemClientRef g_input_filters[3];
static int g_display_off_fd = -1;
static pid_t g_display_off_pid = 0;
static uint64_t g_last_display_off_ts = 0;
static bool g_display_sleep_only = false;

/* Detect 2018 A12X boards (J317/J318/J320/J321) where SMC:ace IRQ storm after usbliter8
 * makes full `pmset sleepnow` deep sleep hang or wake black. Overridable via env var
 * IPAD_BUTTOND_DISPLAY_SLEEP_ONLY=0|1. */
static bool detect_display_sleep_only(void) {
    const char *env = getenv("IPAD_BUTTOND_DISPLAY_SLEEP_ONLY");
    if (env && env[0]) return env[0] == '1';
    io_service_t plat = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (!plat) return false;
    bool is_a12x = false;
    CFTypeRef compat = IORegistryEntryCreateCFProperty(plat, CFSTR("compatible"), kCFAllocatorDefault, 0);
    if (compat && CFGetTypeID(compat) == CFDataGetTypeID()) {
        const char *p = (const char *)CFDataGetBytePtr((CFDataRef)compat);
        CFIndex len = CFDataGetLength((CFDataRef)compat);
        for (CFIndex off = 0; off < len; ) {
            size_t slen = strnlen(p + off, (size_t)(len - off));
            /* Board names only: "iPad8,1" is also a prefix of the A12Z models iPad8,10-12. */
            if (strncmp(p + off, "J317", 4) == 0 || strncmp(p + off, "J318", 4) == 0 ||
                strncmp(p + off, "J320", 4) == 0 || strncmp(p + off, "J321", 4) == 0) {
                is_a12x = true;
                break;
            }
            off += (CFIndex)slen + 1;
        }
    }
    if (compat) CFRelease(compat);
    IOObjectRelease(plat);
    return is_a12x;
}

static void configure_button_repeat_delays(CFDictionaryRef match);
static void cover_check(int64_t delay);
static void cover_event(bool closed);
static bool cover_is_closed(void);
static bool display_is_asleep(void);
static void display_off(void);
static void block_input(bool on);
static void on_filter_thread(void (^block)(void));
static void silence_input(bool on);

static bool iokit_service_power_off(const char *class_name, bool *found) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(class_name));
    if (!svc) return false;
    *found = true;
    bool off = false;
    CFDictionaryRef pm = IORegistryEntryCreateCFProperty(svc, CFSTR("IOPowerManagement"), kCFAllocatorDefault, 0);
    IOObjectRelease(svc);
    if (pm && CFGetTypeID(pm) == CFDictionaryGetTypeID()) {
        CFNumberRef state = CFDictionaryGetValue(pm, CFSTR("CurrentPowerState"));
        int64_t val = 1;
        if (state && CFGetTypeID(state) == CFNumberGetTypeID() &&
            CFNumberGetValue(state, kCFNumberSInt64Type, &val)) {
            off = (val == 0);
        }
    }
    if (pm) CFRelease(pm);
    return off;
}

/* Query display sleep state directly from IOKit so it works accurately from a root
 * LaunchDaemon (where CoreGraphics CGDisplayIsAsleep() lacks a GUI session connection). */
static bool display_is_asleep(void) {
    bool found = false;
    bool off = iokit_service_power_off("AppleARMBacklight", &found);
    if (found) return off;
    off = iokit_service_power_off("AppleCLCD", &found);
    if (found) return off;
    return CGDisplayIsAsleep(CGMainDisplayID());
}

static void wake_display(void) {
    IOReturn kr = IOPMAssertionDeclareUserActivity(CFSTR("iPadWake"), kIOPMUserActiveLocal, &g_wake_aid);
    if (kr != kIOReturnSuccess) {
        g_wake_aid = 0;
        kr = IOPMAssertionDeclareUserActivity(CFSTR("iPadWake"), kIOPMUserActiveLocal, &g_wake_aid);
    }
    if (kr != kIOReturnSuccess) {
        fprintf(stderr, "ipad_buttond: wake_display failed (0x%x)\n", kr);
        fflush(stderr);
    }
}

static uint64_t now_ns(void) {
    return (uint64_t)(((__uint128_t)mach_absolute_time() * g_tb.numer) / g_tb.denom);
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemWillSleep:
        g_in_sleep = true;
        g_vol_up_down = false;
        g_vol_down_down = false;
        g_power_down = false;
        g_power_chord_used = true;
        /* powerd blocks dark wake -> sleep for 5 s after this message. The iPadOS kernel answers
         * that with a full wake instead of waiting, so keep it here until the block is gone.
         * The display is already off. The kernel waits up to 7 s. */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, SLEEP_HOLD_NS), dispatch_get_main_queue(), ^{
            IOAllowPowerChange(g_pm_root, (long)msg_arg);
        });
        break;
    case kIOMessageSystemWillPowerOn:
        g_in_sleep = false;
        g_last_wake_ts = now_ns();
        g_vol_up_down = false;
        g_vol_down_down = false;
        g_power_down = false;
        g_power_chord_used = true;
        /* The cover may have closed during sleep, so drop the touches before they keep it awake */
        if (!g_cover_closed && cover_is_closed()) {
            g_cover_closed_ts = 0;
            g_cover_closed = true;
            on_filter_thread(^{ block_input(true); });
            silence_input(true);
        }
        /* The cover sensor and the network wake the iPad too, and the kernel turns every wake into
         * a full one. WindowServer drops the request until the display is on. */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, DISPLAY_WAKE_NS), dispatch_get_main_queue(), ^{
            if (cover_is_closed()) display_off();
        });
        break;
    case kIOMessageSystemHasPoweredOn: {
        g_in_sleep = false;
        g_last_wake_ts = now_ns();
        g_vol_up_down = false;
        g_vol_down_down = false;
        g_power_down = false;
        g_power_chord_used = true;
        /* macOS drops the event that woke it, so the cover may have moved unnoticed */
        cover_event(cover_is_closed());
        silence_input(g_cover_closed);      /* the drivers may have been asleep the first time */
        if (g_cover_closed) {
            display_off();
            cover_check(COVER_SETTLE_NS);
        } else {
            wake_display();
        }
        if (g_consumer_match) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
                           dispatch_get_main_queue(), ^{
                if (g_consumer_match) configure_button_repeat_delays(g_consumer_match);
            });
        }
        break;
    }
    default:
        break;
    }
}

static uid_t console_uid(void) {
    struct stat st;
    if (stat("/dev/console", &st) == 0 && st.st_uid >= 500) {
        return st.st_uid;
    }
    return 501;
}

static void trigger_screenshot(void) {
    uid_t uid = console_uid();
    struct passwd *pw = getpwuid(uid);
    gid_t gid = (pw) ? pw->pw_gid : 20;
    const char *home_dir = (pw && pw->pw_dir && pw->pw_dir[0]) ? pw->pw_dir : "/tmp";

    time_t t = time(NULL);
    struct tm tm_now;
    localtime_r(&t, &tm_now);

    char *path = malloc(512);
    if (!path) return;
    snprintf(path, 512,
             "%s/Desktop/Screenshot %04d-%02d-%02d at %02d.%02d.%02d.png",
             home_dir,
             tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char uid_str[32];
        snprintf(uid_str, sizeof(uid_str), "%u", (unsigned)uid);

        /* Run directly as root inside gui/<uid> Mach bootstrap (avoids sudo PAM/TTY failures)
         * and chown the resulting PNG to the console user so Desktop owns it cleanly. */
        char *argv[] = {
            "/bin/launchctl",
            "asuser",
            uid_str,
            "/usr/sbin/screencapture",
            "-x",
            path,
            NULL,
        };

        pid_t pid = 0;
        int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
        int status = 0;
        if (rc == 0 && pid > 0) {
            (void)waitpid(pid, &status, 0);
            if (access(path, F_OK) == 0) {
                (void)chown(path, uid, gid);
                (void)chmod(path, 0644);
            }
        }
        fprintf(stderr, "ipad_buttond: screenshot -> %s (rc=%d pid=%d status=0x%x)\n",
                path, rc, pid, status);
        fflush(stderr);
        free(path);
    });
}

static void trigger_sleep(void) {
    if (g_display_sleep_only) {
        display_off();
        fprintf(stderr, "ipad_buttond: display-only sleep (A12X safe mode)\n");
        fflush(stderr);
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *argv[] = { "/usr/bin/pmset", "sleepnow", NULL };
        pid_t pid = 0;
        int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
        int status = 0;
        if (rc == 0 && pid > 0) (void)waitpid(pid, &status, 0);
        fprintf(stderr, "ipad_buttond: pmset sleepnow (rc=%d pid=%d status=0x%x)\n",
                rc, pid, status);
        fflush(stderr);
    });
}

/* `pmset displaysleepnow` needs over a second right after a wake, most of it for loading SkyLight.
 * So a second instance of this program loads it in advance and waits for one byte. */
static int display_off_helper(void) {
    int (*request_idle)(void) = NULL;
    void *skylight = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_NOW);
    if (skylight) *(void **)&request_idle = dlsym(skylight, "SLSDisplayManagerRequestDisplaysIdle");
    char go;
    if (!request_idle) return 1;
    return read(STDIN_FILENO, &go, 1) == 1 ? request_idle() : 0;
}

static void prepare_display_off(void) {
    int fds[2];
    if (g_display_off_fd >= 0 || pipe(fds) != 0) return;
    fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[0], STDIN_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    char *argv[] = { (char *)getprogname(), "--display-off", NULL };
    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/usr/local/bin/ipad_buttond", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[0]);
    if (rc == 0 && pid > 0) {
        g_display_off_fd = fds[1];
        g_display_off_pid = pid;
    } else {
        close(fds[1]);
    }
}

static void display_off(void) {
    uint64_t ts = now_ns();
    if (g_display_off_fd < 0 || (g_last_display_off_ts && ts - g_last_display_off_ts < DISPLAY_OFF_GAP_NS)) return;
    g_last_display_off_ts = ts;
    bool sent = write(g_display_off_fd, "1", 1) == 1;
    close(g_display_off_fd);
    g_display_off_fd = -1;
    pid_t old_pid = g_display_off_pid;
    g_display_off_pid = 0;
    if (old_pid > 0) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            int st = 0;
            (void)waitpid(old_pid, &st, 0);
        });
    }
    fprintf(stderr, "ipad_buttond: display off%s\n", sent ? "" : " failed");
    fflush(stderr);
    prepare_display_off();
}

/* Reads the sensor from the button driver: bit n of ButtonStateMask is entry n of ButtonUsagePairs.
 * If the driver does not tell, the cover counts as open: display and input must not stay off. */
static bool cover_is_closed(void) {
    bool closed = false;
    io_service_t buttons = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleM68Buttons"));
    if (!buttons) return closed;
    CFArrayRef pairs = IORegistryEntryCreateCFProperty(buttons, CFSTR("ButtonUsagePairs"), kCFAllocatorDefault, 0);
    CFDictionaryRef debug = IORegistryEntryCreateCFProperty(buttons, CFSTR("DebugState"), kCFAllocatorDefault, 0);
    IOObjectRelease(buttons);
    if (pairs && CFGetTypeID(pairs) == CFArrayGetTypeID() && debug && CFGetTypeID(debug) == CFDictionaryGetTypeID()) {
        CFNumberRef number = CFDictionaryGetValue(debug, CFSTR("ButtonStateMask"));
        int64_t mask = 0, pair = 0;
        if (number && CFGetTypeID(number) == CFNumberGetTypeID() && CFNumberGetValue(number, kCFNumberSInt64Type, &mask)) {
            for (CFIndex i = 0; i < CFArrayGetCount(pairs) && i < 32; i++) {
                CFNumberRef entry = CFArrayGetValueAtIndex(pairs, i);
                if (CFGetTypeID(entry) == CFNumberGetTypeID() && CFNumberGetValue(entry, kCFNumberSInt64Type, &pair) &&
                    pair == ((int64_t)USAGE_PAGE_COVER << 32 | USAGE_COVER_CLOSED))
                    closed = (mask >> i) & 1;
            }
        }
    }
    if (pairs) CFRelease(pairs);
    if (debug) CFRelease(debug);
    return closed;
}

/* Sleeps while the cover stays closed, again if something else wakes the iPad */
static void cover_check(int64_t delay) {
    static unsigned gen;
    unsigned mine = ++gen;
    unsigned cover_gen = g_cover_gen;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay), dispatch_get_main_queue(), ^{
        if (mine != gen || cover_gen != g_cover_gen || !g_cover_closed) return;
        if (!g_in_sleep && !(g_display_sleep_only && display_is_asleep())) trigger_sleep();
        cover_check(COVER_RETRY_NS);
    });
}

/* A folio presses its keyboard on the touchscreen while it is closed. macOS takes the touches and
 * key presses for user activity and wakes up again, so they are dropped until the cover opens.
 * Right after closing, releases of what was down before still pass, it would stay down otherwise. */
static bool on_input_filter(void *target, void *refcon, void *sender, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    (void)sender;
    if (!g_cover_closed || !event) return false;
    bool just_closed = now_ns() - g_cover_closed_ts < RELEASE_NS;
    uint32_t type = IOHIDEventGetType(event);
    if (type == kIOHIDEventTypeKeyboard) {
        CFIndex page = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsagePage);
        CFIndex usage = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsage);
        bool down = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardDown) != 0;
        if (page == USAGE_PAGE_KEYS && usage >= 0 && usage < 256) {
            if (!down && !g_key_dropped[usage] && just_closed) return false;
            g_key_dropped[usage] = down;
        }
        g_dropped_keys++;
        return true;
    }
    if (type == kIOHIDEventTypeDigitizer) {
        if (just_closed && !IOHIDEventGetIntegerValue(event, kIOHIDEventFieldDigitizerTouch)) return false;
        g_dropped_touches++;
        return true;
    }
    return false;
}

/* macOS waits 17 ms for the answer of a filter and then lets the event through. The main thread
 * starts programs and may wait for a busy CPU, so the filters have a real time thread. */
static void *filter_thread(void *ready) {
    double ms = 1e6 * g_tb.denom / g_tb.numer;
    thread_time_constraint_policy_data_t t = {
        .period = 0, .computation = 0.5 * ms, .constraint = 2 * ms, .preemptible = 1,
    };
    thread_policy_set(mach_thread_self(), THREAD_TIME_CONSTRAINT_POLICY, (thread_policy_t)&t, THREAD_TIME_CONSTRAINT_POLICY_COUNT);
    CFRunLoopSourceContext none = { 0 };
    CFRunLoopSourceRef keep = CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &none);
    CFRunLoopAddSource(CFRunLoopGetCurrent(), keep, kCFRunLoopDefaultMode);
    g_filter_loop = CFRunLoopGetCurrent();
    dispatch_semaphore_signal((dispatch_semaphore_t)ready);
    CFRunLoopRun();
    return NULL;
}

static void on_filter_thread(void (^block)(void)) {
    CFRunLoopPerformBlock(g_filter_loop, kCFRunLoopDefaultMode, block);
    CFRunLoopWakeUp(g_filter_loop);
}

static CFDictionaryRef usage_match(int page, int usage);

/* Returns false if there is no touchscreen yet. The driver reports success only for a change. */
static bool set_touch_mode(int16_t mode) {
    IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
    if (!c) return false;
    CFDictionaryRef match = usage_match(USAGE_PAGE_DIGITIZER, USAGE_TOUCHSCREEN);
    IOHIDEventSystemClientSetMatching(c, match);
    CFRelease(match);
    CFArrayRef services = IOHIDEventSystemClientCopyServices(c);
    CFNumberRef value = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &mode);
    CFIndex count = services ? CFArrayGetCount(services) : 0;
    for (CFIndex i = 0; i < count; i++)
        IOHIDServiceClientSetProperty((IOHIDServiceClientRef)CFArrayGetValueAtIndex(services, i), CFSTR("InputDetectionMode"), value);
    CFRelease(value);
    if (services) CFRelease(services);
    CFRelease(c);
    return count > 0;
}

/* Filters are not enough: macOS counts input as user activity before it asks them, and turns the
 * display on. So the touchscreen is switched off here, and kbd_power does it for the keyboard. */
static void silence_input(bool on) {
    static dispatch_queue_t queue;
    static int token = NOTIFY_TOKEN_INVALID;
    static _Atomic unsigned gen;
    unsigned mine = ++gen;
    if (!queue) {
        queue = dispatch_queue_create("silence_input", DISPATCH_QUEUE_SERIAL);
        notify_register_check(COVER_NOTIFICATION, &token);
    }
    notify_set_state(token, on);
    notify_post(COVER_NOTIFICATION);
    dispatch_async(queue, ^{
        bool ok = false;
        for (int i = 0; i < 20 && !ok && mine == gen; i++) {
            if (i) usleep(250000);
            ok = set_touch_mode(on ? TOUCH_OFF : TOUCH_ON);
        }
        if (!ok && mine == gen) fprintf(stderr, "ipad_buttond: no touchscreen to switch %s\n", on ? "off" : "on");
    });
}

static CFDictionaryRef usage_match(int page, int usage) {
    CFNumberRef cf_page = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
    CFNumberRef cf_usage = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &usage);
    const void *keys[] = { CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage") };
    const void *vals[] = { cf_page, cf_usage };
    CFDictionaryRef match = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(cf_page);
    CFRelease(cf_usage);
    return match;
}

static IOHIDEventSystemClientRef add_filter(int page, int usage, HIDEventFilterCallback callback) {
    IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
    if (!c) return NULL;
    CFDictionaryRef match = usage_match(page, usage);
    IOHIDEventSystemClientSetMatching(c, match);
    CFRelease(match);
    IOHIDEventSystemClientRegisterEventFilterCallback(c, callback, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(c, g_filter_loop, kCFRunLoopDefaultMode);
    return c;
}

/* Only there while the cover is closed: a filter delays every event by a round trip */
static void block_input(bool on) {
    static const int usages[3][2] = {
        { USAGE_PAGE_DIGITIZER, USAGE_TOUCHSCREEN },
        { USAGE_PAGE_DIGITIZER, USAGE_TRACKPAD },
        { USAGE_PAGE_DESKTOP, USAGE_KEYBOARD },
    };
    if (on) {
        memset(g_key_dropped, 0, sizeof(g_key_dropped));
        g_dropped_keys = g_dropped_touches = 0;
    }
    for (int i = 0; i < 3; i++) {
        IOHIDEventSystemClientRef c = g_input_filters[i];
        if (on && !c) {
            g_input_filters[i] = add_filter(usages[i][0], usages[i][1], on_input_filter);
        } else if (!on && c) {
            IOHIDEventSystemClientUnregisterEventFilterCallback(c, on_input_filter, NULL, NULL);
            IOHIDEventSystemClientUnscheduleWithRunLoop(c, g_filter_loop, kCFRunLoopDefaultMode);
            CFRelease(c);
            g_input_filters[i] = NULL;
        }
    }
}

/* A display-off or sleep request from just before the cover opened may only arrive afterwards */
static void wake_after_opening(int tries, unsigned cover_gen) {
    if (g_cover_closed || cover_gen != g_cover_gen) return;
    wake_display();
    if (tries <= 1) return;
    uint64_t sleep_ts = g_last_sleep_ts;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (!g_cover_closed && cover_gen == g_cover_gen && g_last_sleep_ts == sleep_ts)
            wake_after_opening(tries - 1, cover_gen);
    });
}

static void cover_event(bool closed) {
    if (g_cover_closed == closed) return;
    if (closed) g_cover_closed_ts = now_ns();
    g_cover_closed = closed;
    unsigned my_gen = ++g_cover_gen;
    fprintf(stderr, "ipad_buttond: cover %s%s", closed ? "closed" : "opened", g_in_sleep ? " in sleep" : "");
    if (closed) fprintf(stderr, "\n");
    else fprintf(stderr, ", dropped %u key and %u touch events\n", (unsigned)g_dropped_keys, (unsigned)g_dropped_touches);
    fflush(stderr);
    on_filter_thread(^{ block_input(closed); });
    silence_input(closed);
    if (closed) {
        int64_t settle = g_display_sleep_only ? COVER_SETTLE_DISP_NS : COVER_SETTLE_NS;
        cover_check(settle);
    } else {
        /* Debounce brief magnetic bounce on lid open before firing wake assertions */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, COVER_DEBOUNCE_NS), dispatch_get_main_queue(), ^{
            if (my_gen != g_cover_gen || g_cover_closed) return;
            g_last_wake_ts = now_ns();
            wake_after_opening(3, my_gen);
        });
    }
}

/* Takes the cover sensor away from macOS, for which closing the cover would be a key press */
static bool on_button_filter(void *target, void *refcon, void *sender, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    (void)sender;
    if (!event || IOHIDEventGetType(event) != kIOHIDEventTypeKeyboard ||
        IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsagePage) != USAGE_PAGE_COVER) return false;
    if (IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsage) == USAGE_COVER_CLOSED) {
        bool closed = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardDown) != 0;
        dispatch_async(dispatch_get_main_queue(), ^{ cover_event(closed); });
    }
    return true;
}

static void on_hid_event(void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event) {
    (void)target;
    (void)refcon;
    (void)service;
    if (!event || IOHIDEventGetType(event) != kIOHIDEventTypeKeyboard) return;

    uint32_t page = (uint32_t)IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsagePage);
    uint32_t usage = (uint32_t)IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardUsage);
    CFIndex down = IOHIDEventGetIntegerValue(event, kIOHIDEventFieldKeyboardDown);

    if (page == USAGE_PAGE_COVER && usage == USAGE_COVER_CLOSED) {
        cover_event(down != 0);
        return;
    }
    if (page != USAGE_PAGE_CONSUMER) return;

    uint64_t ts = now_ns();
    if (usage == USAGE_VOL_UP || usage == USAGE_VOL_DOWN) {
        bool now_down = (down != 0);
        bool was_any = g_vol_up_down || g_vol_down_down;
        if (usage == USAGE_VOL_UP) g_vol_up_down = now_down;
        else g_vol_down_down = now_down;
        if (now_down && !was_any) g_vol_ts = ts;
    } else if (usage == USAGE_POWER) {
        bool now_down = (down != 0);
        bool any_vol_down = g_vol_up_down || g_vol_down_down;
        bool disp_asleep = g_display_sleep_only && display_is_asleep();
        if (now_down && (g_in_sleep || disp_asleep)) wake_display();
        if (now_down && !g_power_down) {
            g_power_ts = ts;
            g_power_chord_used = false;
            if (disp_asleep) {
                g_last_wake_ts = ts;
                g_power_chord_used = true;
            }
            if (g_cover_closed) {   /* whatever the sensor says, this turns the iPad on */
                cover_event(false);
                g_power_chord_used = true;
            }
        } else if (!now_down && g_power_down) {
            uint64_t held = (ts >= g_power_ts) ? (ts - g_power_ts) : 0;
            bool in_wake_grace = g_in_sleep ||
                (g_last_wake_ts != 0 && ts >= g_last_wake_ts && (ts - g_last_wake_ts) < WAKE_GRACE_NS);
            if (!in_wake_grace && !g_power_chord_used && !any_vol_down &&
                held <= SHORT_PRESS_MAX_NS &&
                (g_last_sleep_ts == 0 || (ts - g_last_sleep_ts) >= SLEEP_COOLDOWN_NS)) {
                g_last_sleep_ts = ts;
                trigger_sleep();
            }
        }
        g_power_down = now_down;
    } else {
        return;
    }

    if ((g_vol_up_down || g_vol_down_down) && g_power_down) {
        uint64_t diff = (g_vol_ts > g_power_ts) ? (g_vol_ts - g_power_ts) : (g_power_ts - g_vol_ts);
        if (diff <= CHORD_WINDOW_NS && (ts - g_last_shot_ts) >= COOLDOWN_NS) {
            g_last_shot_ts = ts;
            g_power_chord_used = true;
            trigger_screenshot();
        }
    }
}

static void on_hid_reset(void *target, void *refcon) {
    (void)target;
    (void)refcon;
    /* WindowServer / IOHIDEventSystem restarted: exit cleanly so launchd (KeepAlive=true)
     * respawns ipad_buttond onto the fresh HID session and re-applies repeat delays. */
    fprintf(stderr, "ipad_buttond: IOHIDEventSystem reset detected; exiting for clean launchd respawn\n");
    fflush(stderr);
    CFRunLoopStop(CFRunLoopGetCurrent());
}

static void configure_button_repeat_delays(CFDictionaryRef match) {
    /* Without IOHIDSystem, macOS IOHIDEventSystem leaves HIDInitialKeyRepeat/HIDKeyRepeat
     * unset (0 ns), causing a single tap on AppleM68Buttons Volume Up/Down to repeat
     * multiple notches immediately. Set Apple's default repeat delays both system-wide
     * (when unset) and on every matched Consumer (0x0C:0x01) service. */
    IOHIDEventSystemClientRef admin = IOHIDEventSystemClientCreateWithType(
        kCFAllocatorDefault, kIOHIDEventSystemClientTypeAdmin, NULL);
    if (!admin) return;
    int64_t init_ns = 500000000LL;   /* 500 ms initial delay */
    int64_t rep_ns  = 150000000LL;   /* 150 ms repeat interval */
    CFNumberRef n_init = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &init_ns);
    CFNumberRef n_rep  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &rep_ns);

    CFTypeRef cur_init = IOHIDEventSystemClientCopyProperty(admin, CFSTR("HIDInitialKeyRepeat"));
    int64_t cur_init_val = 0;
    if (cur_init && CFGetTypeID(cur_init) == CFNumberGetTypeID()) {
        CFNumberGetValue(cur_init, kCFNumberSInt64Type, &cur_init_val);
    }
    if (cur_init) CFRelease(cur_init);
    if (cur_init_val <= 0) {
        IOHIDEventSystemClientSetProperty(admin, CFSTR("HIDInitialKeyRepeat"), n_init);
    }

    CFTypeRef cur_rep = IOHIDEventSystemClientCopyProperty(admin, CFSTR("HIDKeyRepeat"));
    int64_t cur_rep_val = 0;
    if (cur_rep && CFGetTypeID(cur_rep) == CFNumberGetTypeID()) {
        CFNumberGetValue(cur_rep, kCFNumberSInt64Type, &cur_rep_val);
    }
    if (cur_rep) CFRelease(cur_rep);
    if (cur_rep_val <= 0) {
        IOHIDEventSystemClientSetProperty(admin, CFSTR("HIDKeyRepeat"), n_rep);
    }

    IOHIDEventSystemClientSetMatching(admin, match);
    CFArrayRef svcs = IOHIDEventSystemClientCopyServices(admin);
    if (svcs) {
        CFIndex n = CFArrayGetCount(svcs);
        for (CFIndex i = 0; i < n; i++) {
            IOHIDServiceClientRef svc = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
            IOHIDServiceClientSetProperty(svc, CFSTR("HIDInitialKeyRepeat"), n_init);
            IOHIDServiceClientSetProperty(svc, CFSTR("HIDKeyRepeat"), n_rep);
        }
        CFRelease(svcs);
    }
    CFRelease(n_init);
    CFRelease(n_rep);
    CFRelease(admin);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--display-off") == 0) return display_off_helper();
    mach_timebase_info(&g_tb);
    /* Do NOT ignore SIGCHLD because trigger_screenshot() uses waitpid(). */
    signal(SIGPIPE, SIG_IGN);
    pthread_t thread;
    dispatch_semaphore_t ready = dispatch_semaphore_create(0);
    if (pthread_create(&thread, NULL, filter_thread, ready) != 0) return 1;
    dispatch_semaphore_wait(ready, DISPATCH_TIME_FOREVER);

    IONotificationPortRef pm_port = NULL;
    io_object_t pm_notifier = 0;
    g_pm_root = IORegisterForSystemPower(NULL, &pm_port, on_power_msg, &pm_notifier);
    if (g_pm_root && pm_port) {
        CFRunLoopAddSource(CFRunLoopGetCurrent(),
                           IONotificationPortGetRunLoopSource(pm_port),
                           kCFRunLoopDefaultMode);
    }

    CFDictionaryRef match = usage_match(USAGE_PAGE_CONSUMER, 0x01);

    /* Wait until IOHIDEventSystem has enumerated AppleM68Buttons (>= 1 consumer service),
     * avoiding the early-boot race where Monitor connects before WindowServer/hidd is ready. */
    IOHIDEventSystemClientRef client = NULL;
    CFIndex matched = 0;
    for (int i = 0; i < 90; i++) {
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(
            kCFAllocatorDefault, kIOHIDEventSystemClientTypeMonitor, NULL);
        if (c) {
            IOHIDEventSystemClientSetMatching(c, match);
            CFArrayRef svcs = IOHIDEventSystemClientCopyServices(c);
            matched = svcs ? CFArrayGetCount(svcs) : 0;
            if (svcs) CFRelease(svcs);
            if (matched > 0 || i == 89) {
                client = c;
                break;
            }
            CFRelease(c);
        }
        sleep(1);
    }
    if (!client) {
        fprintf(stderr, "ipad_buttond: IOHIDEventSystemClientCreateWithType(Monitor) failed\n");
        CFRelease(match);
        return 1;
    }

    configure_button_repeat_delays(match);
    g_consumer_match = match;

    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t sig_int = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
    dispatch_source_t sig_term = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    if (sig_int) {
        dispatch_source_set_event_handler(sig_int, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
        dispatch_resume(sig_int);
    }
    if (sig_term) {
        dispatch_source_set_event_handler(sig_term, ^{ CFRunLoopStop(CFRunLoopGetMain()); });
        dispatch_resume(sig_term);
    }

    IOHIDEventSystemClientRegisterResetCallback(client, on_hid_reset, NULL, NULL);
    IOHIDEventSystemClientRegisterEventCallback(client, on_hid_event, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(client, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

    g_display_sleep_only = detect_display_sleep_only();
    fprintf(stderr, "ipad_buttond: Monitor active, matched %ld consumer service(s) (sleep_mode=%s)\n",
            (long)matched, g_display_sleep_only ? "display-only" : "pmset-sleepnow");
    fflush(stderr);

    prepare_display_off();
    IOHIDEventSystemClientRef btn_filter = add_filter(USAGE_PAGE_CONSUMER, 0x01, on_button_filter);
    if (!btn_filter)
        fprintf(stderr, "ipad_buttond: no event filter, closing the cover will wake the display\n");

    /* Only noted, so that opening it works. The iPad may have been started with a closed cover. */
    g_cover_closed = cover_is_closed();
    if (!g_cover_closed) silence_input(false);

    CFRunLoopRun();

    on_filter_thread(^{
        block_input(false);
        if (btn_filter) {
            IOHIDEventSystemClientUnregisterEventFilterCallback(btn_filter, on_button_filter, NULL, NULL);
            IOHIDEventSystemClientUnscheduleWithRunLoop(btn_filter, g_filter_loop, kCFRunLoopDefaultMode);
            CFRelease(btn_filter);
        }
        CFRunLoopStop(g_filter_loop);
    });
    if (g_display_off_fd >= 0) {
        close(g_display_off_fd);
        g_display_off_fd = -1;
    }
    g_consumer_match = NULL;
    if (sig_int) dispatch_source_cancel(sig_int);
    if (sig_term) dispatch_source_cancel(sig_term);
    if (g_wake_aid) {
        IOPMAssertionRelease(g_wake_aid);
        g_wake_aid = 0;
    }
    if (g_pm_root) {
        IODeregisterForSystemPower(&pm_notifier);
        IOServiceClose(g_pm_root);
        if (pm_port) IONotificationPortDestroy(pm_port);
        g_pm_root = 0;
    }
    CFRelease(client);
    CFRelease(match);
    return 0;
}
