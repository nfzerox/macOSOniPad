/* set_default_audio.c — Set CoreAudio default output/system-output/input devices by UID or name.
 *
 * Usage:
 *   set_default_audio [--output <uid-or-name>] [--input <uid-or-name>] [--list]
 * Defaults (when no flags given): --output Speaker --input Hawking
 */
#include <CoreAudio/CoreAudio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int cf_to_cstr(CFStringRef s, char *buf, size_t len) {
    if (!s) return 0;
    return CFStringGetCString(s, buf, (CFIndex)len, kCFStringEncodingUTF8);
}

static AudioDeviceID find_device(const char *query, int want_input, int list_only) {
    AudioObjectPropertyAddress addr = {
        kAudioHardwarePropertyDevices,
        kAudioObjectPropertyScopeGlobal,
        kAudioObjectPropertyElementMain,
    };
    UInt32 size = 0;
    if (AudioObjectGetPropertyDataSize(kAudioObjectSystemObject, &addr, 0, NULL, &size) != noErr || size == 0) {
        return kAudioObjectUnknown;
    }
    UInt32 count = size / sizeof(AudioDeviceID);
    AudioDeviceID *devs = (AudioDeviceID *)malloc(size);
    if (!devs) return kAudioObjectUnknown;
    if (AudioObjectGetPropertyData(kAudioObjectSystemObject, &addr, 0, NULL, &size, devs) != noErr) {
        free(devs);
        return kAudioObjectUnknown;
    }

    AudioDeviceID found = kAudioObjectUnknown;
    for (UInt32 i = 0; i < count; i++) {
        CFStringRef uid = NULL, name = NULL;
        UInt32 psize = sizeof(CFStringRef);
        AudioObjectPropertyAddress uid_addr = { kAudioDevicePropertyDeviceUID, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain };
        AudioObjectPropertyAddress name_addr = { kAudioObjectPropertyName, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain };
        AudioObjectGetPropertyData(devs[i], &uid_addr, 0, NULL, &psize, &uid);
        psize = sizeof(CFStringRef);
        AudioObjectGetPropertyData(devs[i], &name_addr, 0, NULL, &psize, &name);

        char ubuf[256] = {0}, nbuf[256] = {0};
        cf_to_cstr(uid, ubuf, sizeof(ubuf));
        cf_to_cstr(name, nbuf, sizeof(nbuf));
        if (uid) CFRelease(uid);
        if (name) CFRelease(name);

        AudioObjectPropertyAddress str_addr = {
            kAudioDevicePropertyStreams,
            want_input ? kAudioDevicePropertyScopeInput : kAudioDevicePropertyScopeOutput,
            kAudioObjectPropertyElementMain,
        };
        UInt32 ssize = 0;
        AudioObjectGetPropertyDataSize(devs[i], &str_addr, 0, NULL, &ssize);

        if (list_only) {
            printf("id=%u uid=%s name=%s %s_streams=%u\n",
                   (unsigned)devs[i], ubuf, nbuf, want_input ? "in" : "out",
                   (unsigned)(ssize / sizeof(AudioStreamID)));
            continue;
        }
        if (ssize == 0) continue;
        if (query && (strcmp(ubuf, query) == 0 || strcmp(nbuf, query) == 0)) {
            found = devs[i];
            break;
        }
    }
    free(devs);
    return found;
}

static int set_default(AudioObjectPropertySelector sel, AudioDeviceID dev) {
    AudioObjectPropertyAddress addr = {
        sel,
        kAudioObjectPropertyScopeGlobal,
        kAudioObjectPropertyElementMain,
    };
    OSStatus st = AudioObjectSetPropertyData(kAudioObjectSystemObject, &addr, 0, NULL, sizeof(dev), &dev);
    return st == noErr ? 0 : (int)st;
}

int main(int argc, char **argv) {
    const char *out_q = NULL;
    const char *in_q = NULL;
    int list_only = 0;
    int wait_secs = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--list") == 0) {
            list_only = 1;
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            out_q = argv[++i];
        } else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            in_q = argv[++i];
        } else if (strcmp(argv[i], "--wait") == 0 && i + 1 < argc) {
            wait_secs = atoi(argv[++i]);
            if (wait_secs < 0) wait_secs = 0;
        }
    }
    if (list_only) {
        find_device(NULL, 0, 1);
        find_device(NULL, 1, 1);
        return 0;
    }

    const char *out_prefs[] = { "BuiltInSpeakerDevice", "iPad Pro Speakers", "Built-in Speaker", "Speaker" };
    const char *in_prefs[]  = { "BuiltInMicrophoneDevice", "iPad Pro Microphone", "Built-in Microphone", "Digital Mic", "Hawking" };
    const size_t n_out_prefs = sizeof(out_prefs) / sizeof(out_prefs[0]);
    const size_t n_in_prefs  = sizeof(in_prefs) / sizeof(in_prefs[0]);

    AudioDeviceID out_dev = kAudioObjectUnknown;
    AudioDeviceID in_dev = kAudioObjectUnknown;
    const char *out_name = out_q;
    const char *in_name = in_q;

    time_t deadline = time(NULL) + wait_secs;
    for (;;) {
        if (out_dev == kAudioObjectUnknown) {
            if (out_q) {
                out_dev = find_device(out_q, 0, 0);
            } else {
                for (size_t i = 0; i < n_out_prefs && out_dev == kAudioObjectUnknown; i++) {
                    out_dev = find_device(out_prefs[i], 0, 0);
                    if (out_dev != kAudioObjectUnknown) out_name = out_prefs[i];
                }
            }
        }
        if (in_dev == kAudioObjectUnknown) {
            if (in_q) {
                in_dev = find_device(in_q, 1, 0);
            } else {
                for (size_t i = 0; i < n_in_prefs && in_dev == kAudioObjectUnknown; i++) {
                    in_dev = find_device(in_prefs[i], 1, 0);
                    if (in_dev != kAudioObjectUnknown) in_name = in_prefs[i];
                }
            }
        }
        if ((out_dev != kAudioObjectUnknown && in_dev != kAudioObjectUnknown) ||
            wait_secs <= 0 || time(NULL) >= deadline) {
            break;
        }
        usleep(500000);
    }

    int rc = 0;
    if (!out_name) out_name = "Speaker";
    if (out_dev != kAudioObjectUnknown) {
        int e1 = set_default(kAudioHardwarePropertyDefaultOutputDevice, out_dev);
        int e2 = set_default(kAudioHardwarePropertyDefaultSystemOutputDevice, out_dev);
        printf("default_output=%s (id=%u) rc=%d,%d\n", out_name, (unsigned)out_dev, e1, e2);
        if (e1 || e2) rc = 1;
    } else {
        fprintf(stderr, "output device '%s' not found\n", out_name);
        rc = 1;
    }
    if (!in_name) in_name = "Hawking";
    if (in_dev != kAudioObjectUnknown) {
        int e3 = set_default(kAudioHardwarePropertyDefaultInputDevice, in_dev);
        printf("default_input=%s (id=%u) rc=%d\n", in_name, (unsigned)in_dev, e3);
        if (e3) rc = 1;
    }
    return rc;
}
