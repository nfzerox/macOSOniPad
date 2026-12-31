// Compatibility adapter library for the J418 modem daemon.
// 1) Reports J418 baseband capability queries to the telephony libraries.
// 2) Maps "_wireless" user/group lookups to UID/GID 25 to match Baseband Data/bbfs ownership.
// 3) Passes the AP-only local calibration option dictionary key for AMFDRSealingMapCopyLocalData.
//   clang -arch arm64e -mmacosx-version-min=15.0 -O2 -Wall -Wextra -dynamiclib -framework CoreFoundation \
//       -Wl,-undefined,dynamic_lookup -o j418_gestalt_shim.dylib j418_gestalt_shim.c
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <grp.h>
#include <pwd.h>
#include <string.h>

extern CFTypeRef MGCopyAnswer(CFStringRef key, CFDictionaryRef options);

static CFTypeRef my_MGCopyAnswer(CFStringRef key, CFDictionaryRef options) {
    if (key && CFEqual(key, CFSTR("HasBaseband"))) return CFRetain(kCFBooleanTrue);
    if (key && CFEqual(key, CFSTR("IsVirtualDevice"))) return CFRetain(kCFBooleanFalse);
    return MGCopyAnswer(key, options);
}

static struct passwd *my_getpwnam(const char *name) {
    struct passwd *pw = getpwnam(name);
    if (!pw && name && strcmp(name, "_wireless") == 0) return getpwuid(25);
    return pw;
}

static int my_getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t buflen, struct passwd **result) {
    int rc = getpwnam_r(name, pwd, buf, buflen, result);
    if ((rc != 0 || !*result) && name && strcmp(name, "_wireless") == 0) {
        return getpwuid_r(25, pwd, buf, buflen, result);
    }
    return rc;
}

static struct group *my_getgrnam(const char *name) {
    struct group *gr = getgrnam(name);
    if (!gr && name && strcmp(name, "_wireless") == 0) return getgrgid(25);
    return gr;
}

typedef CFDataRef (*amfdr_copy_local_fn)(CFStringRef dataClass, CFStringRef dataInstance,
                                         CFDictionaryRef options, CFErrorRef *error);
static amfdr_copy_local_fn real_AMFDRSealingMapCopyLocalData = NULL;

static CFDataRef my_AMFDRSealingMapCopyLocalData(CFStringRef dataClass, CFStringRef dataInstance,
                                                 CFDictionaryRef options, CFErrorRef *error) {
    amfdr_copy_local_fn fn = real_AMFDRSealingMapCopyLocalData;
    if (!fn) fn = (amfdr_copy_local_fn)dlsym(RTLD_NEXT, "AMFDRSealingMapCopyLocalData");
    if (!fn) return NULL;
    CFMutableDictionaryRef patched = options
        ? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, options)
        : CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (patched) {
        CFDictionarySetValue(patched, CFSTR("SkipVerifySik"), kCFBooleanTrue);
        CFDataRef res = fn(dataClass, dataInstance, patched, error);
        CFRelease(patched);
        return res;
    }
    return fn(dataClass, dataInstance, options, error);
}

static void *my_dlsym(void *handle, const char *symbol) {
    void *sym = dlsym(handle, symbol);
    if (sym && symbol && strcmp(symbol, "AMFDRSealingMapCopyLocalData") == 0) {
        real_AMFDRSealingMapCopyLocalData = (amfdr_copy_local_fn)sym;
        return (void *)my_AMFDRSealingMapCopyLocalData;
    }
    return sym;
}

__attribute__((used, section("__DATA,__interpose")))
static const struct { const void *replacement, *original; } interposed[] = {
    {my_MGCopyAnswer, MGCopyAnswer},
    {my_getpwnam, getpwnam},
    {my_getpwnam_r, getpwnam_r},
    {my_getgrnam, getgrnam},
    {my_dlsym, dlsym},
};
