/*
 * hdiutil_shim.m - /usr/bin/hdiutil in front of the real one (/usr/bin/hdiutil.orig).
 *
 * The legacy disk image driver of iPadOS has no IOHDIXHDDriveOutKernel, the drive that is
 * served by diskimages-helper in user space, so `hdiutil attach` ends in
 * "Operation not supported". Installers and updaters depend on it (Spotify, Homebrew, ...).
 *
 *   - Images that the driver can read itself are attached in the kernel. Apple's helper does
 *     that when com_apple_hdid_kernel is set.
 *   - Other images (UDBZ, ULMO, encrypted) go through DiskImages2 with `diskutil image attach`.
 *     The output is translated to the one of hdiutil. Sparse images fail there as well.
 *   - Every other verb, and every option that has no counterpart, goes to the real hdiutil.
 */
#import <Foundation/Foundation.h>
#include <limits.h>
#include <readpassphrase.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ORIG "/usr/bin/hdiutil.orig"

static volatile pid_t child;

static void stop_child(int sig) {
    if (child > 0) kill(child, sig);
    _exit(128 + sig);
}

static void run_orig(char **argv) {
    execv(ORIG, argv);
    perror("hdiutil: " ORIG);
    exit(1);
}

/* Runs a tool and returns its stdout. The tool gets input, our stdin (inherit) or nothing. */
static NSData *run(NSString *tool, NSArray<NSString *> *args, NSData *input, BOOL inherit, BOOL errors, int *rc) {
    NSTask *t = [NSTask new];
    NSPipe *out = [NSPipe pipe], *in = input ? [NSPipe pipe] : nil;
    t.executableURL = [NSURL fileURLWithPath:tool];
    t.arguments = args;
    t.standardOutput = out;
    if (in) t.standardInput = in;
    else if (!inherit) t.standardInput = NSFileHandle.fileHandleWithNullDevice;
    if (!errors) t.standardError = NSFileHandle.fileHandleWithNullDevice;
    if (![t launchAndReturnError:nil]) { *rc = -1; return nil; }
    child = t.processIdentifier;
    if (in) {
        [in.fileHandleForWriting writeData:input error:nil];
        [in.fileHandleForWriting closeAndReturnError:nil];
    }
    NSData *d = [out.fileHandleForReading readDataToEndOfFile];
    [t waitUntilExit];
    child = 0;
    *rc = t.terminationStatus;
    return d;
}

static NSString *text(NSData *d) {
    NSString *s = [[NSString alloc] initWithData:d ?: NSData.data encoding:NSUTF8StringEncoding];
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

/* `diskutil image attach --plist` names devices and APFS types differently than hdiutil. */
static NSArray *entities(NSData *plist) {
    NSDictionary *d = plist ? [NSPropertyListSerialization propertyListWithData:plist options:0 format:nil error:nil] : nil;
    if (![d isKindOfClass:NSDictionary.class] || ![d[@"system-entities"] isKindOfClass:NSArray.class]) return nil;
    NSDictionary *apfs = @{ @"Apple_APFS_Container" : @"EF57347C-0000-11AA-AA11-00306543ECAC",
                            @"Apple_APFS_Volume" : @"41504653-0000-11AA-AA11-00306543ECAC" };
    NSMutableArray *found = [NSMutableArray array];
    for (NSDictionary *e in d[@"system-entities"]) {
        NSString *dev = e[@"dev-entry"], *hint = e[@"content-hint"] ?: @"";
        if (!dev) continue;
        NSMutableDictionary *n = [@{ @"dev-entry" : [dev hasPrefix:@"/dev/"] ? dev : [@"/dev/" stringByAppendingString:dev],
                                     @"content-hint" : apfs[hint] ?: hint,
                                     @"potentially-mountable" : @(e[@"filesystem-type"] != nil) } mutableCopy];
        if (e[@"mount-point"]) n[@"mount-point"] = e[@"mount-point"];
        if (e[@"filesystem-type"]) n[@"volume-kind"] = e[@"filesystem-type"];
        [found addObject:n];
    }
    return found.count ? found : nil;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 3 || (strcmp(argv[1], "attach") != 0 && strcmp(argv[1], "mount") != 0)) run_orig(argv);
        setenv("com_apple_hdid_kernel", "1", 1);

        NSMutableArray<NSString *> *args = [@[ @"image", @"attach", @"--plist" ] mutableCopy];
        const char *image = NULL, *random_root = NULL;
        BOOL plist = NO, quiet = NO, pass = NO, known = YES;
        for (int i = 2; i < argc && known; i++) {
            const char *a = argv[i];
            BOOL more = i + 1 < argc;
            if (a[0] != '-') { known = image == NULL; image = a; }
            else if (!strcmp(a, "-plist")) plist = YES;
            else if (!strcmp(a, "-quiet")) quiet = YES;
            else if (!strcmp(a, "-readonly")) [args addObject:@"--readOnly"];
            else if (!strcmp(a, "-nobrowse")) [args addObject:@"--nobrowse"];
            else if (!strcmp(a, "-nomount")) [args addObject:@"--noMount"];
            else if (!strcmp(a, "-stdinpass")) pass = YES;
            else if (!strcmp(a, "-mountpoint") && more) [args addObjectsFromArray:@[ @"--mountPoint", @(argv[++i]) ]];
            else if (!strcmp(a, "-mountrandom") && more) random_root = argv[++i];
            else if (!strcmp(a, "-owners") && more) {
                if (!strcmp(argv[++i], "on")) [args addObjectsFromArray:@[ @"--mountOptions", @"owners" ]];
            }
            /* No effect on the result, or already the default of DiskImages2 */
            else if (strcmp(a, "-verify") && strcmp(a, "-noverify") && strcmp(a, "-ignorebadchecksums") &&
                     strcmp(a, "-noautoopen") && strcmp(a, "-noautoopenro") && strcmp(a, "-noautoopenrw") &&
                     strcmp(a, "-autofsck") && strcmp(a, "-noautofsck") && strcmp(a, "-verbose") &&
                     strcmp(a, "-noidme") && strcmp(a, "-nokernel") && strcmp(a, "-private"))
                known = NO;
        }
        char real[PATH_MAX];
        if (!known || !image || !realpath(image, real)) run_orig(argv);
        for (int s = 0; s < 3; s++) signal((int[]){ SIGINT, SIGTERM, SIGHUP }[s], stop_child);

        int rc;
        NSString *path = @(real);
        NSData *phrase = nil;
        if ([text(run(@ORIG, @[ @"isencrypted", path ], nil, NO, NO, &rc)) containsString:@"encrypted: YES"]) {
            char prompt[PATH_MAX + 64], buf[1024];
            snprintf(prompt, sizeof prompt, "Enter password to access \"%s\": ", path.lastPathComponent.UTF8String);
            /* Without a terminal diskutil asks in a window */
            if (!pass && readpassphrase(prompt, buf, sizeof buf, RPP_REQUIRE_TTY)) {
                phrase = [NSData dataWithBytes:buf length:strlen(buf)];
                memset_s(buf, sizeof buf, 0, sizeof buf);
            }
            if (pass || phrase) [args addObject:@"--stdinpassphrase"];
        } else {
            NSString *format = text(run(@ORIG, @[ @"imageinfo", @"-format", path ], nil, NO, NO, &rc));
            if (rc != 0 || [@[ @"UDZO", @"UDRO", @"UDRW", @"ULFO" ] containsObject:format]) run_orig(argv);
        }

        if (random_root) {
            /* diskutil creates the directory again and removes it when the image is ejected */
            char dir[PATH_MAX];
            snprintf(dir, sizeof dir, "%s/dmg.XXXXXX", random_root);
            if (!mkdtemp(dir) || rmdir(dir) != 0) { perror("hdiutil: attach failed"); return 1; }
            [args addObjectsFromArray:@[ @"--mountPoint", @(dir) ]];
        }
        [args addObject:path];
        NSArray *found = entities(run(@"/usr/sbin/diskutil", args, phrase, pass, !quiet, &rc));
        if (rc != 0 || !found) {
            if (!quiet) fprintf(stderr, "hdiutil: attach failed\n");
            return 1;
        }

        if (plist) {
            NSData *d = [NSPropertyListSerialization dataWithPropertyList:@{ @"system-entities" : found }
                                                                   format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
            [NSFileHandle.fileHandleWithStandardOutput writeData:d];
        } else if (!quiet) {
            for (NSDictionary *e in found)
                printf("%-20s\t%-31.31s\t%s\n", [e[@"dev-entry"] UTF8String], [e[@"content-hint"] UTF8String],
                       [e[@"mount-point"] UTF8String] ?: "");
        }
        return 0;
    }
}
