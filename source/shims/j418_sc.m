#import "j418_sc.h"

#import <Foundation/Foundation.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <notify.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static NSString *const kSvcID = @J418_CELLULAR_SERVICE_ID;
static NSString *const kIfName = @J418_CELLULAR_IFNAME;

static SCPreferencesRef gPrefs = NULL;
static SCDynamicStoreRef gStore = NULL;
static J418ServiceActiveCallback gActiveCb = NULL;
static bool gLastKnownActive = true;
static bool gSuppressPrefsCb = false;

static io_connect_t gRootPort = IO_OBJECT_NULL;
static IONotificationPortRef gPowerNotifyPort = NULL;
static io_object_t gPowerNotifier = IO_OBJECT_NULL;
static J418PowerCallback gWillSleepCb = NULL;
static J418PowerCallback gDidWakeCb = NULL;
static int gStateNotifyToken = -1;
static int gOnNotifyToken = -1;
static int gOffNotifyToken = -1;

static int run_tool(const char *path, char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
    if (rc != 0) return -1;
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

void j418_config_load(J418CellularConfig *cfg) {
    @autoreleasepool {
        memset(cfg, 0, sizeof(*cfg));
        cfg->enabled = true;
        cfg->allow_roaming = false;
        cfg->auto_connect = true;
        cfg->ip_family = 3; // IPv4v6 by default (auto-falls back cleanly if carrier gives v4 only)
        cfg->auth_type = 0;

        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:@J418_CELLULAR_PREFS_PATH];
        if (![d isKindOfClass:[NSDictionary class]]) {
            j418_config_save(cfg);
            return;
        }
        if ([d[@"CellularDataEnabled"] isKindOfClass:[NSNumber class]])
            cfg->enabled = [d[@"CellularDataEnabled"] boolValue];
        if ([d[@"AllowRoaming"] isKindOfClass:[NSNumber class]])
            cfg->allow_roaming = [d[@"AllowRoaming"] boolValue];
        if ([d[@"AutoConnect"] isKindOfClass:[NSNumber class]])
            cfg->auto_connect = [d[@"AutoConnect"] boolValue];
        if ([d[@"IPFamily"] isKindOfClass:[NSNumber class]]) {
            uint32_t f = [d[@"IPFamily"] unsignedIntValue];
            if (f >= 1 && f <= 3) cfg->ip_family = f;
        }
        if ([d[@"AuthType"] isKindOfClass:[NSNumber class]]) {
            uint32_t a = [d[@"AuthType"] unsignedIntValue];
            if (a <= 2) cfg->auth_type = a;
        }
        if ([d[@"APN"] isKindOfClass:[NSString class]])
            strlcpy(cfg->apn, [d[@"APN"] UTF8String], sizeof(cfg->apn));
        if ([d[@"Username"] isKindOfClass:[NSString class]])
            strlcpy(cfg->username, [d[@"Username"] UTF8String], sizeof(cfg->username));
        if ([d[@"Password"] isKindOfClass:[NSString class]])
            strlcpy(cfg->password, [d[@"Password"] UTF8String], sizeof(cfg->password));
    }
}

bool j418_config_save(const J418CellularConfig *cfg) {
    @autoreleasepool {
        NSDictionary *d = @{
            @"CellularDataEnabled": @(cfg->enabled),
            @"AllowRoaming": @(cfg->allow_roaming),
            @"AutoConnect": @(cfg->auto_connect),
            @"IPFamily": @(cfg->ip_family),
            @"AuthType": @(cfg->auth_type),
            @"APN": [NSString stringWithUTF8String:cfg->apn],
            @"Username": [NSString stringWithUTF8String:cfg->username],
            @"Password": [NSString stringWithUTF8String:cfg->password],
        };
        NSData *plist = [NSPropertyListSerialization dataWithPropertyList:d
                                                                   format:NSPropertyListXMLFormat_v1_0
                                                                  options:0
                                                                    error:nil];
        if (!plist) return false;
        NSString *tmpPath = @J418_CELLULAR_PREFS_PATH ".tmp";
        if (![plist writeToFile:tmpPath atomically:NO]) return false;
        chmod([tmpPath UTF8String], 0600);
        if (rename([tmpPath UTF8String], J418_CELLULAR_PREFS_PATH) != 0) {
            unlink([tmpPath UTF8String]);
            return false;
        }
        return true;
    }
}

static bool sc_read_service_active_locked(SCPreferencesRef prefs) {
    NSString *svcPath = [NSString stringWithFormat:@"/NetworkServices/%@", kSvcID];
    NSDictionary *svc = (__bridge NSDictionary *)SCPreferencesPathGetValue(prefs, (__bridge CFStringRef)svcPath);
    if (![svc isKindOfClass:[NSDictionary class]]) return true;
    NSNumber *inactive = svc[@"__INACTIVE__"];
    return !(inactive && [inactive boolValue]);
}

static bool sc_ensure_service_exists(int set_active_override, bool *out_active) {
    @autoreleasepool {
        SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("com.macosonipad.basebandd"), NULL);
        if (!prefs) return false;
        if (!SCPreferencesLock(prefs, TRUE)) {
            CFRelease(prefs);
            return false;
        }

        bool dirty = false;
        NSString *curSetPath = (__bridge NSString *)SCPreferencesGetValue(prefs, kSCPrefCurrentSet);
        if (![curSetPath isKindOfClass:[NSString class]] || curSetPath.length == 0) {
            SCPreferencesUnlock(prefs);
            CFRelease(prefs);
            return false;
        }

        NSString *svcPath = [NSString stringWithFormat:@"/NetworkServices/%@", kSvcID];
        NSDictionary *existing = (__bridge NSDictionary *)SCPreferencesPathGetValue(prefs, (__bridge CFStringRef)svcPath);
        NSMutableDictionary *svc = [existing isKindOfClass:[NSDictionary class]]
            ? [existing mutableCopy]
            : [NSMutableDictionary dictionary];

        if (!existing) {
            svc[@"UserDefinedName"] = @"Cellular";
            svc[@"Interface"] = @{
                @"DeviceName": kIfName,
                @"Hardware": @"Ethernet",
                @"Type": @"Ethernet",
                @"UserDefinedName": @"Cellular",
            };
            svc[@"IPv4"] = @{ @"ConfigMethod": @"Manual", @"__INACTIVE__": @YES };
            svc[@"IPv6"] = @{ @"ConfigMethod": @"Automatic", @"__INACTIVE__": @YES };
            svc[@"DNS"] = @{};
            svc[@"Proxies"] = @{
                @"ExceptionsList": @[@"*.local", @"169.254/16"],
                @"FTPPassive": @1,
            };
            svc[@"SMB"] = @{};
            dirty = true;
        } else {
            // Ensure Interface metadata stays bound to pdp_ip0
            NSDictionary *iface = svc[@"Interface"];
            if (![iface isKindOfClass:[NSDictionary class]] ||
                ![iface[@"DeviceName"] isEqualToString:kIfName]) {
                svc[@"Interface"] = @{
                    @"DeviceName": kIfName,
                    @"Hardware": @"Ethernet",
                    @"Type": @"Ethernet",
                    @"UserDefinedName": svc[@"UserDefinedName"] ?: @"Cellular",
                };
                dirty = true;
            }
        }

        // Keep IPConfiguration hands-off on pdp_ip0: bringing pdp_ip0 UP at boot before
        // basebandd loads ICE19 firmware leaves AppleConvergedIPCSkywalkMemorySegment unprepared
        // and panics the kernel, and IPConfiguration Manual mode also overwrites carrier DNS.
        // basebandd manages pdp_ip0 directly and publishes IPv4/DNS state via SCDynamicStore.
        NSDictionary *curV4 = svc[@"IPv4"];
        if (![curV4 isKindOfClass:[NSDictionary class]] ||
            ![curV4[@"__INACTIVE__"] isEqual:@YES] ||
            curV4[@"Addresses"] != nil) {
            svc[@"IPv4"] = @{ @"ConfigMethod": @"Manual", @"__INACTIVE__": @YES };
            dirty = true;
        }
        NSDictionary *curV6 = svc[@"IPv6"];
        if (![curV6 isKindOfClass:[NSDictionary class]] ||
            ![curV6[@"__INACTIVE__"] isEqual:@YES]) {
            svc[@"IPv6"] = @{ @"ConfigMethod": @"Automatic", @"__INACTIVE__": @YES };
            dirty = true;
        }

        if (set_active_override == 0) {
            if (![svc[@"__INACTIVE__"] isEqual:@1]) {
                svc[@"__INACTIVE__"] = @1;
                dirty = true;
            }
        } else if (set_active_override == 1) {
            if (svc[@"__INACTIVE__"] != nil) {
                [svc removeObjectForKey:@"__INACTIVE__"];
                dirty = true;
            }
        }

        if (dirty) {
            SCPreferencesPathSetValue(prefs, (__bridge CFStringRef)svcPath, (__bridge CFDictionaryRef)svc);
        }

        // Ensure service link in CurrentSet
        NSString *linkPath = [NSString stringWithFormat:@"%@/Network/Service/%@", curSetPath, kSvcID];
        CFStringRef existingLink = SCPreferencesPathGetLink(prefs, (__bridge CFStringRef)linkPath);
        if (!existingLink || ![(__bridge NSString *)existingLink isEqualToString:svcPath]) {
            SCPreferencesPathSetLink(prefs, (__bridge CFStringRef)linkPath, (__bridge CFStringRef)svcPath);
            dirty = true;
        }

        // Ensure service is present in ServiceOrder (preserve user order!)
        NSString *gipv4Path = [NSString stringWithFormat:@"%@/Network/Global/IPv4", curSetPath];
        NSDictionary *gipv4 = (__bridge NSDictionary *)SCPreferencesPathGetValue(prefs, (__bridge CFStringRef)gipv4Path);
        NSMutableDictionary *newGipv4 = [gipv4 isKindOfClass:[NSDictionary class]]
            ? [gipv4 mutableCopy] : [NSMutableDictionary dictionary];
        NSMutableArray *order = [newGipv4[@"ServiceOrder"] isKindOfClass:[NSArray class]]
            ? [newGipv4[@"ServiceOrder"] mutableCopy] : [NSMutableArray array];
        if (![order containsObject:kSvcID]) {
            [order addObject:kSvcID];
            newGipv4[@"ServiceOrder"] = order;
            SCPreferencesPathSetValue(prefs, (__bridge CFStringRef)gipv4Path, (__bridge CFDictionaryRef)newGipv4);
            dirty = true;
        }

        bool active = sc_read_service_active_locked(prefs);
        if (out_active) *out_active = active;

        if (dirty) {
            gSuppressPrefsCb = true;
            SCPreferencesCommitChanges(prefs);
            SCPreferencesApplyChanges(prefs);
            gSuppressPrefsCb = false;
        }

        SCPreferencesUnlock(prefs);
        CFRelease(prefs);
        return true;
    }
}

static void sc_prefs_callback(SCPreferencesRef prefs, SCPreferencesNotification flags, void *info) {
    (void)info;
    if (!(flags & (kSCPreferencesNotificationApply | kSCPreferencesNotificationCommit))) return;
    if (gSuppressPrefsCb) return;
    @autoreleasepool {
        SCPreferencesSynchronize(prefs);
        bool active = sc_read_service_active_locked(prefs);
        if (active != gLastKnownActive) {
            gLastKnownActive = active;
            if (gActiveCb) gActiveCb(active);
        } else {
            // Keep IPConfiguration disabled on pdp_ip0 if someone toggles TCP/IP in Network pane
            sc_ensure_service_exists(-1, NULL);
        }
    }
}

bool j418_sc_init(dispatch_queue_t queue, J418ServiceActiveCallback on_active_changed, bool *out_initial_active) {
    gActiveCb = on_active_changed;
    bool active = true;
    sc_ensure_service_exists(-1, &active);
    gLastKnownActive = active;
    if (out_initial_active) *out_initial_active = active;

    gStore = SCDynamicStoreCreate(NULL, CFSTR("com.macosonipad.basebandd"), NULL, NULL);
    gPrefs = SCPreferencesCreate(NULL, CFSTR("com.macosonipad.basebandd.watch"), NULL);
    if (gPrefs) {
        SCPreferencesContext ctx = {0, NULL, NULL, NULL, NULL};
        SCPreferencesSetCallback(gPrefs, sc_prefs_callback, &ctx);
        SCPreferencesSetDispatchQueue(gPrefs, queue);
    }
    return gStore != NULL;
}

bool j418_sc_is_service_active(void) {
    if (!gPrefs) return gLastKnownActive;
    SCPreferencesSynchronize(gPrefs);
    gLastKnownActive = sc_read_service_active_locked(gPrefs);
    return gLastKnownActive;
}

void j418_sc_set_service_active(bool active) {
    bool cur = active;
    sc_ensure_service_exists(active ? 1 : 0, &cur);
    gLastKnownActive = cur;
}

void j418_sc_publish_connected(const char *ip4,
                               const char *ip6_global, uint32_t ip6_prefix_len, const char *ip6_router,
                               const char *dns1, const char *dns2,
                               const char *dns6_1, const char *dns6_2,
                               uint32_t mtu) {
    (void)mtu;
    @autoreleasepool {
        if (!gStore) gStore = SCDynamicStoreCreate(NULL, CFSTR("com.macosonipad.basebandd"), NULL, NULL);
        if (!gStore) return;

        sc_ensure_service_exists(-1, NULL);

        NSString *kLink = [NSString stringWithFormat:@"State:/Network/Interface/%@/Link", kIfName];
        NSString *kLQ   = [NSString stringWithFormat:@"State:/Network/Interface/%@/LinkQuality", kIfName];
        NSString *kV4   = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv4", kSvcID];
        NSString *kV6   = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv6", kSvcID];
        NSString *kDNS  = [NSString stringWithFormat:@"State:/Network/Service/%@/DNS", kSvcID];

        SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kLink, (__bridge CFDictionaryRef)@{@"Active": @YES});
        SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kLQ,   (__bridge CFDictionaryRef)@{@"LinkQuality": @100});

        if (ip4 && ip4[0]) {
            NSString *ipStr = [NSString stringWithUTF8String:ip4];
            SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kV4, (__bridge CFDictionaryRef)@{
                @"Addresses": @[ipStr],
                @"SubnetMasks": @[@"255.255.255.255"],
                @"Router": ipStr,
                @"InterfaceName": kIfName,
            });
        } else {
            SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kV4);
        }

        if (ip6_global && ip6_global[0]) {
            NSString *ip6Str = [NSString stringWithUTF8String:ip6_global];
            NSString *rtrStr = (ip6_router && ip6_router[0])
                ? [NSString stringWithUTF8String:ip6_router]
                : @"fe80::1";
            uint32_t plen = (ip6_prefix_len >= 1 && ip6_prefix_len <= 128) ? ip6_prefix_len : 64;
            SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kV6, (__bridge CFDictionaryRef)@{
                @"Addresses": @[ip6Str],
                @"PrefixLength": @[@(plen)],
                @"Router": rtrStr,
                @"InterfaceName": kIfName,
            });
        } else {
            SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kV6);
        }

        NSMutableArray *dnsList = [NSMutableArray array];
        const char *dnsCandidates[4] = { dns1, dns2, dns6_1, dns6_2 };
        for (int i = 0; i < 4; i++) {
            if (!dnsCandidates[i] || !dnsCandidates[i][0]) continue;
            NSString *entry = [NSString stringWithUTF8String:dnsCandidates[i]];
            if (entry && ![dnsList containsObject:entry]) {
                [dnsList addObject:entry];
            }
        }
        if (dnsList.count == 0) {
            [dnsList addObject:@"223.5.5.5"];
            [dnsList addObject:@"8.8.8.8"];
        }
        SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kDNS, (__bridge CFDictionaryRef)@{
            @"ServerAddresses": dnsList,
        });
    }
}

void j418_sc_publish_disconnected(void) {
    @autoreleasepool {
        if (!gStore) return;
        NSString *kLink = [NSString stringWithFormat:@"State:/Network/Interface/%@/Link", kIfName];
        NSString *kLQ   = [NSString stringWithFormat:@"State:/Network/Interface/%@/LinkQuality", kIfName];
        NSString *kV4   = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv4", kSvcID];
        NSString *kV6   = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv6", kSvcID];
        NSString *kDNS  = [NSString stringWithFormat:@"State:/Network/Service/%@/DNS", kSvcID];

        SCDynamicStoreSetValue(gStore, (__bridge CFStringRef)kLink, (__bridge CFDictionaryRef)@{@"Active": @NO});
        SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kLQ);
        SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kV4);
        SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kV6);
        SCDynamicStoreRemoveValue(gStore, (__bridge CFStringRef)kDNS);
    }
}

void j418_sc_cleanup(void) {
    j418_sc_publish_disconnected();
    if (gPrefs) {
        SCPreferencesSetDispatchQueue(gPrefs, NULL);
        CFRelease(gPrefs);
        gPrefs = NULL;
    }
    if (gStore) {
        CFRelease(gStore);
        gStore = NULL;
    }
}

static void if_flush_addrs(const char *ifname, const char *keep_ip6) {
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    for (struct ifaddrs *p = ifap; p; p = p->ifa_next) {
        if (!p->ifa_name || strcmp(p->ifa_name, ifname) != 0 || !p->ifa_addr) continue;
        if (p->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ifa_addr;
            struct in6_addr addr = sin6->sin6_addr;
            // Clear embedded KAME scope id in fe80:: addresses before formatting
            if (IN6_IS_ADDR_LINKLOCAL(&addr)) {
                addr.s6_addr[2] = 0;
                addr.s6_addr[3] = 0;
            }
            char buf[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, &addr, buf, sizeof(buf))) {
                if (keep_ip6 && keep_ip6[0] && strcmp(buf, keep_ip6) == 0) continue;
                char scoped[INET6_ADDRSTRLEN + 32];
                if (IN6_IS_ADDR_LINKLOCAL(&addr))
                    snprintf(scoped, sizeof(scoped), "%s%%%s", buf, ifname);
                else
                    strlcpy(scoped, buf, sizeof(scoped));
                char *del6[] = { "/sbin/ifconfig", (char *)ifname, "inet6", scoped, "delete", NULL };
                (void)run_tool("/sbin/ifconfig", del6);
            }
        }
    }
    freeifaddrs(ifap);
}

bool j418_if_configure_up(const char *ifname, const char *ip4, const char *ip6_ll, uint32_t mtu) {
    if (!ifname || !ifname[0]) return false;
    char mtu_buf[16];
    snprintf(mtu_buf, sizeof(mtu_buf), "%u", mtu ? mtu : 1400);

    if_flush_addrs(ifname, ip6_ll);

    if (ip4 && ip4[0]) {
        char *argv[] = {
            "/sbin/ifconfig", (char *)ifname, "inet", (char *)ip4, (char *)ip4,
            "netmask", "255.255.255.255", "mtu", mtu_buf, "up", NULL
        };
        if (run_tool("/sbin/ifconfig", argv) != 0) return false;
    } else {
        char *argv[] = { "/sbin/ifconfig", (char *)ifname, "mtu", mtu_buf, "up", NULL };
        if (run_tool("/sbin/ifconfig", argv) != 0) return false;
    }

    if (ip6_ll && ip6_ll[0]) {
        char *argv6[] = {
            "/sbin/ifconfig", (char *)ifname, "inet6", (char *)ip6_ll, "prefixlen", "64", "add", NULL
        };
        (void)run_tool("/sbin/ifconfig", argv6);
    }

    // Install scoped default route on pdp_ip0 so scoped apps & diagnostics work even when Wi-Fi is primary
    char *del_rt[] = { "/sbin/route", "-n", "delete", "-net", "default", "-ifscope", (char *)ifname, NULL };
    (void)run_tool("/sbin/route", del_rt);
    char *add_rt[] = { "/sbin/route", "-n", "add", "-net", "default", "-interface", (char *)ifname, "-ifscope", (char *)ifname, NULL };
    (void)run_tool("/sbin/route", add_rt);
    return true;
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

bool j418_if_ipv6_slaac(const char *ifname, const char *ip6_ll,
                        char *out_global_ip6, size_t global_cap,
                        char *out_router_ip6, size_t router_cap,
                        uint32_t *out_prefix_len,
                        char *out_dns6_1, size_t dns1_cap,
                        char *out_dns6_2, size_t dns2_cap,
                        uint32_t *out_mtu) {
    if (out_global_ip6 && global_cap) out_global_ip6[0] = '\0';
    if (out_router_ip6 && router_cap) out_router_ip6[0] = '\0';
    if (out_prefix_len) *out_prefix_len = 0;
    if (out_dns6_1 && dns1_cap) out_dns6_1[0] = '\0';
    if (out_dns6_2 && dns2_cap) out_dns6_2[0] = '\0';
    if (out_mtu) *out_mtu = 0;

    if (!ifname || !ifname[0] || !ip6_ll || !ip6_ll[0]) return false;

    struct in6_addr ll_addr;
    if (inet_pton(AF_INET6, ip6_ll, &ll_addr) != 1) return false;

    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) return false;

    int fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0) return false;

    int hops = 255;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifidx, sizeof(ifidx));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifidx, sizeof(ifidx));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops));
    // Note: do NOT bind() to the unicast link-local address — on XNU/BSD that filters out
    // multicast-destined (ff02::1) Router Advertisements from the carrier PGW.

    struct sockaddr_in6 dst = {0};
    dst.sin6_len = sizeof(dst);
    dst.sin6_family = AF_INET6;
    dst.sin6_scope_id = ifidx;
    (void)inet_pton(AF_INET6, "ff02::2", &dst.sin6_addr);

    // ICMPv6 Router Solicitation: Type=133, Code=0, Checksum=0 (filled by kernel), Reserved=0
    const uint8_t rs[8] = { 133, 0, 0, 0, 0, 0, 0, 0 };
    bool found = false;

    for (int attempt = 0; attempt < 4 && !found; attempt++) {
        (void)sendto(fd, rs, sizeof(rs), 0, (struct sockaddr *)&dst, sizeof(dst));
        int64_t deadline = monotonic_ms() + 1500;
        while (!found) {
            int64_t rem = deadline - monotonic_ms();
            if (rem <= 0) break;
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            int pr = poll(&pfd, 1, (int)rem);
            if (pr <= 0) break;

            uint8_t buf[2048];
            struct sockaddr_in6 from = {0};
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
            if (n < 16 || buf[0] != 134 || buf[1] != 0) continue; // ND_ROUTER_ADVERT

            struct in6_addr rtr = from.sin6_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&rtr)) {
                rtr.s6_addr[2] = 0;
                rtr.s6_addr[3] = 0;
            }
            if (out_router_ip6 && router_cap) {
                inet_ntop(AF_INET6, &rtr, out_router_ip6, (socklen_t)router_cap);
            }

            size_t off = 16;
            while (off + 2 <= (size_t)n) {
                uint8_t otype = buf[off];
                size_t olen = (size_t)buf[off + 1] * 8;
                if (olen == 0 || off + olen > (size_t)n) break;

                if (otype == 3 && olen >= 32 && !found) { // Prefix Information Option
                    uint8_t plen = buf[off + 2];
                    uint8_t pflags = buf[off + 3];
                    if ((pflags & 0x40) && plen == 64) {
                        struct in6_addr pfx;
                        memcpy(&pfx, buf + off + 16, 16);
                        if (!IN6_IS_ADDR_UNSPECIFIED(&pfx) &&
                            !IN6_IS_ADDR_LINKLOCAL(&pfx) &&
                            !IN6_IS_ADDR_MULTICAST(&pfx)) {
                            // Combine /64 prefix with carrier-assigned 64-bit IID
                            memcpy(pfx.s6_addr + 8, ll_addr.s6_addr + 8, 8);
                            if (out_global_ip6 && global_cap &&
                                inet_ntop(AF_INET6, &pfx, out_global_ip6, (socklen_t)global_cap)) {
                                if (out_prefix_len) *out_prefix_len = plen;
                                found = true;
                            }
                        }
                    }
                } else if (otype == 5 && olen >= 8 && out_mtu) { // MTU Option
                    uint32_t m = ((uint32_t)buf[off + 4] << 24) |
                                 ((uint32_t)buf[off + 5] << 16) |
                                 ((uint32_t)buf[off + 6] << 8) |
                                 (uint32_t)buf[off + 7];
                    if (m >= 1280 && m <= 1500) *out_mtu = m;
                } else if (otype == 25 && olen >= 24) { // RDNSS Option
                    size_t cnt = (olen - 8) / 16;
                    for (size_t i = 0; i < cnt; i++) {
                        struct in6_addr d6;
                        memcpy(&d6, buf + off + 8 + i * 16, 16);
                        char ds[INET6_ADDRSTRLEN] = {0};
                        if (inet_ntop(AF_INET6, &d6, ds, sizeof(ds))) {
                            if (out_dns6_1 && dns1_cap && !out_dns6_1[0])
                                strlcpy(out_dns6_1, ds, dns1_cap);
                            else if (out_dns6_2 && dns2_cap && !out_dns6_2[0] &&
                                     (!out_dns6_1 || strcmp(out_dns6_1, ds) != 0))
                                strlcpy(out_dns6_2, ds, dns2_cap);
                        }
                    }
                }
                off += olen;
            }
        }
    }

    close(fd);
    return found;
}

bool j418_if_configure_ipv6_global(const char *ifname, const char *ip6_global,
                                   uint32_t prefix_len, const char *router_ip6) {
    (void)router_ip6;
    if (!ifname || !ifname[0] || !ip6_global || !ip6_global[0]) return false;
    char plen_buf[16];
    snprintf(plen_buf, sizeof(plen_buf), "%u", (prefix_len >= 1 && prefix_len <= 128) ? prefix_len : 64);

    char *add_addr[] = {
        "/sbin/ifconfig", (char *)ifname, "inet6", (char *)ip6_global,
        "prefixlen", plen_buf, "add", NULL
    };
    if (run_tool("/sbin/ifconfig", add_addr) != 0) return false;

    // Do NOT add a manual scoped default route here: it collides with configd/IPMonitor's
    // SIOCDRADD_IN6 (EEXIST), preventing pdp_ip0 from entering XNU's ND6 default router list
    // and blocking automatic promotion to the unscoped default IPv6 route when Wi-Fi disconnects.
    char *del_rt6[] = { "/sbin/route", "-n", "delete", "-inet6", "default", "-ifscope", (char *)ifname, NULL };
    (void)run_tool("/sbin/route", del_rt6);
    return true;
}

bool j418_if_configure_down(const char *ifname) {
    if (!ifname || !ifname[0]) return false;
    char *del_rt[] = { "/sbin/route", "-n", "delete", "-net", "default", "-ifscope", (char *)ifname, NULL };
    (void)run_tool("/sbin/route", del_rt);
    char *del_rt6[] = { "/sbin/route", "-n", "delete", "-inet6", "default", "-ifscope", (char *)ifname, NULL };
    (void)run_tool("/sbin/route", del_rt6);
    if_flush_addrs(ifname, NULL);
    char *argv[] = { "/sbin/ifconfig", (char *)ifname, "down", NULL };
    return run_tool("/sbin/ifconfig", argv) == 0;
}

bool j418_if_get_stats(const char *ifname, J418IfStats *out) {
    if (!ifname || !out) return false;
    memset(out, 0, sizeof(*out));
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return false;
    bool found = false;
    for (struct ifaddrs *p = ifap; p; p = p->ifa_next) {
        if (!p->ifa_name || strcmp(p->ifa_name, ifname) != 0) continue;
        if (p->ifa_addr && p->ifa_addr->sa_family == AF_LINK && p->ifa_data) {
            struct if_data *d = (struct if_data *)p->ifa_data;
            out->rx_bytes = d->ifi_ibytes;
            out->tx_bytes = d->ifi_obytes;
            out->rx_pkts  = d->ifi_ipackets;
            out->tx_pkts  = d->ifi_opackets;
            found = true;
            break;
        }
    }
    freeifaddrs(ifap);
    return found;
}

static void power_callback(void *refcon, io_service_t service, natural_t msgType, void *msgArg) {
    (void)refcon;
    (void)service;
    switch (msgType) {
        case kIOMessageCanSystemSleep:
            IOAllowPowerChange(gRootPort, (long)msgArg);
            break;
        case kIOMessageSystemWillSleep:
            if (gWillSleepCb) gWillSleepCb();
            IOAllowPowerChange(gRootPort, (long)msgArg);
            break;
        case kIOMessageSystemHasPoweredOn:
            if (gDidWakeCb) gDidWakeCb();
            break;
        default:
            break;
    }
}

void j418_power_init(dispatch_queue_t queue, J418PowerCallback on_will_sleep, J418PowerCallback on_did_wake) {
    gWillSleepCb = on_will_sleep;
    gDidWakeCb = on_did_wake;
    gRootPort = IORegisterForSystemPower(NULL, &gPowerNotifyPort, power_callback, &gPowerNotifier);
    if (gRootPort != IO_OBJECT_NULL && gPowerNotifyPort) {
        IONotificationPortSetDispatchQueue(gPowerNotifyPort, queue);
    }
}

void j418_notify_init(dispatch_queue_t queue, J418PowerCallback on_enable, J418PowerCallback on_disable) {
    (void)notify_register_check(J418_CELLULAR_NOTIFY_STATE, &gStateNotifyToken);
    if (on_enable) {
        (void)notify_register_dispatch(J418_CELLULAR_NOTIFY_ON, &gOnNotifyToken, queue, ^(int token) {
            (void)token;
            on_enable();
        });
    }
    if (on_disable) {
        (void)notify_register_dispatch(J418_CELLULAR_NOTIFY_OFF, &gOffNotifyToken, queue, ^(int token) {
            (void)token;
            on_disable();
        });
    }
}

void j418_state_write_and_notify(const char *json_str, uint64_t state_bits) {
    if (json_str) {
        const char *tmp = J418_CELLULAR_STATE_PATH ".tmp";
        FILE *fp = fopen(tmp, "wb");
        if (fp) {
            fputs(json_str, fp);
            fclose(fp);
            chmod(tmp, 0644);
            rename(tmp, J418_CELLULAR_STATE_PATH);
        }
    }
    if (gStateNotifyToken >= 0) {
        notify_set_state(gStateNotifyToken, state_bits);
    }
    notify_post(J418_CELLULAR_NOTIFY_STATE);
    notify_post(J418_CELLULAR_NOTIFY_NAME);
}
