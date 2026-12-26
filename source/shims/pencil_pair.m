// Apple Pencil 2 OOB BLE pairing bridge (AccessoryBLEPairing + CoreBluetooth)
#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

extern char **environ;

/*
 * Ensure com.apple.BTServer.le (BTLEServer) is running so bluetoothd's
 * XPC client handshake succeeds and Apple Pencil 2 HOGP/HID services attach.
 * `launchctl kickstart` without `-k` is a fast no-op if already running.
 */
static void ensure_btleserver_running(void) {
    pid_t pid = 0;
    char *const argv[] = { "/bin/launchctl", "kickstart", "system/com.apple.BTServer.le", NULL };
    if (posix_spawn(&pid, "/bin/launchctl", NULL, NULL, argv, environ) == 0 && pid > 0) {
        int st = 0;
        (void)waitpid(pid, &st, 0);
    }
}

static void *g_ioacc = NULL;
static io_connect_t g_pm_root = 0;
static IONotificationPortRef g_pm_port = NULL;
static io_object_t g_pm_notifier = 0;
static BOOL g_do_awc = NO;

static BOOL enable_awc(void) {
    if (!g_ioacc) g_ioacc = dlopen("/usr/lib/libIOAccessoryManager.dylib", RTLD_LAZY);
    if (!g_ioacc) { NSLog(@"[pencil_pair] dlopen libIOAccessoryManager failed"); return NO; }
    typedef io_service_t (*get_svc_fn)(int);
    typedef IOReturn (*allow_fn)(io_connect_t, uint32_t);
    typedef IOReturn (*pwr_fn)(io_connect_t, uint32_t);
    get_svc_fn get_svc = (get_svc_fn)dlsym(g_ioacc, "IOAccessoryManagerGetServiceWithPrimaryPort");
    allow_fn fn_allow = (allow_fn)dlsym(g_ioacc, "IOAccessoryManagerAllowFeatures");
    pwr_fn fn_pwr = (pwr_fn)dlsym(g_ioacc, "IOAccessoryManagerConfigurePower");
    if (!get_svc || !fn_allow || !fn_pwr) return NO;
    io_service_t svc = get_svc(257);
    if (!svc) return NO;
    BOOL ok = NO;
    io_connect_t conn = IO_OBJECT_NULL;
    if (IOServiceOpen(svc, mach_task_self(), 0, &conn) == KERN_SUCCESS) {
        IOReturn r1 = fn_allow(conn, 0xF0000u);
        IOReturn r2 = fn_pwr(conn, 3u);
        NSLog(@"[pencil_pair] awc_enable: allow=0x%x power=0x%x", r1, r2);
        ok = (r1 == kIOReturnSuccess && r2 == kIOReturnSuccess);
        IOServiceClose(conn);
    }
    IOObjectRelease(svc);
    return ok;
}

static void enable_awc_with_retry(int attempt) {
    if (enable_awc() || attempt >= 20) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        enable_awc_with_retry(attempt + 1);
    });
}

static void on_power_msg(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
    case kIOMessageCanSystemSleep:
    case kIOMessageSystemWillSleep:
        if (g_pm_root) IOAllowPowerChange(g_pm_root, (long)msg_arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        if (g_do_awc) {
            NSLog(@"[pencil_pair] system wake detected — re-enabling inductive AWC port");
            dispatch_async(dispatch_get_main_queue(), ^{
                enable_awc_with_retry(0);
            });
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                (void)enable_awc();
            });
        }
        break;
    default:
        break;
    }
}

static NSString *hex_str(NSData *d) {
    if (!d) return @"(nil)";
    const uint8_t *b = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 3];
    for (NSUInteger i = 0; i < d.length; i++) {
        [s appendFormat:@"%02X%s", b[i], (i + 1 < d.length) ? ":" : ""];
    }
    return s;
}

static NSString * __nullable sym_nsstring(const char *name) {
    void **p = (void **)dlsym(RTLD_DEFAULT, name);
    return p ? (__bridge NSString *)(*p) : nil;
}

static NSData *get_local_bt_mac(NSString *overrideMac) {
    if (overrideMac) {
        NSArray *parts = [overrideMac componentsSeparatedByString:@":"];
        if (parts.count == 6) {
            uint8_t buf[6];
            for (int i = 0; i < 6; i++) buf[i] = (uint8_t)strtoul([parts[i] UTF8String], NULL, 16);
            return [NSData dataWithBytes:buf length:6];
        }
    }
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleConvergedIPCRTIDevice"));
    if (svc) {
        CFTypeRef ref = IORegistryEntrySearchCFProperty(svc, kIOServicePlane, CFSTR("local-mac-address"), kCFAllocatorDefault, kIORegistryIterateRecursively | kIORegistryIterateParents);
        IOObjectRelease(svc);
        if (ref && CFGetTypeID(ref) == CFDataGetTypeID() && CFDataGetLength(ref) == 6) {
            return (__bridge_transfer NSData *)ref;
        }
        if (ref) CFRelease(ref);
    }
    // Fallback to DeviceTree bluetooth node (available immediately at early boot)
    static const char *const dtPaths[] = {
        "IODeviceTree:/arm-io/apcie/pci-bridge1/bluetooth",
        "IODeviceTree:/arm-io/apcie/pci-bridge0/bluetooth",
        "IODeviceTree:/arm-io/apcie/pci-bridge2/bluetooth",
        NULL
    };
    for (int i = 0; dtPaths[i]; i++) {
        io_registry_entry_t entry = IORegistryEntryFromPath(kIOMainPortDefault, dtPaths[i]);
        if (entry) {
            CFTypeRef ref = IORegistryEntryCreateCFProperty(entry, CFSTR("local-mac-address"), kCFAllocatorDefault, 0);
            IOObjectRelease(entry);
            if (ref && CFGetTypeID(ref) == CFDataGetTypeID() && CFDataGetLength(ref) == 6) {
                return (__bridge_transfer NSData *)ref;
            }
            if (ref) CFRelease(ref);
        }
    }
    return nil;
}

@protocol ACCBLEPairingProviderProtocol <NSObject>
- (void)blePairing:(id)provider accessoryAttached:(NSString *)acc blePairingUUID:(NSData *)uuid accInfoDict:(NSDictionary *)info supportedPairTypes:(NSData *)types;
- (void)blePairing:(id)provider accessoryDetached:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingStateUpdate:(id)provider validMask:(uint32_t)mask btRadioOn:(BOOL)radio pairingState:(int)state pairingModeOn:(BOOL)mode accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingInfoUpdate:(id)provider pairType:(int)type pairInfoList:(NSArray *)list accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
- (void)blePairingDataUpdate:(id)provider pairType:(int)type pairData:(NSData *)data accessory:(NSString *)acc blePairingUUID:(NSData *)uuid;
@end

@interface PencilPairer : NSObject <ACCBLEPairingProviderProtocol, CBCentralManagerDelegate, CBPeripheralDelegate>
@property (nonatomic, strong) CBCentralManager *central;
@property (nonatomic, strong) id provider;
@property (nonatomic, strong) NSData *localMac;
@property (nonatomic, strong) NSString *accUID;
@property (nonatomic, strong) NSData *bleUUID;
@property (nonatomic, strong) NSData *pencilMac;
@property (nonatomic, strong) NSData *oobData;
@property (nonatomic, strong) CBPeripheral *target;
@property (nonatomic, strong) NSMutableArray<CBPeripheral *> *nudgePeers;
@property (nonatomic, assign) int pairType;
@property (nonatomic, assign) BOOL supports2Way;
@property (nonatomic, assign) BOOL updatesStarted;
@property (nonatomic, assign) BOOL pairingStarted;
@property (nonatomic, assign) BOOL scanning;
@property (nonatomic, assign) BOOL paired;
@property (nonatomic, assign) BOOL daemonMode;
@property (nonatomic, assign) uint64_t scanGen;
@property (nonatomic, assign) int macRetries;
@property (nonatomic, assign) int connectRetries;
@property (nonatomic, assign) int pairRetries;
@end

@implementation PencilPairer

- (instancetype)initWithLocalMac:(NSData *)mac {
    if (!(self = [super init])) return nil;
    _localMac = mac;
    _nudgePeers = [NSMutableArray array];
    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    NSString *privKey = sym_nsstring("CBManagerIsPrivilegedDaemonKey");
    if (privKey) opts[privKey] = @YES;
    NSLog(@"[pencil_pair] init CBCentralManager opts=%@ localMac=%@", opts, hex_str(mac));
    _central = [[CBCentralManager alloc] initWithDelegate:self queue:dispatch_get_main_queue() options:opts];
    SEL spaSel = NSSelectorFromString(@"sharedPairingAgent");
    if ([_central respondsToSelector:spaSel]) {
        id agent = ((id (*)(id, SEL))objc_msgSend)(_central, spaSel);
        NSLog(@"[pencil_pair] sharedPairingAgent=%@", agent);
        [agent performSelector:NSSelectorFromString(@"setDelegate:") withObject:self];
    }

    void *h = dlopen("/System/Library/PrivateFrameworks/AccessoryBLEPairing.framework/AccessoryBLEPairing", RTLD_NOW);
    if (!h) {
        NSLog(@"[pencil_pair] dlopen AccessoryBLEPairing FAILED: %s", dlerror());
        return self;
    }
    Class cls = NSClassFromString(@"ACCBLEPairingProvider");
    NSLog(@"[pencil_pair] ACCBLEPairingProvider=%@", cls);
    _provider = ((id (*)(id, SEL, id))objc_msgSend)([cls alloc], NSSelectorFromString(@"initWithDelegate:"), self);
    NSLog(@"[pencil_pair] provider=%@", _provider);
    return self;
}

- (void)maybeStartUpdates {
    if (_updatesStarted || !_accUID || !_bleUUID) return;
    if (_central.state != CBManagerStatePoweredOn) {
        NSLog(@"[pencil_pair] waiting for BT poweredOn (state=%ld)", (long)_central.state);
        return;
    }
    if (!_localMac) {
        _localMac = get_local_bt_mac(nil);
        if (_localMac) {
            NSLog(@"[pencil_pair] lazily resolved localMac=%@", hex_str(_localMac));
        } else if (_macRetries < 30) {
            _macRetries++;
            NSLog(@"[pencil_pair] localMac not ready yet (attempt %d/30); retrying in 1s", _macRetries);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [self maybeStartUpdates];
            });
            return;
        }
    }
    _updatesStarted = YES;
    int pt = (_pairType > 0) ? _pairType : 1;
    NSLog(@"[pencil_pair] starting BLE updates for acc=%@ uuid=%@ pairType=%d twoWay=%d",
          _accUID, hex_str(_bleUUID), pt, _supports2Way);
    ((void (*)(id, SEL, id, id, int, BOOL, BOOL))objc_msgSend)(
        _provider,
        NSSelectorFromString(@"startBLEUpdates:blePairingUUID:pairType:bRadioUpdatesOn:bPairInfoUpdatesOn:"),
        _accUID, _bleUUID, pt, YES, YES);
    if (_localMac) {
        NSLog(@"[pencil_pair] sending local BT MAC %@", hex_str(_localMac));
        ((void (*)(id, SEL, id, id, int, id))objc_msgSend)(
            _provider,
            NSSelectorFromString(@"deviceUpdatePairingInfo:blePairingUUID:pairType:pairInfo:"),
            _accUID, _bleUUID, pt, _localMac);
    }
    if (_supports2Way) {
        id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
        SEL oobSel = NSSelectorFromString(@"retrieveOOBDataForPeer:");
        SEL sendSel = NSSelectorFromString(@"deviceSendPairingData:blePairingUUID:pairType:pairData:");
        if (agent && [agent respondsToSelector:oobSel] && [_provider respondsToSelector:sendSel]) {
            NSData *hostOOB = ((id (*)(id, SEL, id))objc_msgSend)(agent, oobSel, nil);
            if ([hostOOB isKindOfClass:[NSData class]] && hostOOB.length > 0) {
                NSLog(@"[pencil_pair] sending 2-way host OOB data (%lu B) to accessory",
                      (unsigned long)hostOOB.length);
                ((void (*)(id, SEL, id, id, int, id))objc_msgSend)(
                    _provider, sendSel, _accUID, _bleUUID, pt, hostOOB);
            }
        }
    }
}

- (void)unpairOtherPencilsKeeping:(CBPeripheral *)keep {
    if (!keep) return;
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    SEL retSel = NSSelectorFromString(@"retrievePairedPeers");
    SEL unpairSel = NSSelectorFromString(@"unpairPeer:");
    if (!agent || ![agent respondsToSelector:retSel] || ![agent respondsToSelector:unpairSel]) return;
    NSArray *peers = ((id (*)(id, SEL))objc_msgSend)(agent, retSel);
    for (id peer in peers) {
        if (![peer isKindOfClass:[CBPeripheral class]]) continue;
        CBPeripheral *p = (CBPeripheral *)peer;
        if ([p.identifier isEqual:keep.identifier]) continue;
        NSString *name = p.name ?: @"";
        if ([name rangeOfString:@"Pencil" options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        NSLog(@"[pencil_pair] unpairing previous Pencil '%@' uuid=%@ state=%ld before using %@",
              name, p.identifier.UUIDString, (long)p.state, keep.identifier.UUIDString);
        [_nudgePeers removeObject:p];
        if (p.state == CBPeripheralStateConnected || p.state == CBPeripheralStateConnecting) {
            [_central cancelPeripheralConnection:p];
        }
        ((void (*)(id, SEL, id))objc_msgSend)(agent, unpairSel, p);
    }
}

- (void)maybeConnectAndPair {
    if (_paired || _pairingStarted || !_target || !_oobData) return;
    _pairingStarted = YES;
    [self unpairOtherPencilsKeeping:_target];
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    BOOL already = NO;
    if ([agent respondsToSelector:NSSelectorFromString(@"isPeerPaired:")]) {
        already = ((BOOL (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"isPeerPaired:"), _target);
    }
    NSLog(@"[pencil_pair] maybeConnectAndPair target=%@ state=%ld alreadyPaired=%d oobLen=%lu",
          _target, (long)_target.state, already, (unsigned long)_oobData.length);
    if (already) {
        NSLog(@"[pencil_pair] peer already paired; stopping scan/updates");
        _paired = YES;
        [self cleanup];
        if (!_daemonMode) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                exit(0);
            });
        }
        return;
    }
    if ([agent respondsToSelector:NSSelectorFromString(@"setOOBPairingEnabled:forPeer:")]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(agent, NSSelectorFromString(@"setOOBPairingEnabled:forPeer:"), YES, _target);
        NSLog(@"[pencil_pair] setOOBPairingEnabled:YES forPeer:%@", _target.identifier.UUIDString);
    }
    if (_target.state != CBPeripheralStateConnected) {
        NSLog(@"[pencil_pair] connecting to %@", _target.identifier.UUIDString);
        [_central connectPeripheral:_target options:nil];
    } else {
        NSLog(@"[pencil_pair] calling pairPeer:%@", _target.identifier.UUIDString);
        ((void (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"pairPeer:"), _target);
    }
}

- (void)startScanIfNeeded {
    if (_scanning || _paired || _target || _central.state != CBManagerStatePoweredOn) return;
    _scanning = YES;
    uint64_t gen = ++_scanGen;
    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    opts[CBCentralManagerScanOptionAllowDuplicatesKey] = @NO;
    NSString *kAct = sym_nsstring("CBCentralManagerScanOptionActive");
    NSString *kPriv = sym_nsstring("CBManagerIsPrivilegedDaemonKey");
    NSString *kInt = sym_nsstring("CBCentralManagerScanOptionScanInterval");
    NSString *kWin = sym_nsstring("CBCentralManagerScanOptionScanWindow");
    if (kAct) opts[kAct] = @YES;
    if (kPriv) opts[kPriv] = @YES;
    if (kInt) opts[kInt] = @80;
    if (kWin) opts[kWin] = @30;
    NSLog(@"[pencil_pair] scanForPeripheralsWithServices:nil options:%@ (15s timeout)", opts);
    [_central scanForPeripheralsWithServices:nil options:opts];
    /* Always bound scanning so an already-paired docked Pencil never leaves bluetoothd/sharingd/nearbyd spinning forever. */
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (self.scanGen == gen && self.scanning) {
            NSLog(@"[pencil_pair] scan timeout (15s) — stopping scan & BLE updates (Pencil likely already paired/connected)");
            [self.central stopScan];
            self.scanning = NO;
            if (self.provider && self.accUID && self.bleUUID && self.updatesStarted) {
                ((void (*)(id, SEL, id, id))objc_msgSend)(self.provider, NSSelectorFromString(@"stopBLEUpdates:blePairingUUID:"), self.accUID, self.bleUUID);
                self.updatesStarted = NO;
            }
        }
    });
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    NSLog(@"[pencil_pair] central state=%ld", (long)central.state);
    if (central.state == CBManagerStatePoweredOn) {
        if (!_localMac) {
            _localMac = get_local_bt_mac(nil);
            if (_localMac) NSLog(@"[pencil_pair] resolved localMac on PoweredOn=%@", hex_str(_localMac));
        }
        [self ensurePairedPencilConnectedIfNeeded];
        [self maybeStartUpdates];
        if (_pencilMac && !_paired && !_target) {
            [self startScanIfNeeded];
        }
    } else if (central.state == CBManagerStateResetting || central.state == CBManagerStatePoweredOff) {
        /* bluetoothd restarted or radio cycled: drop stale pairing state so the next
         * PoweredOn cleanly restarts BLE updates and re-scans if a Pencil is docked. */
        _scanGen++;
        _scanning = NO;
        _updatesStarted = NO;
        _pairingStarted = NO;
        _connectRetries = 0;
        _pairRetries = 0;
        _target = nil;
        _pencilMac = nil;
        _oobData = nil;
    }
}

- (void)blePairing:(id)provider accessoryAttached:(NSString *)acc blePairingUUID:(NSData *)uuid accInfoDict:(NSDictionary *)info supportedPairTypes:(NSData *)types {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] ATTACHED acc=%@ uuid=%@ types=%@ info=%@",
              acc, hex_str(uuid), hex_str(types), info);
        [self cleanup];
        self.accUID = acc;
        self.bleUUID = uuid;
        int chosenType = 1;
        if (types.length > 0) {
            const uint8_t *tb = types.bytes;
            BOOL has1 = NO;
            for (NSUInteger i = 0; i < types.length; i++) {
                if (tb[i] == 1) { has1 = YES; break; }
            }
            chosenType = has1 ? 1 : (int)tb[0];
        }
        self.pairType = chosenType;
        id twoWayObj = [info isKindOfClass:[NSDictionary class]]
            ? (info[@"IAPAppBTPairingSupports2WayKey"] ?: info[@"Supports2Way"])
            : nil;
        self.supports2Way = ([twoWayObj respondsToSelector:@selector(boolValue)] &&
                             [twoWayObj boolValue]);
        self.paired = NO;
        self.updatesStarted = NO;
        self.pairingStarted = NO;
        self.macRetries = 0;
        self.connectRetries = 0;
        self.pairRetries = 0;
        self.oobData = nil;
        self.pencilMac = nil;
        self.target = nil;
        [self maybeStartUpdates];
    });
}

- (void)blePairing:(id)provider accessoryDetached:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] DETACHED acc=%@ uuid=%@", acc, hex_str(uuid));
        [self cleanup];
        self.accUID = nil;
        self.bleUUID = nil;
        self.paired = NO;
        self.pairingStarted = NO;
        self.target = nil;
        self.oobData = nil;
        self.pencilMac = nil;
    });
}

- (void)blePairingStateUpdate:(id)provider validMask:(uint32_t)mask btRadioOn:(BOOL)radio pairingState:(int)state pairingModeOn:(BOOL)mode accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    NSLog(@"[pencil_pair] STATE mask=0x%x radio=%d state=%d mode=%d acc=%@", mask, radio, state, mode, acc);
}

- (void)blePairingInfoUpdate:(id)provider pairType:(int)type pairInfoList:(NSArray *)list accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] INFO type=%d count=%lu", type, (unsigned long)list.count);
        for (id item in list) {
            if ([item isKindOfClass:[NSData class]]) {
                NSData *d = item;
                NSLog(@"[pencil_pair]   item data (%lu): %@", (unsigned long)d.length, hex_str(d));
                if (d.length == 6) {
                    self.pencilMac = d;
                    [self startScanIfNeeded];
                }
            }
        }
    });
}

- (void)blePairingDataUpdate:(id)provider pairType:(int)type pairData:(NSData *)data accessory:(NSString *)acc blePairingUUID:(NSData *)uuid {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[pencil_pair] DATA type=%d len=%lu hex=%@", type, (unsigned long)data.length, hex_str(data));
        self.oobData = data;
        [self maybeConnectAndPair];
    });
}

- (void)ensurePairedPencilConnectedIfNeeded {
    if (_central.state != CBManagerStatePoweredOn) return;
    ensure_btleserver_running();
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    SEL retSel = NSSelectorFromString(@"retrievePairedPeers");
    if (!agent || ![agent respondsToSelector:retSel]) return;
    NSArray *peers = ((id (*)(id, SEL))objc_msgSend)(agent, retSel);
    for (id peer in peers) {
        if (![peer isKindOfClass:[CBPeripheral class]]) continue;
        CBPeripheral *p = (CBPeripheral *)peer;
        NSString *name = p.name ?: @"";
        if ([name rangeOfString:@"Pencil" options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        NSLog(@"[pencil_pair] found paired Pencil '%@' uuid=%@ state=%ld",
              name, p.identifier.UUIDString, (long)p.state);
        if (p.state == CBPeripheralStateDisconnected) {
            /* BTLEServer owns the HOGP/HID connection; nudge it via CoreBluetooth connect
             * only briefly if not already connected so bluetoothd brings up the LE link. */
            if (![_nudgePeers containsObject:p]) {
                [_nudgePeers addObject:p];
                NSLog(@"[pencil_pair] nudging LE reconnect for paired Pencil %@", p.identifier.UUIDString);
                [_central connectPeripheral:p options:nil];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if ([self.nudgePeers containsObject:p]) {
                        if (p.state == CBPeripheralStateConnecting) {
                            [self.central cancelPeripheralConnection:p];
                        }
                        [self.nudgePeers removeObject:p];
                    }
                });
            }
        }
    }
}

- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)peripheral advertisementData:(NSDictionary<NSString *,id> *)adv RSSI:(NSNumber *)RSSI {
    if (self.target) return;
    NSData *addr = adv[@"kCBAdvDataDeviceAddress"];
    BOOL macMatch = (self.pencilMac && [addr isKindOfClass:[NSData class]] && [addr isEqualToData:self.pencilMac]);
    NSString *name = adv[CBAdvertisementDataLocalNameKey] ?: peripheral.name;
    BOOL dockedNameMatch = (self.pencilMac && !macMatch &&
                            [name isKindOfClass:[NSString class]] &&
                            [name rangeOfString:@"Apple Pencil" options:NSCaseInsensitiveSearch].location != NSNotFound &&
                            RSSI && RSSI.intValue >= -55 && RSSI.intValue < 0);
    if (macMatch || dockedNameMatch) {
        NSLog(@"[pencil_pair] MATCHED PENCIL (%s) %@ name=%@ addr=%@ rssi=%@ adv=%@",
              macMatch ? "mac" : "docked-name",
              peripheral.identifier.UUIDString, name ?: @"(nil)", hex_str(addr), RSSI, adv);
        self.target = peripheral;
        if (self.scanning) {
            [self.central stopScan];
            self.scanning = NO;
        }
        [self maybeConnectAndPair];
    }
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
    if ([_nudgePeers containsObject:peripheral] && peripheral != _target) {
        NSLog(@"[pencil_pair] nudge reconnect succeeded for already-paired Pencil %@", peripheral.identifier.UUIDString);
        [_nudgePeers removeObject:peripheral];
        return;
    }
    NSLog(@"[pencil_pair] CONNECTED %@", peripheral);
    id agent = ((id (*)(id, SEL))objc_msgSend)(_central, NSSelectorFromString(@"sharedPairingAgent"));
    NSLog(@"[pencil_pair] calling pairPeer:%@", peripheral.identifier.UUIDString);
    ((void (*)(id, SEL, id))objc_msgSend)(agent, NSSelectorFromString(@"pairPeer:"), peripheral);
}

- (void)centralManager:(CBCentralManager *)central didFailToConnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    NSLog(@"[pencil_pair] FAIL_CONNECT %@ err=%@ (retry %d/3)", peripheral, error, _connectRetries + 1);
    _pairingStarted = NO;
    if (!_paired && _accUID && _oobData && _target == peripheral && _connectRetries < 3) {
        _connectRetries++;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self maybeConnectAndPair];
        });
    }
}

- (void)centralManager:(CBCentralManager *)central didDisconnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    NSLog(@"[pencil_pair] DISCONNECT %@ err=%@", peripheral, error);
    if (!_paired && _pairingStarted && _accUID && _oobData && _target == peripheral && _connectRetries < 3) {
        _pairingStarted = NO;
        _connectRetries++;
        NSLog(@"[pencil_pair] disconnected mid-pairing; retrying connect (%d/3)", _connectRetries);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self maybeConnectAndPair];
        });
    }
}

- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(NSNumber *)passkey {
    NSLog(@"[pencil_pair] PAIR_REQUEST peer=%@ type=%ld passkey=%@ oobLen=%lu",
          peer, (long)type, passkey, (unsigned long)_oobData.length);
    NSString *oobKey = sym_nsstring("CBPairingAgentPairingDataOOBTKKey");
    NSData *payload = _oobData;
    if (_oobData.length == 32) {
        const uint8_t *b = _oobData.bytes;
        uint8_t buf[34];
        buf[0] = 'r';
        memcpy(buf + 1, b, 16);
        buf[17] = 'c';
        memcpy(buf + 18, b + 16, 16);
        payload = [NSData dataWithBytes:buf length:34];
    }
    NSDictionary *dict = (oobKey && payload) ? @{ oobKey: payload } : @{};
    NSLog(@"[pencil_pair] respondToPairingRequest type=%ld accept=YES key=%@ len=%lu", (long)type, oobKey, (unsigned long)payload.length);
    ((void (*)(id, SEL, id, NSInteger, BOOL, id))objc_msgSend)(
        agent,
        NSSelectorFromString(@"respondToPairingRequest:type:accept:data:"),
        peer, type, YES, dict);
}

- (void)pairingAgent:(id)agent peerDidCompletePairing:(id)peer {
    NSLog(@"[pencil_pair] *** PAIR_COMPLETE peer=%@ ***", peer);
    _paired = YES;
    if ([peer isKindOfClass:[CBPeripheral class]]) {
        [self unpairOtherPencilsKeeping:(CBPeripheral *)peer];
    }
    if ([agent respondsToSelector:NSSelectorFromString(@"setOOBPairingEnabled:forPeer:")]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(agent, NSSelectorFromString(@"setOOBPairingEnabled:forPeer:"), NO, peer);
    }
    if (_scanning) { [_central stopScan]; _scanning = NO; }
    if (_provider && _accUID && _bleUUID) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(_provider, NSSelectorFromString(@"stopBLEUpdates:blePairingUUID:"), _accUID, _bleUUID);
        _updatesStarted = NO;
    }
    if (!_daemonMode) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            exit(0);
        });
    }
}

- (void)cleanup {
    _scanGen++;
    if (_scanning) { [_central stopScan]; _scanning = NO; }
    if (_provider && _accUID && _bleUUID && _updatesStarted) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(_provider, NSSelectorFromString(@"stopBLEUpdates:blePairingUUID:"), _accUID, _bleUUID);
        _updatesStarted = NO;
    }
}

- (void)pairingAgent:(id)agent peerDidFailToCompletePairing:(id)peer error:(NSError *)error {
    NSLog(@"[pencil_pair] PAIR_FAIL peer=%@ err=%@ (retry %d/2)", peer, error, _pairRetries + 1);
    _pairingStarted = NO;
    if ([agent respondsToSelector:NSSelectorFromString(@"setOOBPairingEnabled:forPeer:")]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(agent, NSSelectorFromString(@"setOOBPairingEnabled:forPeer:"), NO, peer);
    }
    if (!_paired && _accUID && _oobData && _target == peer && _pairRetries < 2) {
        _pairRetries++;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1500 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            [self maybeConnectAndPair];
        });
    }
}

- (void)pairingAgent:(id)agent peerDidUnpair:(id)peer {
    NSLog(@"[pencil_pair] PAIR_UNPAIR peer=%@", peer);
    if (_target && [peer isKindOfClass:[CBPeripheral class]] &&
        ![((CBPeripheral *)peer).identifier isEqual:_target.identifier]) {
        return;
    }
    _paired = NO;
    _pairingStarted = NO;
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *overrideMac = nil;
        BOOL doAwc = NO;
        BOOL daemonMode = NO;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--mac") == 0 && i + 1 < argc) overrideMac = @(argv[++i]);
            if (strcmp(argv[i], "--enable-awc") == 0) doAwc = YES;
            if (strcmp(argv[i], "--daemon") == 0) daemonMode = YES;
        }
        NSData *mac = get_local_bt_mac(overrideMac);
        PencilPairer *p = [[PencilPairer alloc] initWithLocalMac:mac];
        p.daemonMode = daemonMode;
        g_do_awc = doAwc;
        if (doAwc) {
            ensure_btleserver_running();
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                enable_awc_with_retry(0);
            });
            g_pm_root = IORegisterForSystemPower(NULL, &g_pm_port, on_power_msg, &g_pm_notifier);
            if (g_pm_root && g_pm_port) {
                IONotificationPortSetDispatchQueue(g_pm_port, dispatch_get_main_queue());
            }
        }
        signal(SIGTERM, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        void (^on_term)(void) = ^{
            NSLog(@"[pencil_pair] signal received; cleaning up");
            [p cleanup];
            if (g_pm_root) {
                IODeregisterForSystemPower(&g_pm_notifier);
                IOServiceClose(g_pm_root);
                g_pm_root = 0;
            }
            if (g_pm_port) {
                IONotificationPortDestroy(g_pm_port);
                g_pm_port = NULL;
            }
            exit(0);
        };
        dispatch_source_t sig_term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
        dispatch_source_set_event_handler(sig_term, on_term);
        dispatch_resume(sig_term);
        dispatch_source_t sig_int = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
        dispatch_source_set_event_handler(sig_int, on_term);
        dispatch_resume(sig_int);
        if (!daemonMode) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                NSLog(@"[pencil_pair] timeout exiting");
                [p cleanup];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(200 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                    exit(0);
                });
            });
        }
        [[NSRunLoop mainRunLoop] run];
    }
    return 0;
}
