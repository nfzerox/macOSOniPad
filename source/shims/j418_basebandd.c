// Production data-only cellular daemon for J418 (iPad Pro 11" 2nd gen, Intel ICE19) on macOS.
// Modeled after iPadOS CommCenter's data-plane lifecycle (SIM -> registration -> carrier/APN ->
// StartDataCall -> ActivateStatusInd -> DataPathSetup -> ApplePDPHelper unblock -> pdp_ip0 ->
// SystemConfiguration Network pane + DynamicStore routing + sleep/wake + auto-reconnect).
//
// Out of scope by design: eSIM provisioning, voice/SMS calls.
#include "j418_sc.h"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ARI_DEVICE     "ABMRT/PCIe/ARI"
#define ARI_SERVICE    "com.apple.commcenter.ari.rt.xpc"
#define REAL_NVM       "/private/var/wireless/baseband_data"
#define CTL_SOCK_PATH  "/var/run/j418_basebandd.sock"
#define LOCK_PATH      "/var/run/j418_basebandd.lock"
// This device's own ActivationTicket from its Apple activation record, base64-decoded. Root only.
#define TICKET_PATH    "/private/var/db/j418-cellular/activation_ticket"
#define TICKET_MAX     2048

#define IND_MODE_SET        0x05878000U
#define IND_ACT_STATUS      0x0d808000U
#define IND_CALL_STOPPED    0x0d810000U
#define IND_PS_SUSPEND      0x0d820000U
#define IND_PS_RESUME       0x0d828000U
#define IND_REG_INFO        0x1d808000U
#define IND_RADIO_SIGNAL    0x25820000U
#define IND_SIM_DATA        0x2d840000U
#define IND_SEC_ACTIVATION  0xfd838000U

#define SIM_STATE_READY      5
#define REG_NORMAL_SERVICE   0      // IBI_NET_REGISTRATION_STATUS_NORMAL_SERVICE

typedef int (^AriReply)(unsigned char *bytes, unsigned length);
typedef struct { uint64_t words[128]; } AriObject;

static struct {
    void *(*updaterCreate)(void);
    Boolean (*updaterSetOptions)(void *updater, CFDictionaryRef options, CFErrorRef *error);
    Boolean (*updaterExec)(void *updater, CFStringRef command, CFDictionaryRef *output, CFErrorRef *error);
    CFTypeRef (*controllerCreate)(CFAllocatorRef allocator);
    Boolean (*powerOn)(CFTypeRef controller, Boolean on);
    int (*serverInit)(const char *device, void (^started)(void), dispatch_queue_t queue, unsigned timeoutMultiplier);
    int (*registerClient)(const char *name, int *client, dispatch_queue_t queue, unsigned flags);
    int (*registerIndication)(unsigned gmid, int client, AriReply handler);
    int (*send)(void *message, int client, AriReply reply);
    void *(*allocate)(size_t size);
    int (*radio)(void);

    // ARI messages
    void (*modeGetReq)(void *), (*modeGetReqDone)(void *);
    void (*modeGetRsp)(void *, const unsigned char *, unsigned), (*modeGetRspDone)(void *);
    int (*modeGetRspUnpack)(void *);

    void (*modeSetReq)(void *), (*modeSetReqDone)(void *);
    void (*modeSetRsp)(void *, const unsigned char *, unsigned), (*modeSetRspDone)(void *);
    int (*modeSetRspUnpack)(void *);

    void (*simDataReq)(void *), (*simDataReqDone)(void *);
    void (*simDataRsp)(void *, const unsigned char *, unsigned), (*simDataRspDone)(void *);
    int (*simDataRspUnpack)(void *);
    void (*simDataInd)(void *, const unsigned char *, unsigned), (*simDataIndDone)(void *);
    int (*simDataIndUnpack)(void *);

    void (*attachReq)(void *), (*attachReqDone)(void *);
    void (*attachRsp)(void *, const unsigned char *, unsigned), (*attachRspDone)(void *);
    int (*attachRspUnpack)(void *);

    void (*regInd)(void *, const unsigned char *, unsigned), (*regIndDone)(void *);
    int (*regIndUnpack)(void *);

    void (*callStartReq)(void *), (*callStartReqDone)(void *);
    void (*callStartRsp)(void *, const unsigned char *, unsigned), (*callStartRspDone)(void *);
    int (*callStartRspUnpack)(void *);

    void (*callStopReq)(void *), (*callStopReqDone)(void *);
    void (*callStopInd)(void *, const unsigned char *, unsigned), (*callStopIndDone)(void *);
    int (*callStopIndUnpack)(void *);

    void (*actInd)(void *, const unsigned char *, unsigned), (*actIndDone)(void *);
    int (*actIndUnpack)(void *);

    void (*dpSetupReq)(void *), (*dpSetupReqDone)(void *);
    void (*dpSetupRsp)(void *, const unsigned char *, unsigned), (*dpSetupRspDone)(void *);
    int (*dpSetupRspUnpack)(void *);

    void (*apStatusReq)(void *), (*apStatusReqDone)(void *);
    void (*cellSwitchReq)(void *), (*cellSwitchReqDone)(void *);

    // Modem activation (CommCenter's IBIActivationCommandDriver)
    void (*secRegReq)(void *), (*secRegReqDone)(void *);
    void (*secInd)(void *, const unsigned char *, unsigned), (*secIndDone)(void *);
    int (*secIndUnpack)(void *);
    void (*ticketReq)(void *), (*ticketReqDone)(void *);
    void (*ticketRsp)(void *, const unsigned char *, unsigned), (*ticketRspDone)(void *);
    int (*ticketRspUnpack)(void *);

    // Radio signal strength (CommCenter's IBISignalStrengthCommandDriver)
    void (*radioSigInd)(void *, const unsigned char *, unsigned), (*radioSigIndDone)(void *);
    int (*radioSigIndUnpack)(void *);
    void (*radioSigSetReq)(void *), (*radioSigSetReqDone)(void *);
    void (*radioSigPollReq)(void *), (*radioSigPollReqDone)(void *);
    void (*radioSigPollRsp)(void *, const unsigned char *, unsigned), (*radioSigPollRspDone)(void *);
    int (*radioSigPollRspUnpack)(void *);

    // ApplePDPHelper (AppleIPAppender user client) — unblocks pdp_ipN TX queue
    void *(*pdpGetInstance)(void);
    int (*pdpBlockTraffic)(void *inst, unsigned ifaceIdx, bool block);
    int (*pdpEnableThrottle)(void *inst, bool enable);
    int (*pdpActivateThrottle)(void *inst, bool activate);
    int (*pdpSetRatConfig)(void *inst, int rat);
} api;

static const struct { void *slot; const char *name; bool optional; } kSymbols[] = {
    {&api.updaterCreate,      "BBUpdaterExtremeCreate", false},
    {&api.updaterSetOptions,  "BBUpdaterSetOptions", false},
    {&api.updaterExec,        "BBUpdaterExecCommand", false},
    {&api.controllerCreate,   "TelephonyBasebandCreateController", false},
    {&api.powerOn,            "TelephonyBasebandPowerOnModem", false},
    {&api.serverInit,         "_ZN9AriHostRt4InitEPKcU13block_pointerFvvEP16dispatch_queue_sj", false},
    {&api.registerClient,     "_ZN7AriHost14RegisterClientEPKcPiP16dispatch_queue_sj", false},
    {&api.registerIndication, "_ZN7AriHost13RegIndicationEjiU13block_pointerFiPhjE", false},
    {&api.send,               "_ZN6AriSdk7MsgBase4sendEiU13block_pointerFiPhjE", false},
    {&api.allocate,           "_Znwm", false},
    {&api.radio,              "TelephonyRadiosGetRadio", false},

    {&api.modeGetReq,         "_ZN6AriSdk21ARI_CsiModeGetReq_SDKC1Ev", false},
    {&api.modeGetReqDone,     "_ZN6AriSdk21ARI_CsiModeGetReq_SDKD1Ev", false},
    {&api.modeGetRsp,         "_ZN6AriSdk23ARI_CsiModeGetRspCb_SDKC1EPKhj", false},
    {&api.modeGetRspDone,     "_ZN6AriSdk23ARI_CsiModeGetRspCb_SDKD1Ev", false},
    {&api.modeGetRspUnpack,   "_ZN6AriSdk23ARI_CsiModeGetRspCb_SDK6unpackEv", false},

    {&api.modeSetReq,         "_ZN6AriSdk21ARI_CsiModeSetReq_SDKC1Ev", false},
    {&api.modeSetReqDone,     "_ZN6AriSdk21ARI_CsiModeSetReq_SDKD1Ev", false},
    {&api.modeSetRsp,         "_ZN6AriSdk23ARI_CsiModeSetRspCb_SDKC1EPKhj", true},
    {&api.modeSetRspDone,     "_ZN6AriSdk23ARI_CsiModeSetRspCb_SDKD1Ev", true},
    {&api.modeSetRspUnpack,   "_ZN6AriSdk23ARI_CsiModeSetRspCb_SDK6unpackEv", true},

    {&api.simDataReq,         "_ZN6AriSdk33ARI_IBISimAccessGetSimDataReq_SDKC1Ev", false},
    {&api.simDataReqDone,     "_ZN6AriSdk33ARI_IBISimAccessGetSimDataReq_SDKD1Ev", false},
    {&api.simDataRsp,         "_ZN6AriSdk35ARI_IBISimAccessGetSimDataRspCb_SDKC1EPKhj", false},
    {&api.simDataRspDone,     "_ZN6AriSdk35ARI_IBISimAccessGetSimDataRspCb_SDKD1Ev", false},
    {&api.simDataRspUnpack,   "_ZN6AriSdk35ARI_IBISimAccessGetSimDataRspCb_SDK6unpackEv", false},
    {&api.simDataInd,         "_ZN6AriSdk35ARI_IBISimAccessGetSimDataIndCb_SDKC1EPKhj", false},
    {&api.simDataIndDone,     "_ZN6AriSdk35ARI_IBISimAccessGetSimDataIndCb_SDKD1Ev", false},
    {&api.simDataIndUnpack,   "_ZN6AriSdk35ARI_IBISimAccessGetSimDataIndCb_SDK6unpackEv", false},

    {&api.attachReq,          "_ZN6AriSdk26ARI_IBINetAttachReq_V1_SDKC1Ev", false},
    {&api.attachReqDone,      "_ZN6AriSdk26ARI_IBINetAttachReq_V1_SDKD1Ev", false},
    {&api.attachRsp,          "_ZN6AriSdk28ARI_IBINetAttachRspCb_V1_SDKC1EPKhj", false},
    {&api.attachRspDone,      "_ZN6AriSdk28ARI_IBINetAttachRspCb_V1_SDKD1Ev", false},
    {&api.attachRspUnpack,    "_ZN6AriSdk28ARI_IBINetAttachRspCb_V1_SDK6unpackEv", false},

    {&api.regInd,             "_ZN6AriSdk35ARI_IBINetRegistrationInfoIndCb_SDKC1EPKhj", false},
    {&api.regIndDone,         "_ZN6AriSdk35ARI_IBINetRegistrationInfoIndCb_SDKD1Ev", false},
    {&api.regIndUnpack,       "_ZN6AriSdk35ARI_IBINetRegistrationInfoIndCb_SDK6unpackEv", false},

    {&api.callStartReq,       "_ZN6AriSdk33ARI_IBICallPsStartDataCallReq_SDKC1Ev", false},
    {&api.callStartReqDone,   "_ZN6AriSdk33ARI_IBICallPsStartDataCallReq_SDKD1Ev", false},
    {&api.callStartRsp,       "_ZN6AriSdk35ARI_IBICallPsStartDataCallRspCb_SDKC1EPKhj", false},
    {&api.callStartRspDone,   "_ZN6AriSdk35ARI_IBICallPsStartDataCallRspCb_SDKD1Ev", false},
    {&api.callStartRspUnpack, "_ZN6AriSdk35ARI_IBICallPsStartDataCallRspCb_SDK6unpackEv", false},

    {&api.callStopReq,        "_ZN6AriSdk32ARI_IBICallPsStopDataCallReq_SDKC1Ev", true},
    {&api.callStopReqDone,    "_ZN6AriSdk32ARI_IBICallPsStopDataCallReq_SDKD1Ev", true},
    {&api.callStopInd,        "_ZN6AriSdk37ARI_IBICallPsDataCallStoppedIndCb_SDKC1EPKhj", true},
    {&api.callStopIndDone,    "_ZN6AriSdk37ARI_IBICallPsDataCallStoppedIndCb_SDKD1Ev", true},
    {&api.callStopIndUnpack,  "_ZN6AriSdk37ARI_IBICallPsDataCallStoppedIndCb_SDK6unpackEv", true},

    {&api.actInd,             "_ZN6AriSdk36ARI_IBICallPsActivateStatusIndCb_SDKC1EPKhj", false},
    {&api.actIndDone,         "_ZN6AriSdk36ARI_IBICallPsActivateStatusIndCb_SDKD1Ev", false},
    {&api.actIndUnpack,       "_ZN6AriSdk36ARI_IBICallPsActivateStatusIndCb_SDK6unpackEv", false},

    {&api.dpSetupReq,         "_ZN6AriSdk33ARI_IBICallPsDataPathSetupReq_SDKC1Ev", false},
    {&api.dpSetupReqDone,     "_ZN6AriSdk33ARI_IBICallPsDataPathSetupReq_SDKD1Ev", false},
    {&api.dpSetupRsp,         "_ZN6AriSdk35ARI_IBICallPsDataPathSetupRspCb_SDKC1EPKhj", false},
    {&api.dpSetupRspDone,     "_ZN6AriSdk35ARI_IBICallPsDataPathSetupRspCb_SDKD1Ev", false},
    {&api.dpSetupRspUnpack,   "_ZN6AriSdk35ARI_IBICallPsDataPathSetupRspCb_SDK6unpackEv", false},

    {&api.apStatusReq,        "_ZN6AriSdk28ARI_IBINetIceApStatusReq_SDKC1Ev", true},
    {&api.apStatusReqDone,    "_ZN6AriSdk28ARI_IBINetIceApStatusReq_SDKD1Ev", true},
    {&api.cellSwitchReq,      "_ZN6AriSdk40ARI_IBINetIceCellularSwitchStatusReq_SDKC1Ev", true},
    {&api.cellSwitchReqDone,  "_ZN6AriSdk40ARI_IBINetIceCellularSwitchStatusReq_SDKD1Ev", true},

    {&api.secRegReq,          "_ZN6AriSdk38ARI_CsiIceSecActivationRegisterReq_SDKC1Ev", true},
    {&api.secRegReqDone,      "_ZN6AriSdk38ARI_CsiIceSecActivationRegisterReq_SDKD1Ev", true},
    {&api.secInd,             "_ZN6AriSdk40ARI_CsiIceSecActivationRegisterIndCb_SDKC1EPKhj", true},
    {&api.secIndDone,         "_ZN6AriSdk40ARI_CsiIceSecActivationRegisterIndCb_SDKD1Ev", true},
    {&api.secIndUnpack,       "_ZN6AriSdk40ARI_CsiIceSecActivationRegisterIndCb_SDK6unpackEv", true},
    {&api.ticketReq,          "_ZN6AriSdk39ARI_CsiIceSecActivationTicketSetReq_SDKC1Ev", true},
    {&api.ticketReqDone,      "_ZN6AriSdk39ARI_CsiIceSecActivationTicketSetReq_SDKD1Ev", true},
    {&api.ticketRsp,          "_ZN6AriSdk42ARI_CsiIceSecActivationTicketSetRespCb_SDKC1EPKhj", true},
    {&api.ticketRspDone,      "_ZN6AriSdk42ARI_CsiIceSecActivationTicketSetRespCb_SDKD1Ev", true},
    {&api.ticketRspUnpack,    "_ZN6AriSdk42ARI_CsiIceSecActivationTicketSetRespCb_SDK6unpackEv", true},

    {&api.radioSigInd,        "_ZN6AriSdk30ARI_IBINetRadioSignalIndCb_SDKC1EPKhj", true},
    {&api.radioSigIndDone,    "_ZN6AriSdk30ARI_IBINetRadioSignalIndCb_SDKD1Ev", true},
    {&api.radioSigIndUnpack,  "_ZN6AriSdk30ARI_IBINetRadioSignalIndCb_SDK6unpackEv", true},
    {&api.radioSigSetReq,     "_ZN6AriSdk37ARI_IBINetSetRadioSignalReporting_SDKC1Ev", true},
    {&api.radioSigSetReqDone, "_ZN6AriSdk37ARI_IBINetSetRadioSignalReporting_SDKD1Ev", true},
    {&api.radioSigPollReq,    "_ZN6AriSdk47ARI_IBINetSingleShotRadioSignalReportingReq_SDKC1Ev", true},
    {&api.radioSigPollReqDone,"_ZN6AriSdk47ARI_IBINetSingleShotRadioSignalReportingReq_SDKD1Ev", true},
    {&api.radioSigPollRsp,    "_ZN6AriSdk49ARI_IBINetSingleShotRadioSignalReportingRspCb_SDKC1EPKhj", true},
    {&api.radioSigPollRspDone,"_ZN6AriSdk49ARI_IBINetSingleShotRadioSignalReportingRspCb_SDKD1Ev", true},
    {&api.radioSigPollRspUnpack,"_ZN6AriSdk49ARI_IBINetSingleShotRadioSignalReportingRspCb_SDK6unpackEv", true},

    {&api.pdpGetInstance,      "_ZN23ApplePDPHelperInterface11getInstanceEv", false},
    {&api.pdpBlockTraffic,     "_ZN23ApplePDPHelperInterface15blockPDPTrafficEjb", false},
    {&api.pdpEnableThrottle,   "_ZN23ApplePDPHelperInterface25enableLowPowerPDPThrottleEb", true},
    {&api.pdpActivateThrottle, "_ZN23ApplePDPHelperInterface27activateLowPowerPDPThrottleEb", true},
    {&api.pdpSetRatConfig,     "_ZN23ApplePDPHelperInterface12setRATConfigE24AppleIPAppenderIPCRAType", true},
};

static const char *const kLibraries[] = {
    "/usr/lib/libTelephonyUtilDynamic.dylib",
    "/usr/lib/libTelephonyBasebandDynamic.dylib",
    "/usr/lib/libBBUpdaterDynamic.dylib",
    "/usr/lib/libARI.dylib",
    "/usr/lib/libARIServer.dylib",
    "/System/Library/PrivateFrameworks/ApplePDPHelper.framework/ApplePDPHelper",
};

static const char *const kServices[] = {
    "AppleBaseband", "AppleConvergedIPCICEBBControl",
    "AppleConvergedIPCPDPManager", "AppleIPAppender"
};
static const char *const kFirmware[] = {"ebl.bin", "bbticket.der"};
static const char *const kPSI[] = {"psi_ram.bin", "psi_ram2.bin"};
static const char *const kNVM[] = {"bbfs/static.nvm", "bbfs/dynamic.nvm"};

struct config {
    const char *libs, *firmware, *nvm, *systemRoot;
    bool powerOn, realNVM, noAutoConnect;
};

// Carrier lookup table (MCC/MNC -> Carrier Name + default APN)
typedef struct {
    uint16_t mcc;
    uint16_t mnc;
    const char *carrier;
    const char *apn;
} CarrierEntry;

static const CarrierEntry kCarriers[] = {
    {460,  0, "China Mobile",  "cmnet"},
    {460,  2, "China Mobile",  "cmnet"},
    {460,  4, "China Mobile",  "cmnet"},
    {460,  7, "China Mobile",  "cmnet"},
    {460,  8, "China Mobile",  "cmnet"},
    {460,  1, "China Unicom",  "3gnet"},
    {460,  6, "China Unicom",  "3gnet"},
    {460,  9, "China Unicom",  "3gnet"},
    {460, 11, "China Telecom", "ctnet"},
    {460, 15, "China Broadnet","cbnet"},
    {454,  0, "CSL",           "mobile"},
    {454,  3, "3 HK",          "mobile.three.com.hk"},
    {454,  6, "SmarTone",      "SmarTone"},
    {454, 12, "CMHK",          "cmhk"},
    {440, 10, "NTT docomo",    "spmode.ne.jp"},
    {440, 20, "SoftBank",      "plus.4g"},
    {440, 50, "au",            "uno.au-net.ne.jp"},
    {440, 51, "au",            "uno.au-net.ne.jp"},
    {310, 260,"T-Mobile",      "fast.t-mobile.com"},
    {310, 410,"AT&T",          "broadband"},
    {311, 480,"Verizon",       "vzwinternet"},
    {234, 10, "O2 UK",         "mobile.o2.co.uk"},
    {234, 15, "Vodafone UK",   "wap.vodafone.co.uk"},
    {234, 20, "Three UK",      "three.co.uk"},
    {234, 30, "EE",            "everywhere"},
};

typedef enum {
    STATE_BOOTING = 0,
    STATE_DISABLED,
    STATE_NO_SIM,
    STATE_SEARCHING,
    STATE_ROAMING_BLOCKED,
    STATE_REGISTERED,
    STATE_CONNECTING,
    STATE_CONNECTED,
    STATE_SUSPENDED,
    STATE_DISCONNECTING,
    STATE_ERROR,
} DataState;

static const char *state_str(DataState s) {
    switch (s) {
        case STATE_BOOTING:         return "booting";
        case STATE_DISABLED:        return "disabled";
        case STATE_NO_SIM:          return "no_sim";
        case STATE_SEARCHING:       return "searching";
        case STATE_ROAMING_BLOCKED: return "roaming_blocked";
        case STATE_REGISTERED:      return "registered";
        case STATE_CONNECTING:      return "connecting";
        case STATE_CONNECTED:       return "connected";
        case STATE_SUSPENDED:       return "suspended";
        case STATE_DISCONNECTING:   return "disconnecting";
        case STATE_ERROR:           return "error";
    }
    return "unknown";
}

static const char *rat_str(uint32_t rat) {
    switch (rat) {
        case 1: return "2G";
        case 2: return "3G";
        case 3: return "LTE";
        case 4: return "5G";
        default: return "";
    }
}

// activation_state_t1: CommCenter reports ActivationState = true for 0 only.
static const char *activation_str(int reported) {
    switch (reported) {
        case 0:  return "unknown";
        case 1:  return "activated";
        case 2:  return "not_activated";
        case 3:  return "not_ready";
        default: return "error";
    }
}

static dispatch_queue_t gQueue = NULL;
static int gClient = 0;
static bool gAriReady = false;
static bool gNoAutoConnect = false;
static J418CellularConfig gCfg;

static struct {
    DataState state;
    bool service_active;
    bool radio_online;
    bool sim_ready;
    int sim_code;
    bool registered;
    bool roaming;
    uint16_t mcc;
    uint16_t mnc;
    uint32_t rat;
    int signal_bars;
    int signal_dbm;
    bool signal_valid;
    time_t last_signal_poll;
    char carrier[64];
    char active_apn[128];
    int active_cid;
    bool call_in_flight;
    bool datapath_bound;
    char ip4[64];
    char ip6_ll[64];
    char ip6[64];
    char ip6_router[64];
    uint32_t ip6_prefix_len;
    char dns1[64];
    char dns2[64];
    char dns6_1[64];
    char dns6_2[64];
    uint64_t slaac_gen;
    uint32_t mtu;
    char last_error[128];
    int retry_backoff_sec;
    time_t next_retry_at;
    time_t online_at;
    bool attach_sent;
    int modem_activation;   // raw activation_state + 1; 0 until the modem has reported it
    bool ticket_current;    // sent since the modem last reported not_ready
    int tickets_sent;
} gState;

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    vprintf(format, arguments);
    va_end(arguments);
    putchar('\n');
    fflush(stdout);
}

static void *field(AriObject *object, size_t offset) {
    return (void *)object->words[offset / 8];
}

static uint32_t *ari_u32(uint32_t v) {
    uint32_t *p = api.allocate(4);
    *p = v;
    return p;
}

static void ari_vec(AriObject *o, size_t off, const void *d, size_t n) {
    uint8_t *b = api.allocate(n ? n : 1);
    if (n) memcpy(b, d, n);
    o->words[off / 8] = (uint64_t)b;
    o->words[off / 8 + 1] = (uint64_t)(b + n);
    o->words[off / 8 + 2] = (uint64_t)(b + n);
}

static void json_escape(const char *in, char *out, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c >= 0x20 && c < 0x7f) {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static void format_status_json(char *buf, size_t cap) {
    J418IfStats st = {0};
    j418_if_get_stats(J418_CELLULAR_IFNAME, &st);
    char e_carrier[128], e_apn[256], e_cfg_apn[256], e_user[256], e_err[256];
    json_escape(gState.carrier, e_carrier, sizeof(e_carrier));
    json_escape(gState.active_apn, e_apn, sizeof(e_apn));
    json_escape(gCfg.apn, e_cfg_apn, sizeof(e_cfg_apn));
    json_escape(gCfg.username, e_user, sizeof(e_user));
    json_escape(gState.last_error, e_err, sizeof(e_err));

    snprintf(buf, cap,
        "{"
        "\"state\":\"%s\","
        "\"enabled\":%s,"
        "\"service_active\":%s,"
        "\"sim_ready\":%s,"
        "\"registered\":%s,"
        "\"roaming\":%s,"
        "\"allow_roaming\":%s,"
        "\"carrier\":\"%s\","
        "\"mcc\":%u,"
        "\"mnc\":%u,"
        "\"rat\":\"%s\","
        "\"signal_bars\":%d,"
        "\"signal_dbm\":%d,"
        "\"apn\":\"%s\","
        "\"configured_apn\":\"%s\","
        "\"username\":\"%s\","
        "\"auth_type\":%u,"
        "\"ip_family\":%u,"
        "\"interface\":\"%s\","
        "\"cid\":%d,"
        "\"ip4\":\"%s\","
        "\"ip6\":\"%s\","
        "\"dns1\":\"%s\","
        "\"dns2\":\"%s\","
        "\"mtu\":%u,"
        "\"rx_bytes\":%llu,"
        "\"tx_bytes\":%llu,"
        "\"rx_pkts\":%llu,"
        "\"tx_pkts\":%llu,"
        "\"modem_activation\":\"%s\","
        "\"last_error\":\"%s\""
        "}\n",
        state_str(gState.state),
        gCfg.enabled ? "true" : "false",
        gState.service_active ? "true" : "false",
        gState.sim_ready ? "true" : "false",
        gState.registered ? "true" : "false",
        gState.roaming ? "true" : "false",
        gCfg.allow_roaming ? "true" : "false",
        e_carrier,
        (unsigned)gState.mcc,
        (unsigned)gState.mnc,
        rat_str(gState.rat),
        gState.signal_valid ? gState.signal_bars : 0,
        gState.signal_valid ? gState.signal_dbm : 0,
        e_apn,
        e_cfg_apn,
        e_user,
        gCfg.auth_type,
        gCfg.ip_family,
        J418_CELLULAR_IFNAME,
        gState.active_cid,
        gState.ip4,
        gState.ip6,
        gState.dns1,
        gState.dns2,
        gState.mtu ? gState.mtu : 1400,
        (unsigned long long)st.rx_bytes,
        (unsigned long long)st.tx_bytes,
        (unsigned long long)st.rx_pkts,
        (unsigned long long)st.tx_pkts,
        activation_str(gState.modem_activation),
        e_err);
}

static void publish_state_snapshot(void) {
    char json[2048];
    format_status_json(json, sizeof(json));
    uint64_t bits = J418_NSTATE_VALID;
    if (gCfg.enabled && gState.service_active) bits |= J418_NSTATE_ON;
    if (gState.state == STATE_CONNECTED) bits |= J418_NSTATE_CONNECTED;
    else if (gState.state == STATE_CONNECTING || gState.state == STATE_SEARCHING || gState.state == STATE_REGISTERED)
        bits |= J418_NSTATE_CONNECTING;
    else if (gState.state == STATE_NO_SIM) bits |= J418_NSTATE_NO_SIM;
    else if (gState.state == STATE_ROAMING_BLOCKED) bits |= J418_NSTATE_ROAMING_BLK;
    j418_state_write_and_notify(json, bits);
}

static void resolve_carrier_and_apn(void) {
    const char *carrier = "";
    const char *auto_apn = "";
    for (size_t i = 0; i < COUNT(kCarriers); i++) {
        if (kCarriers[i].mcc == gState.mcc && kCarriers[i].mnc == gState.mnc) {
            carrier = kCarriers[i].carrier;
            auto_apn = kCarriers[i].apn;
            break;
        }
    }
    if (carrier[0]) {
        strlcpy(gState.carrier, carrier, sizeof(gState.carrier));
    } else if (gState.mcc) {
        snprintf(gState.carrier, sizeof(gState.carrier), "PLMN %u-%02u", gState.mcc, gState.mnc);
    } else {
        gState.carrier[0] = '\0';
    }

    if (gCfg.apn[0]) {
        strlcpy(gState.active_apn, gCfg.apn, sizeof(gState.active_apn));
    } else {
        strlcpy(gState.active_apn, auto_apn, sizeof(gState.active_apn));
    }
}

static bool should_connect(void) {
    return gAriReady && gCfg.enabled && gState.service_active && !gNoAutoConnect;
}

static void unblock_pdp_interface(unsigned idx) {
    if (!api.pdpGetInstance || !api.pdpBlockTraffic) return;
    void *inst = api.pdpGetInstance();
    if (!inst) {
        say("pdp      ApplePDPHelperInterface::getInstance() returned NULL");
        return;
    }
    int r1 = api.pdpBlockTraffic(inst, idx, false);
    int r2 = api.pdpActivateThrottle ? api.pdpActivateThrottle(inst, false) : -1;
    int r3 = api.pdpEnableThrottle ? api.pdpEnableThrottle(inst, false) : -1;
    if (api.pdpSetRatConfig) (void)api.pdpSetRatConfig(inst, 2); // LTE
    say("pdp      unblock pdp_ip%u: block(false)=%d actThrot=%d enThrot=%d", idx, r1, r2, r3);
}

static void send_ap_status(bool sleeping, bool screen_on) {
    if (!gAriReady || !api.apStatusReq) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.apStatusReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(screen_on ? 0 : 2);  // screen_status_t2: ON 0, DIM 1, OFF 2
    req->words[0x48 / 8] = (uint64_t)ari_u32(sleeping ? 0 : 1);   // sleep_status_t3: SLEEP 0, AWAKE 1
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        (void)b; (void)len;
        return 0;
    });
    say("power    IceApStatus(sleep=%d screen=%d) rc=%d", sleeping ? 1 : 0, screen_on ? 1 : 0, rc);
    api.apStatusReqDone(req);
    free(req);
}

static void send_activation_ticket(void) {
    if (!api.ticketReq || !api.ticketReqDone) return;
    int file = open(TICKET_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (file < 0) {
        say("activate no ticket at %s (%s); the modem stays unactivated", TICKET_PATH, strerror(errno));
        return;
    }
    // The message carries a 16-bit length followed by a fixed 2048-byte buffer.
    uint8_t *ticket = api.allocate(TICKET_MAX + 2);
    memset(ticket, 0, TICKET_MAX + 2);
    struct stat info;
    ssize_t n = fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_size > 0 && info.st_size <= TICKET_MAX
        ? read(file, ticket + 2, TICKET_MAX) : -1;
    close(file);
    uint16_t length = n > 0 ? (uint16_t)n : 0;
    memcpy(ticket, &length, sizeof(length));
    if (!length) say("activate the ticket file is empty, larger than %d bytes or unreadable", TICKET_MAX);

    AriObject *req = calloc(1, sizeof(*req));
    api.ticketReq(req);
    req->words[0x40 / 8] = (uint64_t)ticket;   // freed with the request
    if (length) {
        gState.ticket_current = true;
        gState.tickets_sent++;
        int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
            if (!api.ticketRsp || !api.ticketRspUnpack || !api.ticketRspDone) return 0;
            AriObject *rsp = calloc(1, sizeof(*rsp));
            api.ticketRsp(rsp, b, len);
            int u = api.ticketRspUnpack(rsp);
            uint32_t *st = u == 0 ? field(rsp, 0x40) : NULL;
            say("activate ticket rsp unpack=%d status=%d", u, st ? (int)*st : -1);
            api.ticketRspDone(rsp);
            free(rsp);
            return 0;
        });
        say("activate ticket sent (%u bytes) rc=%d", length, rc);
    }
    api.ticketReqDone(req);
    free(req);
}

// The indication also carries IMEI, ICCID and IMSI; log only the states.
static void observeActivation(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length || !api.secInd || !api.secIndUnpack || !api.secIndDone) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.secInd(m, bytes, length);
    int u = api.secIndUnpack(m);
    uint8_t *state = u == 0 ? field(m, 0x40) : NULL;
    uint32_t *reason = u == 0 ? field(m, 0xd0) : NULL;
    if (state) gState.modem_activation = *state + 1;
    say("activate modem state=%d (%s) reason=%d", state ? *state : -1,
        activation_str(gState.modem_activation), reason ? (int)*reason : -1);
    // The modem goes back to not_ready and re-evaluates when the SIM changes; bounded in case it refuses.
    if (state && *state == 2) gState.ticket_current = false;
    bool wants_ticket = state && *state == 1 && !gState.ticket_current && gState.tickets_sent < 4;
    api.secIndDone(m);
    free(m);
    if (wants_ticket) send_activation_ticket();
    publish_state_snapshot();
}

static void query_activation(void) {
    if (!api.secRegReq || !api.secRegReqDone) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.secRegReq(req);
    uint8_t *on = api.allocate(1);
    *on = 1;
    req->words[0x40 / 8] = (uint64_t)on;
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        (void)b; (void)len;
        return 0;
    });
    say("activate register sent rc=%d", rc);
    api.secRegReqDone(req);
    free(req);
}

static void send_cellular_switch(bool enabled) {
    if (!gAriReady || !api.cellSwitchReq) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.cellSwitchReq(req);
    uint32_t v = enabled ? 1 : 0;
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    req->words[0x48 / 8] = (uint64_t)ari_u32(v);
    req->words[0x50 / 8] = (uint64_t)ari_u32(v);
    req->words[0x58 / 8] = (uint64_t)ari_u32(v);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        (void)b; (void)len;
        return 0;
    });
    say("switch   IceCellularSwitch(%u) rc=%d", v, rc);
    api.cellSwitchReqDone(req);
    free(req);
}

static int dbm_to_bars(uint32_t rat, int dbm) {
    if (rat == 3 || rat == 4 || rat == 8) {
        // LTE / 5G NR RSRP thresholds (4-bar scale)
        if (dbm >= -90)  return 4;
        if (dbm >= -105) return 3;
        if (dbm >= -115) return 2;
        if (dbm >= -128) return 1;
        return 0;
    } else if (rat == 2) {
        // UMTS RSCP thresholds
        if (dbm >= -85)  return 4;
        if (dbm >= -95)  return 3;
        if (dbm >= -105) return 2;
        if (dbm >= -115) return 1;
        return 0;
    } else {
        // GSM RSSI thresholds
        if (dbm >= -75)  return 4;
        if (dbm >= -85)  return 3;
        if (dbm >= -95)  return 2;
        if (dbm >= -105) return 1;
        return 0;
    }
}

static void clear_signal_state(void) {
    gState.signal_bars = 0;
    gState.signal_dbm = 0;
    gState.signal_valid = false;
}

static void update_signal_measurement(uint32_t rat, int dbm, const char *src) {
    if (dbm >= 0 || dbm < -150) return;
    int bars = dbm_to_bars(rat ? rat : gState.rat, dbm);
    bool changed = (!gState.signal_valid || gState.signal_bars != bars || gState.signal_dbm != dbm);
    bool significant = (!gState.signal_valid || gState.signal_bars != bars || abs(gState.signal_dbm - dbm) >= 3);
    gState.signal_bars = bars;
    gState.signal_dbm = dbm;
    gState.signal_valid = true;
    if (significant) {
        say("signal   %s rat=%u dbm=%d bars=%d/4", src, rat ? rat : gState.rat, dbm, bars);
    }
    if (changed) {
        publish_state_snapshot();
    }
}

static void send_set_radio_signal_reporting(bool enable) {
    if (!gAriReady || !api.radioSigSetReq || !api.radioSigSetReqDone) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.radioSigSetReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    req->words[0x48 / 8] = (uint64_t)ari_u32(enable ? 1 : 0);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        (void)b; (void)len;
        return 0;
    });
    say("signal   SetRadioSignalReporting(%d) rc=%d", enable ? 1 : 0, rc);
    api.radioSigSetReqDone(req);
    free(req);
}

static void poll_radio_signal(void) {
    if (!gAriReady || !api.radioSigPollReq || !api.radioSigPollReqDone) return;
    gState.last_signal_poll = time(NULL);
    AriObject *req = calloc(1, sizeof(*req));
    api.radioSigPollReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    req->words[0x48 / 8] = (uint64_t)ari_u32(0);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        if (!b || !len || !api.radioSigPollRsp || !api.radioSigPollRspUnpack || !api.radioSigPollRspDone) return 0;
        AriObject *rsp = calloc(1, sizeof(*rsp));
        api.radioSigPollRsp(rsp, b, len);
        int u = api.radioSigPollRspUnpack(rsp);
        if (u == 0) {
            // IBINetLtecellInfoList at +0x58: byte[0]=count (<=32), entries at +4 stride 48,
            // entry[0..3]==0 is serving cell, byte[0x1e]=RSRP raw (dbm = raw - 141).
            const uint8_t *lte = field(rsp, 0x58);
            if (lte) {
                uint8_t count = lte[0];
                if (count > 32) count = 32;
                for (uint8_t i = 0; i < count; i++) {
                    const uint8_t *e = lte + 4 + (size_t)i * 48;
                    uint32_t cell_type = 0;
                    memcpy(&cell_type, e, 4);
                    if (cell_type == 0) {
                        uint8_t raw = e[0x1e];
                        if (raw > 0 && raw != 0x63 && raw <= 98) {
                            update_signal_measurement(3, (int)raw - 141, "poll-lte");
                            break;
                        }
                    }
                }
            }
        }
        api.radioSigPollRspDone(rsp);
        free(rsp);
        return 0;
    });
    if (rc != 0) say("signal   SingleShot poll send rc=%d", rc);
    api.radioSigPollReqDone(req);
    free(req);
}

static void observeRadioSignal(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length || !api.radioSigInd || !api.radioSigIndUnpack || !api.radioSigIndDone) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.radioSigInd(m, bytes, length);
    int u = api.radioSigIndUnpack(m);
    if (u == 0) {
        uint32_t *inst = field(m, 0x40);
        uint8_t  *sig  = field(m, 0x48);
        uint32_t *smax = field(m, 0x58);
        uint32_t *ratp = field(m, 0x68);
        if ((!inst || *inst == 0) && sig && ratp) {
            uint32_t rat = *ratp;
            uint8_t raw = *sig;
            bool valid = (rat == 8) ? (raw <= 0x7e) : (raw != 0x63);
            if (valid && smax && raw > *smax) valid = false;
            if (valid) {
                int dbm = 0;
                if (rat == 3 || rat == 8)      dbm = (int)raw - 141;
                else if (rat == 2)             dbm = (int)raw - 121;
                else if (rat == 1 || rat == 4 || rat == 5) dbm = (int)raw - 111;
                if (dbm < 0) update_signal_measurement(rat, dbm, "ind");
            }
        }
    }
    api.radioSigIndDone(m);
    free(m);
}

static void send_set_mode(uint32_t mval) {
    if (!gAriReady) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.modeSetReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(mval);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        int u = 0;
        int stval = 1;
        if (api.modeSetRsp && api.modeSetRspUnpack && api.modeSetRspDone) {
            AriObject *rsp = calloc(1, sizeof(*rsp));
            api.modeSetRsp(rsp, b, len);
            u = api.modeSetRspUnpack(rsp);
            uint32_t *st = u == 0 ? field(rsp, 0x40) : NULL;
            stval = st ? (int)*st : -1;
            api.modeSetRspDone(rsp);
            free(rsp);
        }
        say("mode     set(%u) rsp len=%u unpack=%d status=%d", mval, len, u, stval);
        if (u == 0 && len >= 12) {
            if (mval == 1) {
                gState.radio_online = true;
                gState.online_at = time(NULL);
            } else {
                gState.radio_online = false;
            }
        }
        return 0;
    });
    say("mode     set(%u) sent rc=%d", mval, rc);
    api.modeSetReqDone(req);
    free(req);
}

static void send_attach(void) {
    if (!gAriReady) return;
    gState.attach_sent = true;
    AriObject *req = calloc(1, sizeof(*req));
    api.attachReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    req->words[0x48 / 8] = (uint64_t)ari_u32(0);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        AriObject *rsp = calloc(1, sizeof(*rsp));
        api.attachRsp(rsp, b, len);
        int u = api.attachRspUnpack(rsp);
        uint32_t *t3 = u == 0 ? field(rsp, 0x48) : NULL;
        say("attach   rsp unpack=%d status=%d", u, t3 ? (int)*t3 : -1);
        api.attachRspDone(rsp);
        free(rsp);
        return 0;
    });
    say("attach   sent rc=%d", rc);
    api.attachReqDone(req);
    free(req);
}

static void sm_step(void);

static void teardown_data_interface(bool send_stop_call) {
    int cid = gState.active_cid;
    gState.slaac_gen++;
    gState.datapath_bound = false;
    gState.call_in_flight = false;
    gState.ip4[0] = '\0';
    gState.ip6_ll[0] = '\0';
    gState.ip6[0] = '\0';
    gState.ip6_router[0] = '\0';
    gState.ip6_prefix_len = 0;
    gState.dns1[0] = '\0';
    gState.dns2[0] = '\0';
    gState.dns6_1[0] = '\0';
    gState.dns6_2[0] = '\0';

    j418_sc_publish_disconnected();
    j418_if_configure_down(J418_CELLULAR_IFNAME);

    if (send_stop_call && cid >= 0 && gAriReady && api.callStopReq) {
        gState.active_cid = -1;
        AriObject *req = calloc(1, sizeof(*req));
        api.callStopReq(req);
        req->words[0x40 / 8] = (uint64_t)ari_u32(0);
        req->words[0x48 / 8] = (uint64_t)ari_u32((uint32_t)cid);
        int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
            (void)b; (void)len;
            say("call     StopDataCall(cid=%d) rsp", cid);
            return 0;
        });
        say("call     StopDataCall(cid=%d) rc=%d", cid, rc);
        api.callStopReqDone(req);
        free(req);
    } else {
        gState.active_cid = -1;
    }
}

static void schedule_retry(const char *reason) {
    if (reason && reason[0]) strlcpy(gState.last_error, reason, sizeof(gState.last_error));
    int backoff = gState.retry_backoff_sec ? gState.retry_backoff_sec * 2 : 2;
    if (backoff > 30) backoff = 30;
    gState.retry_backoff_sec = backoff;
    gState.next_retry_at = time(NULL) + backoff;
    say("sm       scheduling reconnect in %ds (%s)", backoff, gState.last_error);
}

static void start_ipv6_slaac(int cid) {
    if (!gState.ip6_ll[0]) return;
    uint64_t gen = ++gState.slaac_gen;
    char *ll_copy = strdup(gState.ip6_ll);
    if (!ll_copy) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        struct {
            char g6[64];
            char rtr6[64];
            char rdns1[64];
            char rdns2[64];
            uint32_t plen;
            uint32_t ra_mtu;
            bool ok;
        } res = {0};
        res.plen = 64;
        res.ok = j418_if_ipv6_slaac(J418_CELLULAR_IFNAME, ll_copy,
                                    res.g6, sizeof(res.g6),
                                    res.rtr6, sizeof(res.rtr6), &res.plen,
                                    res.rdns1, sizeof(res.rdns1),
                                    res.rdns2, sizeof(res.rdns2), &res.ra_mtu);
        free(ll_copy);

        dispatch_async(gQueue, ^{
            if (gState.slaac_gen != gen || !gState.datapath_bound ||
                gState.active_cid != cid || !should_connect()) {
                return;
            }
            if (!res.ok || !res.g6[0]) {
                say("ipv6     SLAAC did not receive Router Advertisement on %s", J418_CELLULAR_IFNAME);
                return;
            }
            if (!j418_if_configure_ipv6_global(J418_CELLULAR_IFNAME, res.g6, res.plen, res.rtr6)) {
                say("ipv6     failed to configure global %s/%u on %s", res.g6, res.plen, J418_CELLULAR_IFNAME);
                return;
            }
            strlcpy(gState.ip6, res.g6, sizeof(gState.ip6));
            strlcpy(gState.ip6_router, res.rtr6[0] ? res.rtr6 : "fe80::1", sizeof(gState.ip6_router));
            gState.ip6_prefix_len = res.plen ? res.plen : 64;
            if (res.rdns1[0] && !gState.dns6_1[0]) strlcpy(gState.dns6_1, res.rdns1, sizeof(gState.dns6_1));
            if (res.rdns2[0] && !gState.dns6_2[0] && strcmp(gState.dns6_1, res.rdns2) != 0)
                strlcpy(gState.dns6_2, res.rdns2, sizeof(gState.dns6_2));

            j418_sc_publish_connected(gState.ip4,
                                      gState.ip6, gState.ip6_prefix_len, gState.ip6_router,
                                      gState.dns1, gState.dns2,
                                      gState.dns6_1, gState.dns6_2,
                                      gState.mtu);
            say("ipv6     CONNECTED global=%s/%u router=%s dns6=%s,%s",
                gState.ip6, gState.ip6_prefix_len, gState.ip6_router,
                gState.dns6_1, gState.dns6_2);
            publish_state_snapshot();
        });
    });
}

static void bind_data_path(int cid) {
    if (!gAriReady || cid < 0) return;
    AriObject *req = calloc(1, sizeof(*req));
    api.dpSetupReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    req->words[0x48 / 8] = (uint64_t)ari_u32((uint32_t)cid);
    req->words[0x50 / 8] = (uint64_t)ari_u32(0); // pdp_ip0
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        AriObject *rsp = calloc(1, sizeof(*rsp));
        api.dpSetupRsp(rsp, b, len);
        int u = api.dpSetupRspUnpack(rsp);
        uint32_t *st = u == 0 ? field(rsp, 0x48) : NULL;
        int status = st ? (int)*st : -1;
        say("datapath rsp unpack=%d status=%d (cid=%d)", u, status, cid);
        api.dpSetupRspDone(rsp);
        free(rsp);

        if (u == 0 && status == 0 && should_connect() && gState.active_cid == cid) {
            gState.datapath_bound = true;
            gState.call_in_flight = false;
            gState.retry_backoff_sec = 0;
            gState.next_retry_at = 0;
            gState.last_error[0] = '\0';
            gState.mtu = 1400;

            // Critical step: unblock pdp_ip0 in AppleIPAppender before bringing interface UP!
            unblock_pdp_interface(0);
            j418_if_configure_up(J418_CELLULAR_IFNAME, gState.ip4, gState.ip6_ll, gState.mtu);
            j418_sc_publish_connected(gState.ip4,
                                      NULL, 0, NULL,
                                      gState.dns1, gState.dns2,
                                      gState.dns6_1, gState.dns6_2,
                                      gState.mtu);
            gState.state = STATE_CONNECTED;
            say("data     CONNECTED on %s ip4=%s ip6_ll=%s dns=%s,%s dns6=%s,%s carrier=%s apn=%s",
                J418_CELLULAR_IFNAME, gState.ip4, gState.ip6_ll, gState.dns1, gState.dns2,
                gState.dns6_1, gState.dns6_2, gState.carrier, gState.active_apn);
            publish_state_snapshot();
            poll_radio_signal();
            start_ipv6_slaac(cid);
        } else {
            gState.call_in_flight = false;
            if (should_connect()) {
                gState.state = STATE_ERROR;
                schedule_retry("datapath_setup_failed");
                publish_state_snapshot();
            }
        }
        return 0;
    });
    api.dpSetupReqDone(req);
    free(req);
    if (rc != 0) {
        gState.call_in_flight = false;
        gState.state = STATE_ERROR;
        schedule_retry("datapath_send_failed");
        publish_state_snapshot();
    }
}

static void start_data_call(void) {
    if (!gAriReady || gState.call_in_flight) return;
    resolve_carrier_and_apn();
    gState.call_in_flight = true;
    gState.state = STATE_CONNECTING;
    gState.last_error[0] = '\0';
    publish_state_snapshot();

    uint32_t ip_type = (gCfg.ip_family >= 1 && gCfg.ip_family <= 3) ? gCfg.ip_family : 3;
    AriObject *req = calloc(1, sizeof(*req));
    api.callStartReq(req);
    req->words[0x40 / 8] = (uint64_t)ari_u32(0);
    if (gState.active_apn[0]) ari_vec(req, 0x48, gState.active_apn, strlen(gState.active_apn));
    req->words[0x60 / 8] = (uint64_t)ari_u32(ip_type);
    req->words[0x68 / 8] = (uint64_t)ari_u32(1); // initial attach/request
    req->words[0x80 / 8] = (uint64_t)ari_u32(1);
    req->words[0xc0 / 8] = (uint64_t)ari_u32(1);
    req->words[0xd8 / 8] = (uint64_t)ari_u32(1);
    if (gCfg.username[0]) {
        ari_vec(req, 0xe8, gCfg.username, strlen(gCfg.username));
        if (gCfg.password[0]) ari_vec(req, 0x100, gCfg.password, strlen(gCfg.password));
        req->words[0x118 / 8] = (uint64_t)ari_u32(gCfg.auth_type ? gCfg.auth_type : 1);
    } else {
        req->words[0x118 / 8] = (uint64_t)ari_u32(0);
    }
    req->words[0x198 / 8] = (uint64_t)ari_u32(0);

    say("call     StartDataCall(apn='%s' ip_type=%u)", gState.active_apn, ip_type);
    int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
        AriObject *rsp = calloc(1, sizeof(*rsp));
        api.callStartRsp(rsp, b, len);
        int u = api.callStartRspUnpack(rsp);
        uint32_t *res = field(rsp, 0x48), *cid = field(rsp, 0x58), *cause = field(rsp, 0x60);
        int rval = res ? (int)*res : -1;
        int cval = cid ? (int)*cid : -1;
        int csval = cause ? (int)*cause : -1;
        say("call     StartDataCall rsp unpack=%d res=%d cid=%d cause=%d", u, rval, cval, csval);
        api.callStartRspDone(rsp);
        free(rsp);

        if (u == 0 && rval == 0 && cval >= 0 && should_connect()) {
            gState.active_cid = cval;
            // If ActivateStatusInd already arrived before StartDataCallRsp, bind now!
            if ((gState.ip4[0] || gState.ip6_ll[0]) && !gState.datapath_bound) {
                bind_data_path(gState.active_cid);
            }
        } else {
            gState.call_in_flight = false;
            if (should_connect()) {
                gState.state = STATE_ERROR;
                char msg[64];
                snprintf(msg, sizeof(msg), "call_failed_res_%d_cause_%d", rval, csval);
                schedule_retry(msg);
                publish_state_snapshot();
            }
        }
        return 0;
    });
    api.callStartReqDone(req);
    free(req);
    if (rc != 0) {
        gState.call_in_flight = false;
        gState.state = STATE_ERROR;
        schedule_retry("call_send_failed");
        publish_state_snapshot();
    }
}

static void sm_step(void) {
    if (!gAriReady) return;

    if (!should_connect()) {
        if (gState.active_cid >= 0 || gState.datapath_bound || gState.state == STATE_CONNECTED ||
            gState.state == STATE_CONNECTING || gState.state == STATE_SUSPENDED) {
            gState.state = STATE_DISCONNECTING;
            teardown_data_interface(true);
            send_cellular_switch(false);
        }
        if (gState.state != STATE_DISABLED) {
            gState.state = STATE_DISABLED;
            publish_state_snapshot();
        }
        return;
    }

    if (!gState.radio_online) {
        send_cellular_switch(true);
        send_ap_status(false, true);
        send_set_mode(1);
        gState.state = STATE_SEARCHING;
        publish_state_snapshot();
        return;
    }

    if (!gState.sim_ready) {
        gState.state = STATE_NO_SIM;
        publish_state_snapshot();
        return;
    }

    if (!gState.registered) {
        gState.state = STATE_SEARCHING;
        if (!gState.attach_sent && gState.online_at && (time(NULL) - gState.online_at >= 3)) {
            send_attach();
        }
        publish_state_snapshot();
        return;
    }

    if (gState.roaming && !gCfg.allow_roaming) {
        if (gState.active_cid >= 0 || gState.datapath_bound) {
            teardown_data_interface(true);
        }
        gState.state = STATE_ROAMING_BLOCKED;
        publish_state_snapshot();
        return;
    }

    if (gState.state == STATE_CONNECTED || gState.state == STATE_SUSPENDED || gState.call_in_flight) {
        return;
    }

    time_t now = time(NULL);
    if (gState.next_retry_at && now < gState.next_retry_at) {
        return;
    }

    gState.state = STATE_REGISTERED;
    start_data_call();
}

static void observeSIM(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.simDataInd(m, bytes, length);
    int u = api.simDataIndUnpack(m);
    uint32_t *inst = field(m, 0x40), *state = field(m, 0x48);
    if (u == 0 && inst && *inst == 0 && state) {
        gState.sim_code = (int)*state;
        bool was_ready = gState.sim_ready;
        gState.sim_ready = (*state == SIM_STATE_READY);
        say("sim      indication inst=0 state=%u (ready=%d)", *state, gState.sim_ready);
        if (gState.sim_ready && !was_ready) {
            sm_step();
        } else if (!gState.sim_ready && was_ready) {
            teardown_data_interface(false);
            gState.state = STATE_NO_SIM;
            publish_state_snapshot();
        }
    }
    api.simDataIndDone(m);
    free(m);
}

static void observeReg(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.regInd(m, bytes, length);
    int u = api.regIndUnpack(m);
    // Tags: cs status/cause/error, ps status/cause/error, mode, plmn+rat, band, roaming. "cause" is
    // the modem's own reason, "error" the network's reject cause (255: the network rejected nothing).
    uint32_t *inst = field(m, 0x40), *plmn = field(m, 0x80), *roaming = field(m, 0x90);
    if (u == 0 && (!inst || *inst == 0)) {
        int v[7];
        for (size_t i = 0; i < COUNT(v); i++) {
            uint32_t *p = field(m, 0x48 + i * 8);
            v[i] = p ? (int)*p : -1;
        }
        // LTE data needs the PS domain only; a data SIM is normally refused CS service.
        bool is_reg = (v[3] == REG_NORMAL_SERVICE);
        bool has_plmn = plmn && plmn[0] != 0xFFFFFFFFU;
        unsigned seen_mcc = has_plmn ? plmn[0] & 0xFFFFU : 0;
        unsigned seen_mnc = has_plmn ? plmn[0] >> 16 : 0;
        unsigned seen_rat = has_plmn ? plmn[2] : 0;
        if (is_reg && has_plmn) {
            gState.mcc = (uint16_t)seen_mcc;
            gState.mnc = (uint16_t)seen_mnc;
            gState.rat = seen_rat;
        } else if (!is_reg) {
            // A cell camped on without service belongs to some other operator.
            gState.mcc = gState.mnc = 0;
            gState.rat = 0;
        }
        gState.registered = is_reg;
        gState.roaming = is_reg && roaming && *roaming != 0;
        resolve_carrier_and_apn();
        say("reg      cs=%d/%d/%d ps=%d/%d/%d mode=%d plmn=%u-%02u rat=%u(%s) reg=%d roam=%d",
            v[0], v[1], v[2], v[3], v[4], v[5], v[6], seen_mcc, seen_mnc, seen_rat, rat_str(seen_rat),
            is_reg, gState.roaming);
        if (is_reg) {
            // If SIM indication wasn't seen before reg, registration implies SIM ready
            gState.sim_ready = true;
            poll_radio_signal();
        } else {
            clear_signal_state();
        }
        sm_step();
        publish_state_snapshot();
    }
    api.regIndDone(m);
    free(m);
}

static void observeAct(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.actInd(m, bytes, length);
    int u = api.actIndUnpack(m);
    uint32_t *t1 = field(m, 0x40), *t2 = field(m, 0x48), *t4 = field(m, 0x58);
    uint32_t *t5 = field(m, 0x60);
    uint8_t *t22 = field(m, 0x108);
    int cid = t2 ? (int)*t2 : -1;
    int act_flag = t4 ? (int)*t4 : -1;

    say("pdp_act  unpack=%d inst=%d cid=%d flag=%d", u, t1 ? (int)*t1 : -1, cid, act_flag);
    if (u == 0 && t5 && act_flag == 0 && t5[0] != 0) {
        // t5[0]=ip_family, t5[1]=IPv4 (network byte order), t5[2..5]=IPv6 link-local
        gState.ip4[0] = '\0';
        gState.ip6_ll[0] = '\0';
        gState.ip6[0] = '\0';
        gState.ip6_router[0] = '\0';
        gState.ip6_prefix_len = 0;
        if (t5[1] != 0) {
            struct in_addr a4;
            memcpy(&a4, &t5[1], 4);
            inet_ntop(AF_INET, &a4, gState.ip4, sizeof(gState.ip4));
        }
        if (t5[2] != 0 || t5[3] != 0 || t5[4] != 0 || t5[5] != 0) {
            struct in6_addr a6;
            memcpy(&a6, &t5[2], 16);
            if (inet_ntop(AF_INET6, &a6, gState.ip6_ll, sizeof(gState.ip6_ll))) {
                strlcpy(gState.ip6, gState.ip6_ll, sizeof(gState.ip6));
            }
        }
        // Parse PCO IPv4 (etype==1) and IPv6 (etype==2) DNS servers (count at 0x164, 20-byte records at 0x168)
        gState.dns1[0] = '\0';
        gState.dns2[0] = '\0';
        gState.dns6_1[0] = '\0';
        gState.dns6_2[0] = '\0';
        if (t22) {
            uint32_t dn = 0;
            memcpy(&dn, t22 + 0x164, 4);
            if (dn > 8) dn = 8;
            for (uint32_t i = 0; i < dn; i++) {
                const uint8_t *ent = t22 + 0x168 + i * 20;
                uint32_t etype = 0;
                memcpy(&etype, ent, 4);
                if (etype == 1) {
                    struct in_addr d4;
                    memcpy(&d4, ent + 4, 4);
                    char ds[64] = {0};
                    if (inet_ntop(AF_INET, &d4, ds, sizeof(ds))) {
                        if (!gState.dns1[0]) strlcpy(gState.dns1, ds, sizeof(gState.dns1));
                        else if (!gState.dns2[0] && strcmp(gState.dns1, ds) != 0)
                            strlcpy(gState.dns2, ds, sizeof(gState.dns2));
                    }
                } else if (etype == 2) {
                    struct in6_addr d6;
                    memcpy(&d6, ent + 4, 16);
                    char ds[INET6_ADDRSTRLEN] = {0};
                    if (inet_ntop(AF_INET6, &d6, ds, sizeof(ds))) {
                        if (!gState.dns6_1[0]) strlcpy(gState.dns6_1, ds, sizeof(gState.dns6_1));
                        else if (!gState.dns6_2[0] && strcmp(gState.dns6_1, ds) != 0)
                            strlcpy(gState.dns6_2, ds, sizeof(gState.dns6_2));
                    }
                }
            }
        }
        say("pdp_act  parsed cid=%d ip4=%s ip6_ll=%s dns=%s,%s dns6=%s,%s",
            cid, gState.ip4, gState.ip6_ll, gState.dns1, gState.dns2, gState.dns6_1, gState.dns6_2);

        if (cid >= 0 && should_connect()) {
            gState.active_cid = cid;
            if (!gState.datapath_bound) {
                bind_data_path(cid);
            } else {
                // Address refreshed on active call
                j418_if_configure_up(J418_CELLULAR_IFNAME, gState.ip4, gState.ip6_ll, gState.mtu ? gState.mtu : 1400);
                j418_sc_publish_connected(gState.ip4,
                                          NULL, 0, NULL,
                                          gState.dns1, gState.dns2,
                                          gState.dns6_1, gState.dns6_2,
                                          gState.mtu);
                publish_state_snapshot();
                start_ipv6_slaac(cid);
            }
        }
    } else if (u == 0 && act_flag != 0 && cid >= 0 && cid == gState.active_cid) {
        say("pdp_act  call cid=%d deactivated by modem (flag=%d)", cid, act_flag);
        teardown_data_interface(false);
        if (should_connect()) {
            gState.state = STATE_REGISTERED;
            schedule_retry("deactivated_by_network");
        } else {
            gState.state = STATE_DISABLED;
        }
        publish_state_snapshot();
    }
    api.actIndDone(m);
    free(m);
}

static void observeCallStopped(const unsigned char *bytes, unsigned length) {
    if (!bytes || !length || !api.callStopInd) return;
    AriObject *m = calloc(1, sizeof(*m));
    api.callStopInd(m, bytes, length);
    int u = api.callStopIndUnpack(m);
    uint32_t *cid = field(m, 0x48);
    uint64_t *cause = field(m, 0x50);
    int cval = cid ? (int)*cid : -1;
    say("call     DataCallStoppedInd unpack=%d cid=%d cause=%llu",
        u, cval, cause ? (unsigned long long)*cause : 0ULL);
    api.callStopIndDone(m);
    free(m);

    if (cval >= 0 && cval == gState.active_cid) {
        teardown_data_interface(false);
        if (should_connect()) {
            gState.state = STATE_REGISTERED;
            schedule_retry("data_call_stopped");
        } else {
            gState.state = STATE_DISABLED;
        }
        publish_state_snapshot();
    }
}

static void querySIM(void) {
    AriObject *request = calloc(1, sizeof(*request));
    api.simDataReq(request);
    request->words[0x40 / 8] = (uint64_t)ari_u32(0);
    int status = api.send(request, gClient, ^int(unsigned char *bytes, unsigned length) {
        AriObject *reply = calloc(1, sizeof(*reply));
        api.simDataRsp(reply, bytes, length);
        int unpacked = api.simDataRspUnpack(reply);
        uint32_t *t3 = field(reply, 0x48), *t4 = field(reply, 0x50);
        say("sim      query unpack=%d tag3=%d tag4=%d", unpacked, t3 ? (int)*t3 : -1, t4 ? (int)*t4 : -1);
        if (unpacked == 0 && t3) {
            gState.sim_code = (int)*t3;
            gState.sim_ready = (*t3 == SIM_STATE_READY);
        }
        api.simDataRspDone(reply);
        free(reply);
        sm_step();
        return 0;
    });
    say("sim      query sent status=%d", status);
    api.simDataReqDone(request);
    free(request);
}

static void queryMode(void) {
    AriObject *request = calloc(1, sizeof(*request));
    api.modeGetReq(request);
    int status = api.send(request, gClient, ^int(unsigned char *bytes, unsigned length) {
        AriObject *reply = calloc(1, sizeof(*reply));
        api.modeGetRsp(reply, bytes, length);
        int unpacked = api.modeGetRspUnpack(reply);
        uint32_t *mode = field(reply, 0x40);
        if (mode) {
            say("mode     query unpack=%d: %u %u %u %u %u %u", unpacked,
                mode[0], mode[1], mode[2], mode[3], mode[4], mode[5]);
            gState.radio_online = (mode[1] == 1 && mode[2] == 1);
            if (gState.radio_online && !gState.online_at) gState.online_at = time(NULL);
        }
        api.modeGetRspDone(reply);
        free(reply);
        querySIM();
        return 0;
    });
    say("mode     query sent status=%d", status);
    api.modeGetReqDone(request);
    free(request);
}

static void on_service_active_changed(bool active) {
    say("sc       Network pane service active changed -> %d", active);
    gState.service_active = active;
    if (!active) {
        teardown_data_interface(true);
        clear_signal_state();
        gState.state = STATE_DISABLED;
        publish_state_snapshot();
    } else {
        gState.next_retry_at = 0;
        gState.retry_backoff_sec = 0;
        send_set_radio_signal_reporting(true);
        sm_step();
        if (gState.registered) poll_radio_signal();
    }
}

static void on_system_will_sleep(void) {
    say("power    system will sleep");
    send_ap_status(true, false);
}

static void apply_enable_request(void) {
    say("ctl      enable (via IPC/ControlCenter)");
    gCfg.enabled = true;
    j418_config_save(&gCfg);
    if (!gState.service_active) {
        j418_sc_set_service_active(true);
        gState.service_active = true;
    }
    gState.next_retry_at = 0;
    gState.retry_backoff_sec = 0;
    send_cellular_switch(true);
    send_set_radio_signal_reporting(true);
    sm_step();
    if (gState.registered) poll_radio_signal();
    publish_state_snapshot();
}

static void apply_disable_request(void) {
    say("ctl      disable (via IPC/ControlCenter)");
    gCfg.enabled = false;
    j418_config_save(&gCfg);
    teardown_data_interface(true);
    send_cellular_switch(false);
    clear_signal_state();
    gState.state = STATE_DISABLED;
    publish_state_snapshot();
}

static void on_system_did_wake(void) {
    say("power    system did wake");
    send_ap_status(false, true);
    if (should_connect()) {
        if (gState.state == STATE_CONNECTED && gState.datapath_bound) {
            unblock_pdp_interface(0);
        } else {
            gState.next_retry_at = 0;
            gState.retry_backoff_sec = 0;
            sm_step();
        }
    }
}

static void ctl_reply(int fd, const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) (void)write(fd, buf, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1));
    close(fd);
}


static void handleCtlClient(int fd) {
    char line[512] = {0};
    ssize_t n = read(fd, line, sizeof(line) - 1);
    if (n <= 0) { close(fd); return; }
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';

    if (strcmp(line, "status") == 0) {
        char json[2048];
        format_status_json(json, sizeof(json));
        (void)write(fd, json, strlen(json));
        close(fd);
        return;
    }

    say("ctl      cmd: %s", line);

    if (strcmp(line, "enable") == 0) {
        apply_enable_request();
        ctl_reply(fd, "ok enabled\n");
    } else if (strcmp(line, "disable") == 0) {
        apply_disable_request();
        ctl_reply(fd, "ok disabled\n");
    } else if (strcmp(line, "toggle") == 0) {
        if (!gCfg.enabled) apply_enable_request();
        else apply_disable_request();
        ctl_reply(fd, "ok enabled=%d\n", gCfg.enabled ? 1 : 0);
    } else if (strcmp(line, "reconnect") == 0) {
        teardown_data_interface(true);
        gState.next_retry_at = 0;
        gState.retry_backoff_sec = 0;
        if (should_connect()) {
            gState.state = STATE_REGISTERED;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1200LL * NSEC_PER_MSEC), gQueue, ^{
                if (should_connect() && gState.state != STATE_CONNECTED && !gState.call_in_flight) {
                    sm_step();
                }
            });
        }
        publish_state_snapshot();
        ctl_reply(fd, "ok reconnecting\n");
    } else if (strncmp(line, "set-roaming ", 12) == 0) {
        bool new_roam = (atoi(line + 12) != 0);
        if (new_roam != gCfg.allow_roaming) {
            gCfg.allow_roaming = new_roam;
            j418_config_save(&gCfg);
            sm_step();
            publish_state_snapshot();
        }
        ctl_reply(fd, "ok allow_roaming=%d\n", gCfg.allow_roaming ? 1 : 0);
    } else if (strncmp(line, "set-apn ", 8) == 0) {
        // set-apn <apn|-> [ip_family] [username|-] [password|-] [auth_type]
        char apn[128] = "-", user[128] = "-", pass[128] = "-";
        unsigned ipf = gCfg.ip_family, auth = gCfg.auth_type;
        int got = sscanf(line + 8, "%127s %u %127s %127s %u", apn, &ipf, user, pass, &auth);

        J418CellularConfig nextCfg = gCfg;
        if (got >= 1) {
            if (strcmp(apn, "-") == 0) nextCfg.apn[0] = '\0';
            else strlcpy(nextCfg.apn, apn, sizeof(nextCfg.apn));
        }
        if (got >= 2 && ipf >= 1 && ipf <= 3) nextCfg.ip_family = ipf;
        if (got >= 3) {
            if (strcmp(user, "-") == 0) nextCfg.username[0] = '\0';
            else strlcpy(nextCfg.username, user, sizeof(nextCfg.username));
        }
        if (got >= 4) {
            if (strcmp(pass, "-") == 0) nextCfg.password[0] = '\0';
            else strlcpy(nextCfg.password, pass, sizeof(nextCfg.password));
        }
        if (got >= 5 && auth <= 2) nextCfg.auth_type = auth;

        bool changed = (strcmp(nextCfg.apn, gCfg.apn) != 0) ||
                       (nextCfg.ip_family != gCfg.ip_family) ||
                       (strcmp(nextCfg.username, gCfg.username) != 0) ||
                       (strcmp(nextCfg.password, gCfg.password) != 0) ||
                       (nextCfg.auth_type != gCfg.auth_type);

        if (changed) {
            gCfg = nextCfg;
            j418_config_save(&gCfg);
            resolve_carrier_and_apn();
            if (gState.state == STATE_CONNECTED || gState.state == STATE_CONNECTING || gState.state == STATE_SUSPENDED) {
                teardown_data_interface(true);
                gState.state = STATE_REGISTERED;
                gState.next_retry_at = 0;
                gState.retry_backoff_sec = 0;
                // Wait briefly for StopDataCall to settle before dialing with the new APN
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1200LL * NSEC_PER_MSEC), gQueue, ^{
                    if (should_connect() && gState.state != STATE_CONNECTED && !gState.call_in_flight) {
                        sm_step();
                    }
                });
            }
            publish_state_snapshot();
        }
        ctl_reply(fd, "ok apn='%s' ip_family=%u changed=%d\n", gState.active_apn, gCfg.ip_family, changed ? 1 : 0);
    } else if (strcmp(line, "mode") == 0) {
        AriObject *req = calloc(1, sizeof(*req));
        api.modeGetReq(req);
        int rc = api.send(req, gClient, ^int(unsigned char *b, unsigned len) {
            AriObject *rsp = calloc(1, sizeof(*rsp));
            api.modeGetRsp(rsp, b, len);
            int u = api.modeGetRspUnpack(rsp);
            uint32_t *w = u == 0 ? field(rsp, 0x40) : NULL;
            if (w) ctl_reply(fd, "mode %u %u %u %u %u %u\n", w[0], w[1], w[2], w[3], w[4], w[5]);
            else ctl_reply(fd, "mode unpack=%d\n", u);
            api.modeGetRspDone(rsp); free(rsp);
            return 0;
        });
        api.modeGetReqDone(req); free(req);
        if (rc != 0) ctl_reply(fd, "mode send_err=%d\n", rc);
    } else if (strncmp(line, "setmode ", 8) == 0) {
        uint32_t mval = (uint32_t)atoi(line + 8);
        send_set_mode(mval);
        ctl_reply(fd, "ok setmode %u\n", mval);
    } else if (strcmp(line, "attach") == 0) {
        send_attach();
        ctl_reply(fd, "ok attach\n");
    } else if (strcmp(line, "poll-signal") == 0) {
        poll_radio_signal();
        ctl_reply(fd, "ok poll-signal bars=%d dbm=%d\n",
                  gState.signal_valid ? gState.signal_bars : 0,
                  gState.signal_valid ? gState.signal_dbm : 0);
    } else {
        ctl_reply(fd, "unknown cmd (status | enable | disable | toggle | reconnect | set-apn APN [ipf] [user] [pass] [auth] | set-roaming 0|1)\n");
    }
}

static void startCtlSocket(dispatch_queue_t queue) {
    unlink(CTL_SOCK_PATH);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) { say("ctl      socket failed"); return; }
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, CTL_SOCK_PATH, sizeof(addr.sun_path));
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 8) != 0) {
        say("ctl      bind/listen failed");
        close(srv);
        return;
    }
    chmod(CTL_SOCK_PATH, 0666);
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)srv, 0, queue);
    dispatch_source_set_event_handler(src, ^{
        int cli = accept(srv, NULL, NULL);
        if (cli >= 0) handleCtlClient(cli);
    });
    dispatch_resume(src);
    say("ctl      listening on %s (mode 0666)", CTL_SOCK_PATH);
}

static void startWatchdogTimer(dispatch_queue_t queue) {
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 3LL * NSEC_PER_SEC),
                              5LL * NSEC_PER_SEC, 1LL * NSEC_PER_SEC);
    dispatch_source_set_event_handler(timer, ^{
        // Keep service_active synced even if a prefs notification was missed
        bool active = j418_sc_is_service_active();
        if (active != gState.service_active) {
            on_service_active_changed(active);
        } else {
            sm_step();
            if (should_connect() && gState.radio_online && gState.registered) {
                time_t now = time(NULL);
                if (!gState.signal_valid || now - gState.last_signal_poll >= 10) {
                    poll_radio_signal();
                }
            }
            publish_state_snapshot();
        }
    });
    dispatch_resume(timer);
}

static void startClient(dispatch_queue_t queue) {
    int status = api.registerClient("basebandd.data", &gClient, queue, 0xFFFFFFFF);
    say("ari      client registration %d, client %u", status, ((unsigned)gClient >> 8) & 0x7F);
    if (status != 0) return;

    static const unsigned indications[] = {
        IND_MODE_SET, IND_REG_INFO, IND_RADIO_SIGNAL, IND_SIM_DATA, IND_ACT_STATUS,
        IND_CALL_STOPPED, IND_PS_SUSPEND, IND_PS_RESUME, IND_SEC_ACTIVATION
    };
    for (size_t i = 0; i < COUNT(indications); i++) {
        unsigned gmid = indications[i];
        int res = api.registerIndication(gmid, gClient, ^int(unsigned char *bytes, unsigned length) {
            if (gmid == IND_SIM_DATA) observeSIM(bytes, length);
            else if (gmid == IND_REG_INFO) observeReg(bytes, length);
            else if (gmid == IND_RADIO_SIGNAL) observeRadioSignal(bytes, length);
            else if (gmid == IND_ACT_STATUS) observeAct(bytes, length);
            else if (gmid == IND_SEC_ACTIVATION) observeActivation(bytes, length);
            else if (gmid == IND_CALL_STOPPED) observeCallStopped(bytes, length);
            else if (gmid == IND_PS_SUSPEND) {
                say("ps       suspended");
                if (gState.state == STATE_CONNECTED) {
                    gState.state = STATE_SUSPENDED;
                    publish_state_snapshot();
                }
            } else if (gmid == IND_PS_RESUME) {
                say("ps       resumed");
                if (gState.state == STATE_SUSPENDED) {
                    gState.state = STATE_CONNECTED;
                    publish_state_snapshot();
                }
            } else {
                say("ari      indication 0x%08x, %u bytes", gmid, length);
            }
            return 0;
        });
        say("ari      regind 0x%08x -> %d", gmid, res);
    }

    gAriReady = true;
    query_activation();
    send_ap_status(false, true);
    send_cellular_switch(gCfg.enabled && gState.service_active);
    send_set_radio_signal_reporting(true);
    startWatchdogTimer(queue);
    queryMode();
}

static unsigned loadLibraries(void) {
    unsigned missing = 0;
    for (size_t i = 0; i < COUNT(kLibraries); i++) {
        if (!dlopen(kLibraries[i], RTLD_LAZY | RTLD_GLOBAL)) {
            say("library  %s: %s", kLibraries[i], dlerror());
        }
    }
    for (size_t i = 0; i < COUNT(kSymbols); i++) {
        void *address = dlsym(RTLD_DEFAULT, kSymbols[i].name);
        *(void **)kSymbols[i].slot = address;
        if (!address && !kSymbols[i].optional) {
            missing++;
            say("symbol   missing %s", kSymbols[i].name);
        }
    }
    say("symbols  %zu of %zu required found", COUNT(kSymbols) - missing, COUNT(kSymbols));
    return missing;
}

static unsigned serviceCount(const char *name) {
    io_iterator_t iterator = IO_OBJECT_NULL;
    unsigned count = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(name), &iterator) != KERN_SUCCESS) return 0;
    for (io_object_t object; (object = IOIteratorNext(iterator)); IOObjectRelease(object)) count++;
    IOObjectRelease(iterator);
    return count;
}

static unsigned missingFiles(const char *label, const char *dir, const char *const *names, size_t count) {
    unsigned missing = 0;
    if (!dir) { say("%-8s not given", label); return (unsigned)count; }
    for (size_t i = 0; i < count; i++) {
        char path[PATH_MAX];
        struct stat info;
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        bool present = stat(path, &info) == 0 && S_ISREG(info.st_mode);
        missing += !present;
        say("%-8s %s %s", label, present ? "has    " : "lacks  ", names[i]);
    }
    return missing;
}

static bool isRealNVM(const char *path) {
    char resolved[PATH_MAX];
    if (!realpath(path, resolved)) strlcpy(resolved, path, sizeof(resolved));
    return strncmp(resolved, REAL_NVM, strlen(REAL_NVM)) == 0 || strstr(resolved, "/Baseband Data") != NULL;
}

static unsigned check(const struct config *config) {
    unsigned problems = 0;
    bool named = strncmp(getprogname(), "basebandd", 16) == 0 || strncmp(getprogname(), "CommCenter", 16) == 0;
    say("process  %s%s", getprogname(), named ? "" : " (the ARI server will not listen under this name)");
    problems += !named;
    for (size_t i = 0; i < COUNT(kServices); i++) {
        unsigned count = serviceCount(kServices[i]);
        say("service  %-30s %u", kServices[i], count);
        problems += count == 0;
    }
    problems += loadLibraries();
    if (api.radio) {
        int radio = api.radio();
        Dl_info image = {0};
        dladdr((void *)api.radio, &image);
        say("radio    %d%s, answered by %s", radio, radio == 8 ? " (ICE19)" : " (expected 8)",
            image.dli_fname ? image.dli_fname : "?");
        problems += radio != 8;
    }
    problems += missingFiles("firmware", config->firmware, kFirmware, COUNT(kFirmware));
    if (config->firmware) {
        unsigned absent = missingFiles("firmware", config->firmware, kPSI, COUNT(kPSI));
        problems += absent == COUNT(kPSI);
    }
    problems += missingFiles("nvm", config->nvm, kNVM, COUNT(kNVM));
    if (config->nvm && isRealNVM(config->nvm)) {
        say("nvm      %s is the Baseband Data volume%s", config->nvm, config->realNVM ? "" : "; pass --real-nvm to allow it");
        problems += !config->realNVM;
    }
    if (config->systemRoot) {
        char path[PATH_MAX];
        struct stat info;
        snprintf(path, sizeof(path), "%s/System/Library/Caches/com.apple.factorydata", config->systemRoot);
        bool present = stat(path, &info) == 0 && S_ISDIR(info.st_mode);
        say("factory  %s under the system root", present ? "folder present" : "folder MISSING");
        problems += !present;
    }
    say("check    %u problem(s)", problems);
    return problems;
}

static void describe(const char *what, CFErrorRef error) {
    char text[512] = "no error object";
    if (error) {
        CFStringRef description = CFErrorCopyDescription(error);
        if (description) {
            CFStringGetCString(description, text, sizeof(text), kCFStringEncodingUTF8);
            CFRelease(description);
        }
    }
    say("%s: %s", what, text);
}

static bool boot(const struct config *config) {
    CFErrorRef error = NULL;
    CFTypeRef controller = api.controllerCreate(kCFAllocatorDefault);
    if (!controller) { say("boot     no baseband controller"); return false; }
    void *updater = api.updaterCreate();
    if (!updater) { say("boot     no firmware loader"); return false; }
    int mode = 1;
    CFNumberRef bootMode = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &mode);
    CFStringRef firmware = CFStringCreateWithFileSystemRepresentation(kCFAllocatorDefault, config->firmware);
    CFStringRef nvm = CFStringCreateWithFileSystemRepresentation(kCFAllocatorDefault, config->nvm);
    CFMutableDictionaryRef options = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(options, CFSTR("DisallowFusing"), kCFBooleanTrue);
    CFDictionarySetValue(options, CFSTR("BootMode"), bootMode);
    CFDictionarySetValue(options, CFSTR("DebugArgs"), CFSTR("-l 0xffffffff -v 0 -N"));
    CFDictionarySetValue(options, CFSTR("firmwareDataFolder"), firmware);
    CFDictionarySetValue(options, CFSTR("RemoteFSRoot"), nvm);
    if (config->systemRoot) {
        CFStringRef root = CFStringCreateWithFileSystemRepresentation(kCFAllocatorDefault, config->systemRoot);
        CFDictionarySetValue(options, CFSTR("SystemRoot"), root);
        CFRelease(root);
    }
    bool ok = api.updaterSetOptions(updater, options, &error);
    CFRelease(options); CFRelease(bootMode); CFRelease(firmware); CFRelease(nvm);
    if (!ok) { describe("boot     options refused", error); return false; }
    say("boot     powering the modem on");
    if (!api.powerOn(controller, true)) { say("boot     power-on failed"); return false; }
    CFDictionaryRef output = NULL;
    say("boot     loading firmware");
    if (!api.updaterExec(updater, CFSTR("performBootup"), &output, &error)) {
        describe("boot     firmware load failed", error);
        return false;
    }
    CFTypeRef flag = output ? CFDictionaryGetValue(output, CFSTR("done")) : NULL;
    bool done = flag && CFGetTypeID(flag) == CFBooleanGetTypeID() && CFBooleanGetValue(flag);
    say("boot     %s", done ? "done" : "the loader did not report done");
    return done;
}

static void setupSignals(dispatch_queue_t queue) {
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    int sigs[2] = {SIGTERM, SIGINT};
    for (int i = 0; i < 2; i++) {
        dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sigs[i], 0, queue);
        dispatch_source_set_event_handler(s, ^{
            say("signal   shutting down cleanly");
            teardown_data_interface(true);
            j418_sc_cleanup();
            gState.state = STATE_DISABLED;
            publish_state_snapshot();
            unlink(CTL_SOCK_PATH);
            _exit(0);
        });
        dispatch_resume(s);
    }
}

static int run(const struct config *config) {
    if (!config->powerOn) {
        say("run      refused: this powers the modem on; pass --power-on");
        return 2;
    }
    int lockfd = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (lockfd >= 0 && flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
        say("run      another basebandd instance is already running (lock %s busy)", LOCK_PATH);
        close(lockfd);
        return 1;
    }
    if (check(config) != 0) {
        say("run      refused: fix what check reported first");
        return 1;
    }

    memset(&gState, 0, sizeof(gState));
    gState.state = STATE_BOOTING;
    gState.active_cid = -1;
    gState.mtu = 1400;
    gNoAutoConnect = config->noAutoConnect;
    j418_config_load(&gCfg);

    gQueue = dispatch_queue_create("com.macosonipad.basebandd", DISPATCH_QUEUE_SERIAL);
    setupSignals(gQueue);

    bool initialActive = true;
    j418_sc_init(gQueue, on_service_active_changed, &initialActive);
    gState.service_active = initialActive;
    j418_sc_publish_disconnected();
    j418_notify_init(gQueue, apply_enable_request, apply_disable_request);
    j418_power_init(gQueue, on_system_will_sleep, on_system_did_wake);
    publish_state_snapshot();
    startCtlSocket(gQueue);

    if (!boot(config)) {
        gState.state = STATE_ERROR;
        strlcpy(gState.last_error, "modem_boot_failed", sizeof(gState.last_error));
        publish_state_snapshot();
        return 1;
    }

    int status = api.serverInit(ARI_DEVICE, ^{ startClient(gQueue); }, gQueue, 1);
    say("ari      server start %d on %s, service %s", status, ARI_DEVICE, ARI_SERVICE);
    if (status != 0) return 1;
    dispatch_main();
}

static void searchPaths(const char *dir, char *libraries, char *frameworks, size_t capacity) {
    DIR *handle = opendir(dir);
    if (!handle) return;
    bool listed = false;
    for (struct dirent *entry; (entry = readdir(handle));) {
        if (entry->d_name[0] == '.') continue;
        char path[PATH_MAX];
        struct stat info;
        snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
        if (lstat(path, &info) != 0) continue;
        if (S_ISDIR(info.st_mode)) {
            searchPaths(path, libraries, frameworks, capacity);
        } else if (S_ISREG(info.st_mode) && !listed) {
            listed = true;
            size_t length = strlen(dir);
            const char *slash = strrchr(dir, '/');
            bool framework = slash && length > 10 && strcmp(dir + length - 10, ".framework") == 0;
            char *list = framework ? frameworks : libraries;
            size_t take = framework ? (size_t)(slash - dir) : length;
            if (strlen(list) + take + 2 >= capacity) continue;
            if (list[0]) strlcat(list, ":", capacity);
            strncat(list, dir, take);
        }
    }
    closedir(handle);
}

int main(int argc, char **argv) {
    struct config config = {0};
    const char *command = argc > 1 ? argv[1] : "";
    for (int i = 2; i < argc; i++) {
        const char *value = i + 1 < argc ? argv[i + 1] : NULL;
        if (strcmp(argv[i], "--power-on") == 0) config.powerOn = true;
        else if (strcmp(argv[i], "--real-nvm") == 0) config.realNVM = true;
        else if (strcmp(argv[i], "--no-autoconnect") == 0) config.noAutoConnect = true;
        else if (strcmp(argv[i], "--libs") == 0 && value) config.libs = argv[++i];
        else if (strcmp(argv[i], "--firmware") == 0 && value) config.firmware = argv[++i];
        else if (strcmp(argv[i], "--nvm") == 0 && value) config.nvm = argv[++i];
        else if (strcmp(argv[i], "--system-root") == 0 && value) config.systemRoot = argv[++i];
        else command = "";
    }
    bool isCheck = strcmp(command, "check") == 0, isRun = strcmp(command, "run") == 0;
    if (!isCheck && !isRun) {
        fprintf(stderr, "usage: basebandd check|run [--libs DIR] [--firmware DIR] [--nvm DIR] [--system-root DIR]\n"
                        "                       [--power-on] [--real-nvm] [--no-autoconnect]\n");
        return 2;
    }
    if (config.libs && !getenv("J418_BASEBANDD_SEARCH")) {
        static char libraries[16384], frameworks[16384];
        searchPaths(config.libs, libraries, frameworks, sizeof(libraries));
        setenv("DYLD_LIBRARY_PATH", libraries, 1);
        setenv("DYLD_FRAMEWORK_PATH", frameworks, 1);
        setenv("J418_BASEBANDD_SEARCH", "1", 1);
        execv(argv[0], argv);
        perror("execv");
        return 1;
    }
    return isCheck ? (check(&config) != 0) : run(&config);
}
