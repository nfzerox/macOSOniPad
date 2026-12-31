#ifndef J418_SC_H
#define J418_SC_H

#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdint.h>

#define J418_CELLULAR_SERVICE_ID   "J418-CELLULAR-PDP0-SERVICE-0001"
#define J418_CELLULAR_IFNAME       "pdp_ip0"
#define J418_CELLULAR_PREFS_PATH   "/Library/Preferences/com.macosonipad.cellular.plist"
#define J418_CELLULAR_STATE_PATH   "/var/run/j418_cellular_state.json"
#define J418_CELLULAR_NOTIFY_NAME  "com.macosonipad.cellular.changed"
#define J418_CELLULAR_NOTIFY_STATE "com.macosonipad.cellular.state"
#define J418_CELLULAR_NOTIFY_ON    "com.macosonipad.cellular.on"
#define J418_CELLULAR_NOTIFY_OFF   "com.macosonipad.cellular.off"

// Bitmask published to J418_CELLULAR_NOTIFY_STATE for Control Center widget
#define J418_NSTATE_ON             (1ULL << 0)
#define J418_NSTATE_VALID          (1ULL << 1)
#define J418_NSTATE_CONNECTED      (1ULL << 2)
#define J418_NSTATE_CONNECTING     (1ULL << 3)
#define J418_NSTATE_NO_SIM         (1ULL << 4)
#define J418_NSTATE_ROAMING_BLK    (1ULL << 5)

typedef struct {
    bool enabled;
    bool allow_roaming;
    bool auto_connect;
    uint32_t ip_family;    // 1=IPv4, 2=IPv6, 3=IPv4v6
    uint32_t auth_type;    // 0=none, 1=PAP, 2=CHAP
    char apn[128];         // empty = auto from PLMN
    char username[128];
    char password[128];
} J418CellularConfig;

typedef struct {
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_pkts;
    uint64_t tx_pkts;
} J418IfStats;

typedef void (*J418ServiceActiveCallback)(bool active);
typedef void (*J418PowerCallback)(void);

// Persistent cellular preferences (/Library/Preferences/com.macosonipad.cellular.plist)
void j418_config_load(J418CellularConfig *cfg);
bool j418_config_save(const J418CellularConfig *cfg);

// SystemConfiguration (SCPreferences + SCDynamicStore) integration for macOS Network pane
bool j418_sc_init(dispatch_queue_t queue, J418ServiceActiveCallback on_active_changed, bool *out_initial_active);
bool j418_sc_is_service_active(void);
void j418_sc_set_service_active(bool active);
void j418_sc_publish_connected(const char *ip4,
                               const char *ip6_global, uint32_t ip6_prefix_len, const char *ip6_router,
                               const char *dns1, const char *dns2,
                               const char *dns6_1, const char *dns6_2,
                               uint32_t mtu);
void j418_sc_publish_disconnected(void);
void j418_sc_cleanup(void);

// BSD interface configuration & counters for pdp_ip0
bool j418_if_configure_up(const char *ifname, const char *ip4, const char *ip6_ll, uint32_t mtu);
bool j418_if_ipv6_slaac(const char *ifname, const char *ip6_ll,
                        char *out_global_ip6, size_t global_cap,
                        char *out_router_ip6, size_t router_cap,
                        uint32_t *out_prefix_len,
                        char *out_dns6_1, size_t dns1_cap,
                        char *out_dns6_2, size_t dns2_cap,
                        uint32_t *out_mtu);
bool j418_if_configure_ipv6_global(const char *ifname, const char *ip6_global,
                                   uint32_t prefix_len, const char *router_ip6);
bool j418_if_configure_down(const char *ifname);
bool j418_if_get_stats(const char *ifname, J418IfStats *out);

// Sleep / wake notification via IORegisterForSystemPower
void j418_power_init(dispatch_queue_t queue, J418PowerCallback on_will_sleep, J418PowerCallback on_did_wake);

// Atomic state JSON writer + Darwin notification & cross-UID widget IPC
void j418_notify_init(dispatch_queue_t queue, J418PowerCallback on_enable, J418PowerCallback on_disable);
void j418_state_write_and_notify(const char *json_str, uint64_t state_bits);

#endif
