import Foundation
import Darwin

func L(_ key: String) -> String {
    NSLocalizedString(key, comment: "")
}

struct CellularStatus: Codable, Equatable {
    var state: String = "booting"
    var enabled: Bool = false
    var service_active: Bool = true
    var sim_ready: Bool = false
    var registered: Bool = false
    var roaming: Bool = false
    var allow_roaming: Bool = false
    var carrier: String = ""
    var mcc: UInt32 = 0
    var mnc: UInt32 = 0
    var rat: String = ""
    var signal_bars: Int = 0
    var signal_dbm: Int = 0
    var apn: String = ""
    var configured_apn: String = ""
    var username: String = ""
    var auth_type: UInt32 = 0
    var ip_family: UInt32 = 3
    var interface: String = "pdp_ip0"
    var cid: Int = -1
    var ip4: String = ""
    var ip6: String = ""
    var dns1: String = ""
    var dns2: String = ""
    var mtu: UInt32 = 1400
    var rx_bytes: UInt64 = 0
    var tx_bytes: UInt64 = 0
    var rx_pkts: UInt64 = 0
    var tx_pkts: UInt64 = 0
    var last_error: String = ""

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state          = try c.decodeIfPresent(String.self, forKey: .state) ?? "booting"
        enabled        = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        service_active = try c.decodeIfPresent(Bool.self, forKey: .service_active) ?? true
        sim_ready      = try c.decodeIfPresent(Bool.self, forKey: .sim_ready) ?? false
        registered     = try c.decodeIfPresent(Bool.self, forKey: .registered) ?? false
        roaming        = try c.decodeIfPresent(Bool.self, forKey: .roaming) ?? false
        allow_roaming  = try c.decodeIfPresent(Bool.self, forKey: .allow_roaming) ?? false
        carrier        = try c.decodeIfPresent(String.self, forKey: .carrier) ?? ""
        mcc            = try c.decodeIfPresent(UInt32.self, forKey: .mcc) ?? 0
        mnc            = try c.decodeIfPresent(UInt32.self, forKey: .mnc) ?? 0
        rat            = try c.decodeIfPresent(String.self, forKey: .rat) ?? ""
        signal_bars    = try c.decodeIfPresent(Int.self, forKey: .signal_bars) ?? 0
        signal_dbm     = try c.decodeIfPresent(Int.self, forKey: .signal_dbm) ?? 0
        apn            = try c.decodeIfPresent(String.self, forKey: .apn) ?? ""
        configured_apn = try c.decodeIfPresent(String.self, forKey: .configured_apn) ?? ""
        username       = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        auth_type      = try c.decodeIfPresent(UInt32.self, forKey: .auth_type) ?? 0
        ip_family      = try c.decodeIfPresent(UInt32.self, forKey: .ip_family) ?? 3
        interface      = try c.decodeIfPresent(String.self, forKey: .interface) ?? "pdp_ip0"
        cid            = try c.decodeIfPresent(Int.self, forKey: .cid) ?? -1
        ip4            = try c.decodeIfPresent(String.self, forKey: .ip4) ?? ""
        ip6            = try c.decodeIfPresent(String.self, forKey: .ip6) ?? ""
        dns1           = try c.decodeIfPresent(String.self, forKey: .dns1) ?? ""
        dns2           = try c.decodeIfPresent(String.self, forKey: .dns2) ?? ""
        mtu            = try c.decodeIfPresent(UInt32.self, forKey: .mtu) ?? 1400
        rx_bytes       = try c.decodeIfPresent(UInt64.self, forKey: .rx_bytes) ?? 0
        tx_bytes       = try c.decodeIfPresent(UInt64.self, forKey: .tx_bytes) ?? 0
        rx_pkts        = try c.decodeIfPresent(UInt64.self, forKey: .rx_pkts) ?? 0
        tx_pkts        = try c.decodeIfPresent(UInt64.self, forKey: .tx_pkts) ?? 0
        last_error     = try c.decodeIfPresent(String.self, forKey: .last_error) ?? ""
    }

    var isOn: Bool { enabled && service_active }
    var isConnected: Bool { isOn && state == "connected" }
    var hasSignalMeasurement: Bool { isOn && registered && signal_dbm < 0 }
    var clampedSignalBars: Int { max(0, min(4, signal_bars)) }

    var signalQualityLabel: String {
        switch clampedSignalBars {
        case 4:  return L("Excellent")
        case 3:  return L("Good")
        case 2:  return L("Fair")
        default: return L("Weak")
        }
    }

    var signalDetailText: String? {
        guard hasSignalMeasurement else { return nil }
        return "\(signalQualityLabel) (\(signal_dbm) dBm)"
    }

    var localizedCarrier: String {
        guard !carrier.isEmpty else { return L("Cellular") }
        let translated = L(carrier)
        return translated.isEmpty ? carrier : translated
    }

    var stateLabel: String {
        if !enabled { return L("Off") }
        if !service_active { return L("Service Inactive") }
        switch state {
        case "connected":       return L("Connected")
        case "connecting":      return L("Connecting…")
        case "searching":       return L("Searching…")
        case "registered":      return L("Connecting…")
        case "suspended":       return L("Suspended")
        case "no_sim":          return L("No SIM")
        case "roaming_blocked": return L("Roaming Blocked")
        case "booting":         return L("Starting…")
        case "error":           return L("Connection Error")
        default:                return L("Not Connected")
        }
    }

    var symbolName: String {
        if !isOn { return "antenna.radiowaves.left.and.right.slash" }
        switch state {
        case "no_sim", "error": return "exclamationmark.triangle"
        default: return "antenna.radiowaves.left.and.right"
        }
    }
}

enum CellularIPC {
    static let socketPath = "/var/run/j418_basebandd.sock"
    static let statePath  = "/var/run/j418_cellular_state.json"
    static let notifyName = "com.macosonipad.cellular.changed"
    static let controlKind = "com.macosonipad.CellularControl.Toggle"

    @discardableResult
    static func sendCommand(_ command: String) -> String? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count <= maxLen else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                for i in 0..<bytes.count { dst[i] = bytes[i] }
            }
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else { return nil }

        let payload = command + "\n"
        _ = payload.withCString { cstr in
            write(fd, cstr, strlen(cstr))
        }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            data.append(buf, count: n)
        }
        return String(data: data, encoding: .utf8)
    }

    static func fetchStatus() -> CellularStatus {
        if let raw = sendCommand("status"),
           let data = raw.data(using: .utf8),
           let st = try? JSONDecoder().decode(CellularStatus.self, from: data) {
            return st
        }
        if let data = try? Data(contentsOf: URL(fileURLWithPath: statePath)),
           let st = try? JSONDecoder().decode(CellularStatus.self, from: data) {
            return st
        }
        return CellularStatus()
    }

    static func formatBytes(_ b: UInt64) -> String {
        let f = ByteCountFormatter()
        f.allowedUnits = [.useKB, .useMB, .useGB]
        f.countStyle = .file
        return f.string(fromByteCount: Int64(min(b, UInt64(Int64.max))))
    }
}
