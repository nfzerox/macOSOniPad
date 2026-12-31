import AppIntents
import Foundation
import SwiftUI
import WidgetKit
import notify

private let kControlKind = "com.macosonipad.CellularControl.Toggle"
private let kNotifyState = "com.macosonipad.cellular.state"
private let kNotifyOn    = "com.macosonipad.cellular.on"
private let kNotifyOff   = "com.macosonipad.cellular.off"

private let kBitOn         : UInt64 = 1 << 0
private let kBitValid      : UInt64 = 1 << 1
private let kBitConnected  : UInt64 = 1 << 2
private let kBitConnecting : UInt64 = 1 << 3
private let kBitNoSim      : UInt64 = 1 << 4
private let kBitRoamingBlk : UInt64 = 1 << 5

struct CellularWidgetState: Equatable {
    var isOn: Bool
    var statusKey: String
}

private func readCellularState() -> CellularWidgetState {
    var tok: Int32 = -1
    if notify_register_check(kNotifyState, &tok) == NOTIFY_STATUS_OK {
        var bits: UInt64 = 0
        let ok = notify_get_state(tok, &bits) == NOTIFY_STATUS_OK
        notify_cancel(tok)
        if ok && (bits & kBitValid) != 0 {
            let isOn = (bits & kBitOn) != 0
            if !isOn {
                return CellularWidgetState(isOn: false, statusKey: "Off")
            }
            if (bits & kBitConnected) != 0 {
                return CellularWidgetState(isOn: true, statusKey: "Connected")
            }
            if (bits & kBitNoSim) != 0 {
                return CellularWidgetState(isOn: true, statusKey: "No SIM")
            }
            if (bits & kBitRoamingBlk) != 0 {
                return CellularWidgetState(isOn: true, statusKey: "Roaming Blocked")
            }
            if (bits & kBitConnecting) != 0 {
                return CellularWidgetState(isOn: true, statusKey: "Connecting…")
            }
            return CellularWidgetState(isOn: true, statusKey: "On")
        }
    }
    return CellularWidgetState(isOn: false, statusKey: "Off")
}

private func writeCellularOn(_ on: Bool) {
    // Cross-UID Darwin notification works inside strict macOS App Sandbox -> root basebandd.
    notify_post(on ? kNotifyOn : kNotifyOff)
}

@available(macOS 26.0, *)
struct SetCellularDataIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Cellular Data"
    static var description = IntentDescription("Turn cellular data on or off.")

    @Parameter(title: "On")
    var value: Bool

    init() {
        self.value = true
    }

    init(value: Bool) {
        self.value = value
    }

    func perform() async throws -> some IntentResult {
        writeCellularOn(value)
        let deadline = Date().addingTimeInterval(3.0)
        while Date() < deadline {
            let st = readCellularState()
            if st.isOn == value { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        notify_post("com.macosonipad.cellular.changed")
        ControlCenter.shared.reloadControls(ofKind: kControlKind)
        return .result()
    }
}

@available(macOS 26.0, *)
struct CellularToggleProvider: ControlValueProvider {
    var previewValue: CellularWidgetState {
        CellularWidgetState(isOn: true, statusKey: "Connected")
    }

    func currentValue() async throws -> CellularWidgetState {
        readCellularState()
    }
}

@available(macOS 26.0, *)
struct CellularDataControlWidget: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(
            kind: kControlKind,
            provider: CellularToggleProvider()
        ) { state in
            ControlWidgetToggle(
                LocalizedStringKey("Cellular Data"),
                isOn: state.isOn,
                action: SetCellularDataIntent()
            ) { isOn in
                Label(
                    LocalizedStringKey(isOn ? state.statusKey : "Off"),
                    systemImage: isOn
                        ? "antenna.radiowaves.left.and.right"
                        : "antenna.radiowaves.left.and.right.slash"
                )
            }
            .tint(.green)
        }
        .displayName(LocalizedStringResource("Cellular Data"))
        .description(LocalizedStringResource("Turn cellular data on or off."))
    }
}

@available(macOS 26.0, *)
@main
struct CellularControlWidgetBundle: WidgetBundle {
    var body: some Widget {
        CellularDataControlWidget()
    }
}
