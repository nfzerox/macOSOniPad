import AppIntents
import Foundation
import SwiftUI
import WidgetKit
import notify

private let kControlKind        = "com.macosonipad.flashlight.toggle"
private let kNotifyFlashlight   = "com.macosonipad.flashlight"
private let kNotifyFlashlightOn = "com.macosonipad.flashlight.on"
private let kNotifyFlashlightOff = "com.macosonipad.flashlight.off"

private func readFlashlightOn() -> Bool {
    var tok: Int32 = -1
    if notify_register_check(kNotifyFlashlight, &tok) == NOTIFY_STATUS_OK {
        var state: UInt64 = 0
        let ok = notify_get_state(tok, &state) == NOTIFY_STATUS_OK
        notify_cancel(tok)
        if ok && (state & 2) != 0 {
            return (state & 1) != 0
        }
        if ok && (state & 1) != 0 {
            return true
        }
    }
    return false
}

private func writeFlashlightOn(_ on: Bool) {
    // Distinct notification names work cross-UID (sandboxed user widget -> root cameracaptured).
    notify_post(on ? kNotifyFlashlightOn : kNotifyFlashlightOff)
}

@available(macOS 26.0, *)
struct SetFlashlightIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Flashlight"
    static var description = IntentDescription("Turn the rear flashlight on or off.")

    @Parameter(title: "On")
    var value: Bool

    init() {
        self.value = false
    }

    init(value: Bool) {
        self.value = value
    }

    func perform() async throws -> some IntentResult {
        writeFlashlightOn(value)
        // Allow cameracaptured (H10ISP) to power the LED and publish updated notify state.
        let deadline = Date().addingTimeInterval(0.6)
        while Date() < deadline {
            if readFlashlightOn() == value { break }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        ControlCenter.shared.reloadControls(ofKind: kControlKind)
        return .result()
    }
}

@available(macOS 26.0, *)
struct FlashlightProvider: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        readFlashlightOn()
    }
}

@available(macOS 26.0, *)
struct FlashlightControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: kControlKind, provider: FlashlightProvider()) { isOn in
            ControlWidgetToggle(
                "Flashlight",
                isOn: isOn,
                action: SetFlashlightIntent()
            ) { on in
                Label(
                    on ? "On" : "Off",
                    systemImage: on ? "flashlight.on.fill" : "flashlight.off.fill"
                )
            }
            .tint(.blue)
        }
        .displayName("Flashlight")
        .description("Toggle the rear LED flashlight.")
    }
}

@available(macOS 26.0, *)
@main
struct FlashlightControlBundle: WidgetBundle {
    var body: some Widget {
        FlashlightControl()
    }
}
