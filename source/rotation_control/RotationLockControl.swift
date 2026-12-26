import AppIntents
import Foundation
import SwiftUI
import WidgetKit
import notify

private let kControlKind      = "com.macosonipad.rotationlock.toggle"
private let kNotifyRotLock    = "com.macosonipad.rotation_lock"
private let kNotifyRotLockOn  = "com.macosonipad.rotation_lock.on"
private let kNotifyRotLockOff = "com.macosonipad.rotation_lock.off"
private let kLockFilePath     = "/var/db/.macosonipad_rotation_lock"

private func readRotationLocked() -> Bool {
    var tok: Int32 = -1
    if notify_register_check(kNotifyRotLock, &tok) == NOTIFY_STATUS_OK {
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
    return FileManager.default.fileExists(atPath: kLockFilePath)
}

private func writeRotationLocked(_ locked: Bool) {
    // Distinct notification names work cross-UID (sandboxed user widget -> root ipad_rotated).
    notify_post(locked ? kNotifyRotLockOn : kNotifyRotLockOff)
}

@available(macOS 26.0, *)
struct SetRotationLockIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Rotation Lock"
    static var description = IntentDescription("Lock or unlock automatic screen rotation.")

    @Parameter(title: "Locked")
    var value: Bool

    init() {
        self.value = false
    }

    init(value: Bool) {
        self.value = value
    }

    func perform() async throws -> some IntentResult {
        writeRotationLocked(value)
        try? await Task.sleep(nanoseconds: 50_000_000)
        ControlCenter.shared.reloadControls(ofKind: kControlKind)
        return .result()
    }
}

@available(macOS 26.0, *)
struct RotationLockProvider: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        readRotationLocked()
    }
}

@available(macOS 26.0, *)
struct RotationLockControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: kControlKind, provider: RotationLockProvider()) { isLocked in
            ControlWidgetToggle(
                "Rotation Lock",
                isOn: isLocked,
                action: SetRotationLockIntent()
            ) { locked in
                Label(
                    locked ? "On" : "Off",
                    systemImage: locked ? "lock.rotation" : "lock.open.rotation"
                )
            }
            .tint(Color(red: 1.0, green: 0.378, blue: 0.3914))
        }
        .displayName("Rotation Lock")
        .description("Toggle automatic screen rotation lock.")
    }
}

@available(macOS 26.0, *)
@main
struct RotationLockControlBundle: WidgetBundle {
    var body: some Widget {
        RotationLockControl()
    }
}
