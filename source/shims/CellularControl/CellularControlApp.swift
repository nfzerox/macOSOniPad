import AppKit
import Combine
import SwiftUI
import WidgetKit

final class CellularStore: ObservableObject {
    @Published var status = CellularStatus()
    @Published var settingsReloadNonce: Int = 0
    let menuBarIcon = CellularMenuBarIconAnimator(initialMode: .off)
    private var timer: Timer?
    private let ipcQueue = DispatchQueue(label: "com.macosonipad.cellular.ipc", qos: .userInitiated)
    private var pendingTarget: (enabled: Bool, until: Date)?
    private var lastReloadedControl: (isOn: Bool, state: String)?
    private var controlNeedsReload = false
    private var trackingObserver: NSObjectProtocol?
    private var pendingVisibilityReload: DispatchWorkItem?
    var isOwnMenuOpen: Bool = false

    init() {
        DispatchQueue.global(qos: .utility).async {
            ControlCenterSeeder.seedIfNeeded()
        }
        refresh()
        let t = Timer(timeInterval: 3.0, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer else { return }
                let store = Unmanaged<CellularStore>.fromOpaque(observer).takeUnretainedValue()
                DispatchQueue.main.async {
                    store.refresh()
                }
            },
            CellularIPC.notifyName as CFString,
            nil,
            .deliverImmediately
        )

        // chronod blocks ControlCenter.reloadControls from background LSUIElement apps while
        // Control Center is closed ("blocked reload request for non-visible control").
        // Control Center posts beginMenuTrackingNotification when opened and marks its controls
        // VisibleSettled ~110ms later — flush any pending reload right after it becomes visible.
        trackingObserver = DistributedNotificationCenter.default().addObserver(
            forName: NSNotification.Name("com.apple.HIToolbox.beginMenuTrackingNotification"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleMenuTrackingBegan()
        }
    }

    deinit {
        timer?.invalidate()
        pendingVisibilityReload?.cancel()
        if let trackingObserver {
            DistributedNotificationCenter.default().removeObserver(trackingObserver)
        }
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        CFNotificationCenterRemoveEveryObserver(center, Unmanaged.passUnretained(self).toOpaque())
    }

    private static func isControlCenterPopupVisible() -> Bool {
        let ccPIDs = Set(
            NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.controlcenter")
                .map { Int($0.processIdentifier) }
        )
        guard !ccPIDs.isEmpty,
              let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] else {
            return false
        }
        for info in list {
            guard let pid = info[kCGWindowOwnerPID as String] as? Int,
                  ccPIDs.contains(pid),
                  let bounds = info[kCGWindowBounds as String] as? [String: Any],
                  let height = bounds["Height"] as? Double,
                  height > 80
            else { continue }
            return true
        }
        return false
    }

    private func handleMenuTrackingBegan() {
        guard !isOwnMenuOpen else { return }
        pendingVisibilityReload?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.isOwnMenuOpen else { return }
            guard Self.isControlCenterPopupVisible() else { return }
            self.controlNeedsReload = false
            ControlCenter.shared.reloadControls(ofKind: CellularIPC.controlKind)
        }
        pendingVisibilityReload = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.16, execute: work)
    }

    private func requestControlReload() {
        if Self.isControlCenterPopupVisible() {
            controlNeedsReload = false
            ControlCenter.shared.reloadControls(ofKind: CellularIPC.controlKind)
        } else {
            controlNeedsReload = true
            ControlCenter.shared.reloadControls(ofKind: CellularIPC.controlKind)
        }
    }

    private func applyFetchedStatus(_ st: CellularStatus, forceReloadControl: Bool = false) {
        var effective = st
        if let pending = pendingTarget {
            if st.isOn == pending.enabled || Date() >= pending.until {
                pendingTarget = nil
            } else {
                effective.enabled = pending.enabled
                if pending.enabled {
                    effective.service_active = true
                }
            }
        }

        if self.status != effective {
            self.status = effective
        }
        menuBarIcon.update(mode: CellularSignalMode.from(status: effective))

        let newControl = (isOn: st.isOn, state: st.state)
        let controlChanged = forceReloadControl ||
            lastReloadedControl == nil ||
            lastReloadedControl!.isOn != newControl.isOn ||
            lastReloadedControl!.state != newControl.state
        if controlChanged {
            lastReloadedControl = newControl
            requestControlReload()
        }
    }

    func refresh() {
        ipcQueue.async { [weak self] in
            let st = CellularIPC.fetchStatus()
            DispatchQueue.main.async {
                self?.applyFetchedStatus(st)
            }
        }
    }

    func setEnabled(_ enabled: Bool) {
        pendingTarget = (enabled: enabled, until: Date().addingTimeInterval(2.5))
        var optimistic = status
        optimistic.enabled = enabled
        if enabled {
            optimistic.service_active = true
            if optimistic.state == "disabled" {
                optimistic.state = "connecting"
            }
        } else {
            optimistic.state = "disabled"
            optimistic.signal_bars = 0
            optimistic.signal_dbm = 0
        }
        status = optimistic
        menuBarIcon.update(mode: CellularSignalMode.from(status: optimistic))

        ipcQueue.async { [weak self] in
            _ = CellularIPC.sendCommand(enabled ? "enable" : "disable")
            let st = CellularIPC.fetchStatus()
            DispatchQueue.main.async {
                self?.applyFetchedStatus(st, forceReloadControl: true)
            }
        }
    }

    func saveConfig(apn: String, ipFamily: UInt32, username: String, password: String, authType: UInt32, allowRoaming: Bool, apnChanged: Bool, roamingChanged: Bool) {
        let a = apn.trimmingCharacters(in: .whitespacesAndNewlines)
        let u = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let p = password.trimmingCharacters(in: .whitespacesAndNewlines)
        ipcQueue.async { [weak self] in
            if roamingChanged {
                _ = CellularIPC.sendCommand("set-roaming \(allowRoaming ? 1 : 0)")
            }
            if apnChanged {
                _ = CellularIPC.sendCommand("set-apn \(a.isEmpty ? "-" : a) \(ipFamily) \(u.isEmpty ? "-" : u) \(p.isEmpty ? "-" : p) \(authType)")
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self?.refresh() }
        }
    }
}

final class SettingsWindowController: NSObject, NSWindowDelegate {
    private var window: NSWindow?

    func open(store: CellularStore) {
        NSApp.activate(ignoringOtherApps: true)
        store.refresh()
        if let win = window {
            store.settingsReloadNonce &+= 1
            win.makeKeyAndOrderFront(nil)
            return
        }
        let root = SettingsView(store: store, onClose: { [weak self] in
            self?.window?.close()
        })
        let host = NSHostingController(rootView: root)
        let win = NSWindow(contentViewController: host)
        win.title = L("Cellular Settings")
        win.styleMask = [.titled, .closable]
        win.isReleasedWhenClosed = false
        win.delegate = self
        win.layoutIfNeeded()
        win.center()
        win.setFrameAutosaveName("CellularSettingsWindow")
        win.makeKeyAndOrderFront(nil)
        window = win
    }

    func windowWillClose(_ notification: Notification) {
        if (notification.object as? NSWindow) === window {
            window = nil
        }
    }
}

// Matches macOS 27 Wi-Fi menu footer item highlight:
// keeps text 100% opaque and draws a 32pt concentric rounded-rect (10pt continuous radius) overlay.
private struct MenuSelectionRowButtonStyle: ButtonStyle {
    @Binding var hovering: Bool
    @Environment(\.colorScheme) private var colorScheme

    func makeBody(configuration: Configuration) -> some View {
        let isHighlighted = configuration.isPressed || hovering
        let fillOpacity: Double = {
            if configuration.isPressed {
                return colorScheme == .dark ? 0.24 : 0.16
            }
            if hovering {
                return colorScheme == .dark ? 0.15 : 0.10
            }
            return 0.0
        }()
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)

        configuration.label
            .padding(.horizontal, 8)
            .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .background(
                shape
                    .fill(Color.primary.opacity(fillOpacity))
                    .overlay(
                        shape
                            .fill(Color.white.opacity(isHighlighted ? (colorScheme == .dark ? 0.06 : 0.28) : 0.0))
                    )
            )
            .contentShape(shape)
            .animation(.easeOut(duration: 0.10), value: isHighlighted)
    }
}

private struct MenuActionRow: View {
    let title: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13))
                .foregroundStyle(.primary)
        }
        .buttonStyle(MenuSelectionRowButtonStyle(hovering: $hovering))
        .onHover { hovering = $0 }
    }
}

private struct MenuBarPanelView: View {
    @ObservedObject var store: CellularStore
    let settingsController: SettingsWindowController
    @Environment(\.dismiss) private var dismiss

    private var enabledBinding: Binding<Bool> {
        Binding(
            get: { store.status.isOn },
            set: { newValue in
                if newValue != store.status.isOn {
                    store.setEnabled(newValue)
                }
            }
        )
    }

    private var badgeColor: Color {
        if !store.status.isOn {
            return Color.primary.opacity(0.10)
        }
        switch store.status.state {
        case "connected":
            // Concrete sRGB Apple Cellular green (avoids Liquid Glass vibrancy washout of semantic .green)
            return Color(red: 0.16, green: 0.74, blue: 0.28)
        case "connecting", "searching", "registered":
            return Color(red: 0.96, green: 0.56, blue: 0.08)
        case "error", "no_sim":
            return Color(red: 0.92, green: 0.24, blue: 0.22)
        default:
            return Color.primary.opacity(0.14)
        }
    }

    private var primaryStatusTitle: String {
        if !store.status.isOn {
            return L("Cellular Data")
        }
        return store.status.carrier.isEmpty ? store.status.stateLabel : store.status.localizedCarrier
    }

    private var secondaryStatusSubtitle: String? {
        let sub = store.status.stateLabel
        return sub == primaryStatusTitle ? nil : sub
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header row: native macOS 27 Liquid Glass Toggle inside a real keyable MenuBarExtra window
            HStack(spacing: 10) {
                Text(L("Cellular Data"))
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
                Spacer()
                Toggle("", isOn: enabledBinding)
                    .toggleStyle(.switch)
                    .controlSize(.regular)
                    .labelsHidden()
                    .fixedSize()
            }
            .padding(.horizontal, 14)
            .padding(.top, 11)
            .padding(.bottom, 9)

            Divider()
                .padding(.horizontal, 12)

            // Carrier & connection state row (clean single-field subtitle, no middle-dot joining)
            HStack(spacing: 10) {
                ZStack {
                    Circle()
                        .fill(badgeColor)
                        .frame(width: 28, height: 28)
                    Image(systemName: store.status.symbolName)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(store.status.isOn ? Color.white : Color.secondary)
                }
                .compositingGroup()
                .blendMode(.normal)

                VStack(alignment: .leading, spacing: 2) {
                    Text(primaryStatusTitle)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let subtitle = secondaryStatusSubtitle {
                        Text(subtitle)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                HStack(spacing: 7) {
                    IOSCellularSignalView(mode: CellularSignalMode.from(status: store.status), scale: 1.0)
                        .fixedSize()

                    if store.status.isConnected {
                        Text(store.status.rat.isEmpty ? "LTE" : store.status.rat)
                            .font(.system(size: 11, weight: .semibold, design: .rounded))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(
                                Capsule()
                                    .fill(Color.primary.opacity(0.07))
                            )
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            // Connected details rows: APN, Signal, IP Address, DNS, Data Usage
            if store.status.isConnected && !store.status.ip4.isEmpty {
                VStack(spacing: 5) {
                    detailRow(
                        label: L("APN"),
                        value: store.status.apn.isEmpty ? L("Automatic") : store.status.apn
                    )
                    if let sigText = store.status.signalDetailText {
                        detailRow(label: L("Signal"), value: sigText)
                    }
                    detailRow(label: L("IP Address"), value: store.status.ip4)
                    if !store.status.dns1.isEmpty {
                        detailRow(
                            label: L("DNS"),
                            value: store.status.dns2.isEmpty
                                ? store.status.dns1
                                : "\(store.status.dns1), \(store.status.dns2)"
                        )
                    }
                    detailRow(
                        label: L("Data Usage"),
                        value: "↓ \(CellularIPC.formatBytes(store.status.rx_bytes))  ↑ \(CellularIPC.formatBytes(store.status.tx_bytes))"
                    )
                }
                .padding(.horizontal, 14)
                .padding(.top, 2)
                .padding(.bottom, 10)
            } else if let sigText = store.status.signalDetailText {
                VStack(spacing: 5) {
                    detailRow(label: L("Signal"), value: sigText)
                }
                .padding(.horizontal, 14)
                .padding(.top, 2)
                .padding(.bottom, 10)
            }

            Divider()
                .padding(.horizontal, 12)

            // Native macOS Control Center menu action rows
            VStack(spacing: 2) {
                MenuActionRow(title: L("Cellular Settings…")) {
                    dismiss()
                    DispatchQueue.main.async {
                        settingsController.open(store: store)
                    }
                }
                MenuActionRow(title: L("Network Settings…")) {
                    dismiss()
                    if let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") {
                        NSWorkspace.shared.open(url)
                    }
                }
            }
            .padding(.horizontal, 6)
            .padding(.top, 5)
            .padding(.bottom, 6)
        }
        .frame(width: 310)
        .onAppear {
            store.isOwnMenuOpen = true
            store.refresh()
        }
        .onDisappear {
            store.isOwnMenuOpen = false
        }
    }

    private func detailRow(label: String, value: String) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value)
                .font(.system(size: 12).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .frame(height: 16)
    }
}

struct SettingsView: View {
    @ObservedObject var store: CellularStore
    let onClose: () -> Void

    @State private var apn = ""
    @State private var username = ""
    @State private var password = ""
    @State private var authType: UInt32 = 0
    @State private var ipFamily: UInt32 = 3
    @State private var allowRoaming = false

    // Original values captured on open so clicking Save without edits never triggers a reconnect.
    @State private var origApn = ""
    @State private var origUsername = ""
    @State private var origAuthType: UInt32 = 0
    @State private var origIpFamily: UInt32 = 3
    @State private var origAllowRoaming = false

    private var liveEnabledBinding: Binding<Bool> {
        Binding(
            get: { store.status.isOn },
            set: { newValue in
                if newValue != store.status.isOn {
                    store.setEnabled(newValue)
                }
            }
        )
    }

    private var isAlreadyAutomatic: Bool {
        apn.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        password.isEmpty &&
        authType == 0 &&
        ipFamily == 3
    }

    // Non-scrolling native macOS System Settings grouped-card layout:
    // - Zero NSScrollView (prevents touch-drag PerfRegulatorStart abort on iPadOS kernel).
    // - Exact 14pt horizontal inset shared by section titles, row labels, dividers, and trailing controls.
    // - Standard macOS dialog footer: Reset to Automatic (left) + Cancel / Save (right), closing on commit.
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            settingsSection(title: L("Connection & Roaming")) {
                VStack(spacing: 0) {
                    settingsRow(label: L("Cellular Data")) {
                        Toggle("", isOn: liveEnabledBinding)
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .labelsHidden()
                            .fixedSize()
                    }
                    rowDivider
                    settingsRow(label: L("Data Roaming")) {
                        Toggle("", isOn: $allowRoaming)
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .labelsHidden()
                            .fixedSize()
                    }
                    rowDivider
                    settingsRow(label: L("IP Protocol")) {
                        nativeDropdown(
                            selectionLabel: ipFamilyLabel(ipFamily),
                            options: [
                                (UInt32(3), L("IPv4 & IPv6 (Automatic)")),
                                (UInt32(1), L("IPv4 Only")),
                                (UInt32(2), L("IPv6 Only")),
                            ],
                            selection: $ipFamily
                        )
                    }
                }
            }

            settingsSection(title: L("Cellular Data Network")) {
                VStack(spacing: 0) {
                    settingsRow(label: L("APN")) {
                        TextField("", text: $apn, prompt: Text(L("Automatic (Carrier Default)")))
                            .textFieldStyle(.plain)
                            .multilineTextAlignment(.trailing)
                            .font(.system(size: 13))
                            .frame(maxWidth: 240, alignment: .trailing)
                    }
                    rowDivider
                    settingsRow(label: L("Username")) {
                        TextField("", text: $username, prompt: Text(L("Optional")))
                            .textFieldStyle(.plain)
                            .multilineTextAlignment(.trailing)
                            .font(.system(size: 13))
                            .frame(maxWidth: 240, alignment: .trailing)
                    }
                    rowDivider
                    settingsRow(label: L("Password")) {
                        SecureField("", text: $password, prompt: Text(L("Optional")))
                            .textFieldStyle(.plain)
                            .multilineTextAlignment(.trailing)
                            .font(.system(size: 13))
                            .frame(maxWidth: 240, alignment: .trailing)
                    }
                    rowDivider
                    settingsRow(label: L("Authentication")) {
                        nativeDropdown(
                            selectionLabel: authTypeLabel(authType),
                            options: [
                                (UInt32(0), L("None")),
                                (UInt32(1), "PAP"),
                                (UInt32(2), "CHAP"),
                            ],
                            selection: $authType
                        )
                    }
                }
            }

            HStack(spacing: 10) {
                Button(L("Reset to Automatic")) {
                    apn = ""
                    username = ""
                    password = ""
                    authType = 0
                    ipFamily = 3
                }
                .disabled(isAlreadyAutomatic)

                Spacer()

                Button(L("Cancel")) {
                    onClose()
                }
                .keyboardShortcut(.cancelAction)

                Button(L("Save")) {
                    commitAndClose()
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
            }
            .padding(.top, 2)
        }
        .padding(.top, 20)
        .padding(.horizontal, 20)
        .padding(.bottom, 18)
        .frame(width: 480)
        .background(Color(nsColor: .windowBackgroundColor))
        .fixedSize()
        .onAppear {
            loadFromStore()
        }
        .onChange(of: store.settingsReloadNonce) { _, _ in
            loadFromStore()
        }
    }

    private var rowDivider: some View {
        Divider()
            .padding(.horizontal, 14)
    }

    private func settingsSection<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.leading, 14)
            content()
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .stroke(Color(nsColor: .separatorColor).opacity(0.45), lineWidth: 0.5)
                )
        }
    }

    private func settingsRow<Control: View>(label: String, @ViewBuilder control: () -> Control) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(label)
                .font(.system(size: 13))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: true, vertical: false)
            Spacer(minLength: 16)
            control()
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 38)
    }

    private func ipFamilyLabel(_ v: UInt32) -> String {
        switch v {
        case 1: return L("IPv4 Only")
        case 2: return L("IPv6 Only")
        default: return L("IPv4 & IPv6 (Automatic)")
        }
    }

    private func authTypeLabel(_ v: UInt32) -> String {
        switch v {
        case 1: return "PAP"
        case 2: return "CHAP"
        default: return L("None")
        }
    }

    private func nativeDropdown<T: Hashable>(
        selectionLabel: String,
        options: [(T, String)],
        selection: Binding<T>
    ) -> some View {
        Menu {
            ForEach(options, id: \.0) { value, title in
                Button {
                    selection.wrappedValue = value
                } label: {
                    if selection.wrappedValue == value {
                        Label(title, systemImage: "checkmark")
                    } else {
                        Text(title)
                    }
                }
            }
        } label: {
            // Single interpolated Text keeps the chevron strictly on the trailing edge in AppKit Menu.
            Text("\(Text(selectionLabel).font(.system(size: 13)).foregroundStyle(.primary))  \(Text(Image(systemName: "chevron.up.chevron.down")).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary).baselineOffset(0.5))")
                .contentShape(Rectangle())
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
    }

    private func loadFromStore() {
        let st = CellularIPC.fetchStatus()
        apn = st.configured_apn
        username = st.username
        password = ""
        authType = st.auth_type
        ipFamily = st.ip_family == 0 ? 3 : st.ip_family
        allowRoaming = st.allow_roaming

        origApn = apn
        origUsername = username
        origAuthType = authType
        origIpFamily = ipFamily
        origAllowRoaming = allowRoaming
    }

    private func commitAndClose() {
        let trimmedApn = apn.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let apnChanged = (trimmedApn != origApn) ||
                         (trimmedUser != origUsername) ||
                         !password.isEmpty ||
                         (authType != origAuthType) ||
                         (ipFamily != origIpFamily)
        let roamingChanged = (allowRoaming != origAllowRoaming)

        if apnChanged || roamingChanged {
            store.saveConfig(
                apn: trimmedApn,
                ipFamily: ipFamily,
                username: trimmedUser,
                password: password,
                authType: authType,
                allowRoaming: allowRoaming,
                apnChanged: apnChanged,
                roamingChanged: roamingChanged
            )
        }
        onClose()
    }
}

private struct MenuBarSignalLabel: View {
    @ObservedObject var animator: CellularMenuBarIconAnimator

    var body: some View {
        Image(nsImage: animator.image)
    }
}

@main
struct CellularControlApp: App {
    @StateObject private var store = CellularStore()
    private let settingsController = SettingsWindowController()

    var body: some Scene {
        MenuBarExtra {
            MenuBarPanelView(store: store, settingsController: settingsController)
        } label: {
            MenuBarSignalLabel(animator: store.menuBarIcon)
        }
        .menuBarExtraStyle(.window)
    }
}
