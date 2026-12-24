import AppKit
import Foundation

final class PopoverContentViewController: NSViewController {
    private let headerIcon = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "iPad DFU")
    private let statusLabel = NSTextField(labelWithString: "Starting…")
    private let spinner = NSProgressIndicator()
    private let scrollView = NSScrollView()
    private let textView = NSTextView()

    override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 185))
        self.view = root

        headerIcon.translatesAutoresizingMaskIntoConstraints = false
        headerIcon.symbolConfiguration = .init(pointSize: 16, weight: .semibold)
        headerIcon.image = NSImage(systemSymbolName: "ipad.and.arrow.forward", accessibilityDescription: "iPad DFU")
        headerIcon.contentTintColor = .controlAccentColor

        titleLabel.translatesAutoresizingMaskIntoConstraints = false
        titleLabel.font = .systemFont(ofSize: 13, weight: .semibold)

        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.font = .systemFont(ofSize: 11, weight: .medium)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.lineBreakMode = .byTruncatingTail

        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false

        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.hasVerticalScroller = true
        scrollView.borderType = .noBorder
        scrollView.drawsBackground = true
        scrollView.backgroundColor = NSColor.textBackgroundColor.withAlphaComponent(0.55)
        scrollView.wantsLayer = true
        scrollView.layer?.cornerRadius = 6
        scrollView.layer?.borderWidth = 0.5
        scrollView.layer?.borderColor = NSColor.separatorColor.cgColor

        textView.isEditable = false
        textView.isSelectable = true
        textView.drawsBackground = false
        textView.font = .monospacedSystemFont(ofSize: 10.5, weight: .regular)
        textView.textColor = .labelColor
        textView.textContainerInset = NSSize(width: 6, height: 6)
        textView.isHorizontallyResizable = false
        textView.autoresizingMask = [.width]
        textView.textContainer?.widthTracksTextView = true
        scrollView.documentView = textView

        root.addSubview(headerIcon)
        root.addSubview(titleLabel)
        root.addSubview(statusLabel)
        root.addSubview(spinner)
        root.addSubview(scrollView)

        NSLayoutConstraint.activate([
            headerIcon.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            headerIcon.topAnchor.constraint(equalTo: root.topAnchor, constant: 11),
            headerIcon.widthAnchor.constraint(equalToConstant: 20),
            headerIcon.heightAnchor.constraint(equalToConstant: 20),

            titleLabel.leadingAnchor.constraint(equalTo: headerIcon.trailingAnchor, constant: 8),
            titleLabel.centerYAnchor.constraint(equalTo: headerIcon.centerYAnchor),

            spinner.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),
            spinner.centerYAnchor.constraint(equalTo: headerIcon.centerYAnchor),

            statusLabel.leadingAnchor.constraint(equalTo: titleLabel.trailingAnchor, constant: 8),
            statusLabel.trailingAnchor.constraint(lessThanOrEqualTo: spinner.leadingAnchor, constant: -8),
            statusLabel.centerYAnchor.constraint(equalTo: headerIcon.centerYAnchor),

            scrollView.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 12),
            scrollView.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),
            scrollView.topAnchor.constraint(equalTo: headerIcon.bottomAnchor, constant: 8),
            scrollView.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -12),
        ])
    }

    func resetForRun() {
        loadViewIfNeeded()
        textView.string = ""
        titleLabel.stringValue = "iPad DFU"
        statusLabel.stringValue = "Sending VDM…"
        statusLabel.textColor = .secondaryLabelColor
        headerIcon.image = NSImage(systemSymbolName: "ipad.and.arrow.forward", accessibilityDescription: nil)
        headerIcon.contentTintColor = .controlAccentColor
        spinner.startAnimation(nil)
    }

    func appendLine(_ text: String) {
        loadViewIfNeeded()
        let attr = NSAttributedString(
            string: text,
            attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 10.5, weight: .regular),
                .foregroundColor: NSColor.labelColor,
            ]
        )
        textView.textStorage?.append(attr)
        textView.scrollToEndOfDocument(nil)
    }

    func finish(success: Bool, message: String) {
        loadViewIfNeeded()
        spinner.stopAnimation(nil)
        statusLabel.stringValue = message
        if success {
            statusLabel.textColor = .systemGreen
            headerIcon.image = NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: nil)
            headerIcon.contentTintColor = .systemGreen
        } else {
            statusLabel.textColor = .systemRed
            headerIcon.image = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: nil)
            headerIcon.contentTintColor = .systemRed
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let popover = NSPopover()
    private let contentVC = PopoverContentViewController()
    private var dismissTimer: Timer?
    private var isRunning = false

    private var helperPath: String {
        if let bundlePath = Bundle.main.resourcePath {
            let p = (bundlePath as NSString).appendingPathComponent("macvdmtool")
            if FileManager.default.isExecutableFile(atPath: p) {
                return p
            }
        }
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            let p = execDir.appendingPathComponent("../Helpers/macvdmtool").standardizedFileURL.path
            if FileManager.default.isExecutableFile(atPath: p) {
                return p
            }
        }
        return "/Applications/iPadDFU.app/Contents/Helpers/macvdmtool"
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.image = NSImage(systemSymbolName: "ipad.and.arrow.forward", accessibilityDescription: "iPad DFU")
            button.image?.isTemplate = true
            button.toolTip = "Click to put iPad into DFU (right-click for menu)"
            button.target = self
            button.action = #selector(statusButtonClicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        popover.contentViewController = contentVC
        popover.behavior = .transient
        popover.animates = true
    }

    @objc private func statusButtonClicked(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || (event?.modifierFlags.contains(.option) ?? false) {
            showContextMenu(sender)
            return
        }
        triggerDFU()
    }

    private func showContextMenu(_ sender: NSStatusBarButton) {
        let menu = NSMenu()
        let dfuItem = NSMenuItem(title: "Enter DFU Now", action: #selector(menuEnterDFU), keyEquivalent: "")
        dfuItem.target = self
        menu.addItem(dfuItem)
        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit iPadDFU", action: #selector(menuQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
        statusItem.menu = menu
        sender.performClick(nil)
        statusItem.menu = nil
    }

    @objc private func menuEnterDFU() {
        triggerDFU()
    }

    @objc private func menuQuit() {
        NSApp.terminate(nil)
    }

    private func showPopover() {
        guard let button = statusItem.button else { return }
        dismissTimer?.invalidate()
        dismissTimer = nil
        if !popover.isShown {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        }
    }

    private func scheduleDismiss(after seconds: TimeInterval) {
        dismissTimer?.invalidate()
        dismissTimer = Timer.scheduledTimer(withTimeInterval: seconds, repeats: false) { [weak self] _ in
            self?.popover.performClose(nil)
        }
    }

    private func ensureSudoersOnce(tool: String) -> Bool {
        // Test whether passwordless sudo is already configured for `<tool> dfu`.
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        check.arguments = ["-n", "-l", tool, "dfu"]
        check.standardOutput = Pipe()
        check.standardError = Pipe()
        do {
            try check.run()
            check.waitUntilExit()
            if check.terminationStatus == 0 {
                return true
            }
        } catch {
            return false
        }

        // One-time admin prompt to lock helper ownership and install a strictly scoped sudoers rule for `<tool> dfu` only.
        let user = NSUserName()
        let rule = "\(user) ALL=(root) NOPASSWD: \(tool) dfu"
        let cmd = "chown root:wheel '\(tool)' && chmod 755 '\(tool)' && printf '%s\\n' '\(rule)' > /etc/sudoers.d/macosonipad-macvdmtool && chmod 0440 /etc/sudoers.d/macosonipad-macvdmtool && visudo -cf /etc/sudoers.d/macosonipad-macvdmtool"
        let escaped = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges with prompt \"iPadDFU needs one-time authorization to run macvdmtool dfu without future prompts.\""
        let osa = Process()
        osa.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        osa.arguments = ["-e", script]
        do {
            try osa.run()
            osa.waitUntilExit()
            return osa.terminationStatus == 0
        } catch {
            return false
        }
    }

    private func triggerDFU() {
        if isRunning {
            showPopover()
            return
        }
        isRunning = true
        contentVC.resetForRun()
        showPopover()

        let tool = helperPath
        guard FileManager.default.isExecutableFile(atPath: tool) else {
            contentVC.appendLine("macvdmtool not found at \(tool)\n")
            contentVC.finish(success: false, message: "Helper missing")
            isRunning = false
            scheduleDismiss(after: 5.0)
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            if !self.ensureSudoersOnce(tool: tool) {
                DispatchQueue.main.async {
                    self.contentVC.appendLine("Authorization cancelled or failed.\n")
                    self.contentVC.finish(success: false, message: "Auth required")
                    self.isRunning = false
                    self.scheduleDismiss(after: 4.0)
                }
                return
            }

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            proc.arguments = ["-n", tool, "dfu"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = pipe

            let lock = NSLock()
            var fullOutput = ""

            pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let data = handle.availableData
                guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }
                lock.lock()
                fullOutput += chunk
                lock.unlock()
                DispatchQueue.main.async {
                    self?.contentVC.appendLine(chunk)
                }
            }

            do {
                try proc.run()
                proc.waitUntilExit()
            } catch {
                DispatchQueue.main.async {
                    self.contentVC.appendLine("Launch error: \(error.localizedDescription)\n")
                    self.contentVC.finish(success: false, message: "Launch error")
                    self.isRunning = false
                    self.scheduleDismiss(after: 5.0)
                }
                return
            }

            pipe.fileHandleForReading.readabilityHandler = nil
            let tail = pipe.fileHandleForReading.readDataToEndOfFile()
            if !tail.isEmpty, let chunk = String(data: tail, encoding: .utf8) {
                lock.lock()
                fullOutput += chunk
                lock.unlock()
                DispatchQueue.main.async {
                    self.contentVC.appendLine(chunk)
                }
            }

            let status = proc.terminationStatus
            let confirmed = status == 0 && fullOutput.contains("Rebooting target into DFU mode... OK")
            DispatchQueue.main.async {
                if confirmed {
                    self.contentVC.finish(success: true, message: "DFU OK — swap to RP2350")
                    self.scheduleDismiss(after: 3.5)
                } else {
                    self.contentVC.finish(success: false, message: status == 0 ? "DFU not confirmed" : "Failed (exit \(status))")
                    self.scheduleDismiss(after: 6.0)
                }
                self.isRunning = false
            }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
