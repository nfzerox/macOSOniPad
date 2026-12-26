import AppKit
import Foundation
import WidgetKit

private let kAppPath = "/System/Library/CoreServices/Rotation Lock.app"
private let kAppexPath = "/System/Library/CoreServices/Rotation Lock.app/Contents/PlugIns/RotationLockControl.appex"
private let kControlKind = "com.macosonipad.rotationlock.toggle"
private let kDefaultUUID = "A12D407A-710C-4B2E-9C81-524F544C4F43"

// NSKeyedArchiver binary plist encoding CHSControlIdentity(
//   extId: CHSExtensionIdentity(extensionBundleIdentifier: "com.macosonipad.RotationLock.Control",
//                               containerBundleIdentifier: "com.macosonipad.RotationLock"),
//   kind: "com.macosonipad.rotationlock.toggle")
private let kControlIdentityB64 =
    "YnBsaXN0MDDUAQIDBAUGJShZJGFyY2hpdmVyWCRvYmplY3RzVCR0b3BYJHZlcnNpb25fEA9OU0tleWVkQXJjaGl2ZXKoBwgRGRobISJVJG51bGzUCQoLDA0ODxBWJGNsYXNzVWV4dElkWWludGVudFJlZlRraW5kgAeAAoAAgAbUCRITFBUWFxhfEBljb250YWluZXJCdW5kbGVJZGVudGlmaWVyXxAQZGV2aWNlSWRlbnRpZmllcl8QGWV4dGVuc2lvbkJ1bmRsZUlkZW50aWZpZXKABYAEgACAA18QJGNvbS5tYWNvc29uaXBhZC5Sb3RhdGlvbkxvY2suQ29udHJvbF8QHGNvbS5tYWNvc29uaXBhZC5Sb3RhdGlvbkxvY2vSHB0eH1gkY2xhc3Nlc1okY2xhc3NuYW1loh8gXxAUQ0hTRXh0ZW5zaW9uSWRlbnRpdHlYTlNPYmplY3RfECNjb20ubWFjb3NvbmlwYWQucm90YXRpb25sb2NrLnRvZ2dsZdIcHSMkoiQgXxASQ0hTQ29udHJvbElkZW50aXR50SYnVHJvb3SAARIAAYagAAgAEQAbACQAKQAyAEQATQBTAFwAYwBpAHMAeAB6AHwAfgCAAIkApQC4ANQA1gDYANoA3AEDASIBJwEwATsBPgFVAV4BhAGJAYwBoQGkAakBqwAAAAAAAAIBAAAAAAAAACkAAAAAAAAAAAAAAAAAAAGw"

@discardableResult
private func runTool(_ path: String, _ args: [String], stdinData: Data? = nil) -> (Int32, Data) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = args
    let outPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = FileHandle.nullDevice
    if let data = stdinData {
        let inPipe = Pipe()
        proc.standardInput = inPipe
        do {
            try proc.run()
        } catch {
            return (-1, Data())
        }
        inPipe.fileHandleForWriting.write(data)
        try? inPipe.fileHandleForWriting.close()
    } else {
        proc.standardInput = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return (-1, Data())
        }
    }
    let out = outPipe.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    return (proc.terminationStatus, out)
}

private func controlHasKind(_ entry: [String: Any], _ kind: String) -> Bool {
    guard let b64 = entry["ControlIdentity"] as? String,
          let data = Data(base64Encoded: b64),
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
          let objects = plist["$objects"] as? [Any]
    else { return false }
    return objects.contains { ($0 as? String) == kind }
}

private func findBentoPlist(in prefsDir: URL) -> URL? {
    let byHost = prefsDir.appendingPathComponent("ByHost")
    guard let items = try? FileManager.default.contentsOfDirectory(at: byHost, includingPropertiesForKeys: nil) else {
        return nil
    }
    return items
        .filter { $0.lastPathComponent.hasPrefix("com.apple.controlcenter.bentoboxes.") && $0.pathExtension == "plist" }
        .sorted { $0.path < $1.path }
        .first
}

private func seedControlCenter(force: Bool) -> Bool {
    let fm = FileManager.default
    let prefsDir = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Preferences")
    let marker = prefsDir.appendingPathComponent(".macosonipad_cc_rotlock_seeded")
    if !force && fm.fileExists(atPath: marker.path) {
        return false
    }
    guard fm.fileExists(atPath: kAppexPath) else { return false }

    // Register host app and WidgetKit Control extension so chronod indexes it immediately.
    let lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
    if fm.isExecutableFile(atPath: lsreg) {
        runTool(lsreg, ["-f", "-R", kAppPath])
    }
    runTool("/usr/bin/pluginkit", ["-a", kAppexPath])
    runTool("/usr/bin/pluginkit", ["-e", "use", "-i", "com.macosonipad.RotationLock.Control"])

    // Wait up to 30s on first login for ControlCenter.app to create its ByHost BentoBox plist.
    var bentoURL: URL?
    let deadline = Date().addingTimeInterval(30.0)
    while Date() < deadline {
        if let found = findBentoPlist(in: prefsDir) {
            bentoURL = found
            break
        }
        Thread.sleep(forTimeInterval: 1.0)
    }
    guard let bentoPath = bentoURL else { return false }

    // 1. Ensure Rotation Lock is in com.apple.controlcenter ChronoControls provider configuration.
    let (expStatus, rawCC) = runTool("/usr/bin/defaults", ["export", "com.apple.controlcenter", "-"])
    var ccDict: [String: Any] = [:]
    if expStatus == 0, !rawCC.isEmpty,
       let loaded = try? PropertyListSerialization.propertyList(from: rawCC, format: nil) as? [String: Any] {
        ccDict = loaded
    }

    var cfg: [String: Any] = ["Controls": []]
    if let cfgData = ccDict["ControlCenterDisplayableChronoControlsProviderConfiguration"] as? Data,
       let parsed = try? JSONSerialization.jsonObject(with: cfgData) as? [String: Any] {
        cfg = parsed
    }
    var controls = (cfg["Controls"] as? [[String: Any]]) ?? []

    var existingUUID: String?
    for entry in controls {
        if controlHasKind(entry, kControlKind),
           let ids = entry["Identifier"] as? [String], let first = ids.first {
            existingUUID = first
            break
        }
    }

    let instUUID = existingUUID ?? kDefaultUUID
    var ccChanged = false
    if existingUUID == nil {
        let newEntry: [String: Any] = [
            "ControlIdentity": kControlIdentityB64,
            "ControlType": 1,
            "PromptsForUserConfiguration": false,
            "ControlSize": 0,
            "DisplayName": "Rotation Lock",
            "OverrideSizeForMenuBar": false,
            "ControlDescription": "Toggle automatic screen rotation lock.",
            "Identifier": [instUUID],
        ]
        controls.append(newEntry)
        cfg["Controls"] = controls
        if let cfgJSON = try? JSONSerialization.data(withJSONObject: cfg, options: []) {
            ccDict["ControlCenterDisplayableChronoControlsProviderConfiguration"] = cfgJSON
            ccChanged = true
        }
    }

    // 2. Ensure Rotation Lock is placed into BentoBox grid 0 if not already present.
    guard let bentoRaw = try? Data(contentsOf: bentoPath),
          var bento = try? PropertyListSerialization.propertyList(from: bentoRaw, format: nil) as? [String: Any],
          let boxesData = bento["boxes"] as? Data,
          var boxes = try? JSONSerialization.jsonObject(with: boxesData) as? [[String: Any]],
          !boxes.isEmpty
    else { return false }

    var box0 = boxes[0]
    guard let ddB64 = box0["displayablesData"] as? String,
          let ddData = Data(base64Encoded: ddB64),
          var dd = try? PropertyListSerialization.propertyList(from: ddData, format: nil) as? [String: Any],
          var grid = box0["grid"] as? [String: Any]
    else { return false }

    var instIds = (dd["instanceIds"] as? [[String: Any]]) ?? []
    var chronoIds: [[String: Any]] = []
    if let cData = dd["chronoControls"] as? Data,
       let cArr = try? PropertyListSerialization.propertyList(from: cData, format: nil) as? [[String: Any]] {
        chronoIds = cArr
    }
    var elements = (grid["elements"] as? [[String: Any]]) ?? []

    let alreadyInGrid = elements.contains { ($0["id"] as? [String: Any])?["rawValue"] as? String == instUUID }
    var bentoChanged = false
    if !alreadyInGrid {
        if !instIds.contains(where: { $0["rawValue"] as? String == instUUID }) {
            instIds.append(["rawValue": instUUID])
        }
        if !chronoIds.contains(where: { $0["rawValue"] as? String == instUUID }) {
            chronoIds.append(["rawValue": instUUID])
        }
        dd["instanceIds"] = instIds
        if let cBin = try? PropertyListSerialization.data(fromPropertyList: chronoIds, format: .binary, options: 0) {
            dd["chronoControls"] = cBin
        }
        if let ddBin = try? PropertyListSerialization.data(fromPropertyList: dd, format: .binary, options: 0) {
            box0["displayablesData"] = ddBin.base64EncodedString()
        }

        var unocc = (grid["unoccupiedLocations"] as? [[String: Any]]) ?? []
        var occ = (grid["occupiedLocations"] as? [[String: Any]]) ?? []
        var allLocs = (grid["allLocations"] as? [[String: Any]]) ?? []

        func coord(_ loc: [String: Any]) -> (Int, Int) {
            let x = (loc["x"] as? NSNumber)?.intValue ?? 0
            let y = (loc["y"] as? NSNumber)?.intValue ?? 0
            return (y, x)
        }

        var slot: [String: Any]
        if !unocc.isEmpty {
            unocc.sort { coord($0) < coord($1) }
            slot = unocc.removeFirst()
        } else {
            let maxY = allLocs.map { coord($0).0 }.max() ?? 5
            let newY = maxY + 1
            let width = (grid["width"] as? NSNumber)?.intValue ?? 4
            slot = ["x": 0, "y": newY]
            for cx in 0..<width {
                let loc: [String: Any] = ["x": cx, "y": newY]
                allLocs.append(loc)
                if cx > 0 { unocc.append(loc) }
            }
            grid["allLocations"] = allLocs
            let maxH = (grid["maxHeight"] as? NSNumber)?.intValue ?? 8
            if maxH <= newY {
                grid["maxHeight"] = newY + 1
            }
        }
        let sc = coord(slot)
        if !occ.contains(where: { coord($0) == sc }) {
            occ.append(slot)
        }
        grid["unoccupiedLocations"] = unocc
        grid["occupiedLocations"] = occ
        elements.append([
            "id": ["rawValue": instUUID],
            "size": ["square1x1": [:] as [String: Any]],
            "location": ["x": sc.1, "y": sc.0],
        ])
        grid["elements"] = elements
        box0["grid"] = grid
        boxes[0] = box0
        if let newBoxes = try? JSONSerialization.data(withJSONObject: boxes, options: []) {
            bento["boxes"] = newBoxes
            bentoChanged = true
        }
    }

    if ccChanged,
       let ccBin = try? PropertyListSerialization.data(fromPropertyList: ccDict, format: .binary, options: 0) {
        let (st, _) = runTool("/usr/bin/defaults", ["import", "com.apple.controlcenter", "-"], stdinData: ccBin)
        if st != 0 { return false }
    }
    if bentoChanged,
       let bBin = try? PropertyListSerialization.data(fromPropertyList: bento, format: .binary, options: 0) {
        let (st, _) = runTool("/usr/bin/defaults", ["-currentHost", "import", "com.apple.controlcenter.bentoboxes", "-"], stdinData: bBin)
        if st != 0 { return false }
    }

    try? "1\n".write(to: marker, atomically: true, encoding: .utf8)
    if ccChanged || bentoChanged {
        runTool("/usr/bin/killall", ["chronod", "ControlCenter"])
    }
    return ccChanged || bentoChanged
}

private func reloadControlCenter(alsoDelayed: Bool) {
    if #available(macOS 26.0, *) {
        ControlCenter.shared.reloadControls(ofKind: kControlKind)
        RunLoop.main.run(until: Date().addingTimeInterval(0.35))
        if alsoDelayed {
            // Early login may precede chronod readiness; send a second reload once chronod settles.
            RunLoop.main.run(until: Date().addingTimeInterval(2.5))
            ControlCenter.shared.reloadControls(ofKind: kControlKind)
            RunLoop.main.run(until: Date().addingTimeInterval(0.35))
        }
    }
}

@main
final class RotationLockHostApp: NSObject, NSApplicationDelegate {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--reload") {
            reloadControlCenter(alsoDelayed: false)
            exit(0)
        }
        if args.contains("--seed") {
            let changed = seedControlCenter(force: args.contains("--force"))
            print("RotationLock --seed: changed=\(changed)")
            // Always refresh Control Center's cached control archive on login so the tile
            // reflects the persisted rotation-lock state rather than a stale pre-reboot cache.
            reloadControlCenter(alsoDelayed: true)
            exit(0)
        }
        let app = NSApplication.shared
        let delegate = RotationLockHostApp()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.terminate(nil)
    }
}
