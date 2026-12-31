import Foundation
import WidgetKit

enum ControlCenterSeeder {
    private static let appPath = "/Applications/Cellular Data.app"
    private static let appexPath = "/Applications/Cellular Data.app/Contents/PlugIns/CellularControlWidget.appex"
    private static let controlKind = CellularIPC.controlKind
    private static let defaultUUID = "C31101A4-5100-4B2E-9C81-43454C4C554C"
    // NSKeyedArchiver binary plist encoding CHSControlIdentity for
    // (com.macosonipad.CellularControl.Widget, com.macosonipad.CellularControl, com.macosonipad.CellularControl.Toggle)
    private static let controlIdentityB64 =
        "YnBsaXN0MDDUAQIDBAUGJShZJGFyY2hpdmVyWCRvYmplY3RzVCR0b3BYJHZlcnNpb25fEA9OU0tleWVkQXJjaGl2ZXKoBwgRGRobISJVJG51bGzUCQoLDA0ODxBWJGNsYXNzVWV4dElkWWludGVudFJlZlRraW5kgAeAAoAAgAbUCRITFBUWFxhfEBljb250YWluZXJCdW5kbGVJZGVudGlmaWVyXxAQZGV2aWNlSWRlbnRpZmllcl8QGWV4dGVuc2lvbkJ1bmRsZUlkZW50aWZpZXKABYAEgACAA18QJmNvbS5tYWNvc29uaXBhZC5DZWxsdWxhckNvbnRyb2wuV2lkZ2V0XxAfY29tLm1hY29zb25pcGFkLkNlbGx1bGFyQ29udHJvbNIcHR4fWCRjbGFzc2VzWiRjbGFzc25hbWWiHyBfEBRDSFNFeHRlbnNpb25JZGVudGl0eVhOU09iamVjdF8QJmNvbS5tYWNvc29uaXBhZC5DZWxsdWxhckNvbnRyb2wuVG9nZ2xl0hwdIySiJCBfEBJDSFNDb250cm9sSWRlbnRpdHnRJidUcm9vdIABEgABhqAACAARABsAJAApADIARABNAFMAXABjAGkAcwB4AHoAfAB+AIAAiQClALgA1ADWANgA2gDcAQUBJwEsATUBQAFDAVoBYwGMAZEBlAGpAawBsQGzAAAAAAAAAgEAAAAAAAAAKQAAAAAAAAAAAAAAAAAAAbg="

    @discardableResult
    private static func runTool(_ path: String, _ args: [String], stdinData: Data? = nil) -> (Int32, Data) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        if let data = stdinData {
            let inPipe = Pipe()
            proc.standardInput = inPipe
            do { try proc.run() } catch { return (-1, Data()) }
            inPipe.fileHandleForWriting.write(data)
            try? inPipe.fileHandleForWriting.close()
        } else {
            proc.standardInput = FileHandle.nullDevice
            do { try proc.run() } catch { return (-1, Data()) }
        }
        let out = outPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return (proc.terminationStatus, out)
    }

    private static func controlHasKind(_ entry: [String: Any], _ kind: String) -> Bool {
        guard let b64 = entry["ControlIdentity"] as? String,
              let data = Data(base64Encoded: b64),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let objects = plist["$objects"] as? [Any]
        else { return false }
        return objects.contains { ($0 as? String) == kind }
    }

    private static func findBentoPlist(in prefsDir: URL) -> URL? {
        let byHost = prefsDir.appendingPathComponent("ByHost")
        guard let items = try? FileManager.default.contentsOfDirectory(at: byHost, includingPropertiesForKeys: nil) else {
            return nil
        }
        return items
            .filter { $0.lastPathComponent.hasPrefix("com.apple.controlcenter.bentoboxes.") && $0.pathExtension == "plist" }
            .sorted { $0.path < $1.path }
            .first
    }

    @discardableResult
    static func seedIfNeeded(force: Bool = false) -> Bool {
        let fm = FileManager.default
        let prefsDir = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Preferences")
        let marker = prefsDir.appendingPathComponent(".macosonipad_cc_cellular_seeded")
        if !force && fm.fileExists(atPath: marker.path) { return false }
        guard fm.fileExists(atPath: appexPath) else { return false }

        let lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
        if fm.isExecutableFile(atPath: lsreg) {
            runTool(lsreg, ["-f", "-R", appPath])
        }
        runTool("/usr/bin/pluginkit", ["-a", appexPath])
        runTool("/usr/bin/pluginkit", ["-e", "use", "-i", "com.macosonipad.CellularControl.Widget"])

        guard let bentoPath = findBentoPlist(in: prefsDir) else { return false }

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
            if controlHasKind(entry, controlKind),
               let ids = entry["Identifier"] as? [String], let first = ids.first {
                existingUUID = first
                break
            }
        }

        let instUUID = existingUUID ?? defaultUUID
        var ccChanged = false
        if existingUUID == nil {
            let newEntry: [String: Any] = [
                "ControlIdentity": controlIdentityB64,
                "ControlType": 1,
                "PromptsForUserConfiguration": false,
                "ControlSize": 0,
                "DisplayName": NSLocalizedString("Cellular Data", comment: ""),
                "OverrideSizeForMenuBar": false,
                "ControlDescription": NSLocalizedString("Turn cellular data on or off.", comment: ""),
                "Identifier": [instUUID],
            ]
            controls.append(newEntry)
            cfg["Controls"] = controls
            if let cfgJSON = try? JSONSerialization.data(withJSONObject: cfg, options: []) {
                ccDict["ControlCenterDisplayableChronoControlsProviderConfiguration"] = cfgJSON
                ccChanged = true
            }
        }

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
                (((loc["y"] as? NSNumber)?.intValue ?? 0), ((loc["x"] as? NSNumber)?.intValue ?? 0))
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
                if maxH <= newY { grid["maxHeight"] = newY + 1 }
            }
            let sc = coord(slot)
            if !occ.contains(where: { coord($0) == sc }) { occ.append(slot) }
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
        ControlCenter.shared.reloadControls(ofKind: controlKind)
        return ccChanged || bentoChanged
    }
}
