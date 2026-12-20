import CryptoKit
import PraefectusHost
import Security
import SwiftUI
import UniformTypeIdentifiers

private enum HostError: Error { case unavailable }

private func bridge(_ object: [String: Any]) throws -> [String: Any] {
    let input = try JSONSerialization.data(withJSONObject: object)
    let output = phoneCall(input: input)
    guard let value = try JSONSerialization.jsonObject(with: output) as? [String: Any],
          value["ok"] as? Bool == true,
          let result = value["data"] as? [String: Any] else { throw HostError.unavailable }
    return result
}

/// Lists active VPN tunnel interfaces and their IPv4 addresses (for example "utun4 10.7.0.0").
/// Only interface names and addresses are read; nothing is sent anywhere.
private func tunnelAddresses() -> [String] {
    var first: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&first) == 0 else { return [] }
    defer { freeifaddrs(first) }
    var found: [String] = []
    var cursor = first
    while let entry = cursor {
        let name = String(cString: entry.pointee.ifa_name)
        if name.hasPrefix("utun"), entry.pointee.ifa_flags & UInt32(IFF_UP) != 0,
           let address = entry.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_INET) {
            let raw = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr.s_addr
            let octets = withUnsafeBytes(of: raw) { Array($0) }
            found.append("\(name) \(octets.map { String($0) }.joined(separator: "."))")
        }
        cursor = entry.pointee.ifa_next
    }
    return found
}

private enum Credentials {
    static func load(_ name: String) -> Data? {
        var output: CFTypeRef?
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "praefectus.iphone", kSecAttrAccount as String: name,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        guard SecItemCopyMatching(query as CFDictionary, &output) == errSecSuccess else { return nil }
        return output as? Data
    }

    static func save(_ name: String, _ data: Data) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "praefectus.iphone", kSecAttrAccount as String: name]
        let attributes: [String: Any] = [kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            guard SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil) == errSecSuccess
            else { throw HostError.unavailable }
        } else if status != errSecSuccess { throw HostError.unavailable }
    }

    static func signingKey() throws -> Curve25519.Signing.PrivateKey {
        if let stored = load("authority") { return try Curve25519.Signing.PrivateKey(rawRepresentation: stored) }
        let key = Curve25519.Signing.PrivateKey()
        try save("authority", key.rawRepresentation)
        return key
    }
}

private extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let end = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<end], radix: 16) else { return nil }
            bytes.append(byte)
            index = end
        }
        self.init(bytes)
    }
}

/// Presents the system document picker straight from UIKit. SwiftUI's `fileImporter` can silently ignore
/// the chosen file when other presentation modifiers share its view or the app was re-signed. `asCopy`
/// hands us a private copy inside the app container, so no security-scoped access is needed.
@MainActor
private final class PairingPicker: NSObject, UIDocumentPickerDelegate {
    private var onPick: ((URL) -> Void)?

    func present(onPick: @escaping (URL) -> Void) -> Bool {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let scene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first,
              let window = scene.keyWindow ?? scene.windows.first,
              var top = window.rootViewController else { return false }
        while let next = top.presentedViewController { top = next }
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = self
        self.onPick = onPick
        top.present(picker, animated: true)
        return true
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        let handler = onPick
        onPick = nil
        if let url = urls.first { handler?(url) }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        onPick = nil
    }
}

/// Advertises the temporary iOS 27 "pairable host" Bonjour service for an attempt started by the Rust host.
/// The service is published on the phone itself, so the attempt does not depend on Wi-Fi.
private final class PairingAdvertiser: NSObject, NetServiceDelegate {
    private var service: NetService?
    var onFailure: ((Int) -> Void)?

    func publish(name: String, port: Int, txt: [String: String]) {
        stop()
        let service = NetService(domain: "", type: "_remotepairing-pairable-host._tcp.", name: name, port: Int32(port))
        service.delegate = self
        _ = service.setTXTRecord(NetService.data(fromTXTRecord: txt.mapValues { Data($0.utf8) }))
        service.publish()
        self.service = service
    }

    func stop() {
        service?.delegate = nil
        service?.stop()
        service = nil
    }

    func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
        onFailure?(errorDict["NSNetServicesErrorCode"]?.intValue ?? 0)
    }
}

@MainActor
private final class PhoneHost: ObservableObject {
    @Published var status = "Not connected. Pair automatically (or import a RemotePairing plist) and enable your loopback VPN."
    private let pairingPicker = PairingPicker()
    @Published var pairingActive = false
    @Published var pinRequested = false
    @Published var pairingCode: String?
    private let advertiser = PairingAdvertiser()
    private var pairingSession: UUID?
    private var pairingID: String?
    @Published var busy = false
    @Published var connected = false
    @Published var screen: UIImage?
    private var coordinates: [String: Any]?
    private let queue = DispatchQueue(label: "praefectus.phone-host")
    private var background = UIBackgroundTaskIdentifier.invalid
    private var pending: DispatchWorkItem?
    private var generation = UUID()
    private var authorizedUntil: Date?
    private var revoked = false
    private var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Praefectus", isDirectory: true)
    }

    func pickPairing() {
        guard !busy else { return }
        let opened = pairingPicker.present { [weak self] url in
            self?.importPairing(url)
            // The picker copy holds credentials; do not leave it in the app's temporary folder.
            try? FileManager.default.removeItem(at: url)
        }
        if !opened { status = "Could not open the file picker. Close and reopen the app, then try again." }
    }

    func importPairing(_ url: URL) {
        let granted = url.startAccessingSecurityScopedResource()
        defer { if granted { url.stopAccessingSecurityScopedResource() } }
        do {
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            store(pairing: try file.read(upToCount: 65537) ?? Data())
        } catch { status = "Could not import pairing while reading the file. No credentials were changed." }
    }

    /// Validates a pairing record and stores it in the device-only Keychain.
    /// Names only the failing step; never include file contents or error detail that could hold credentials.
    @discardableResult
    private func store(pairing data: Data) -> Bool {
        var stage = "checking the record size (maximum 64 KB)"
        do {
            guard !data.isEmpty, data.count <= 65536 else { throw HostError.unavailable }
            // Normalize binary plists to XML; the Rust bridge never logs credentials.
            stage = "parsing the property list"
            let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
            let xml = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            guard xml.count <= 65536, let pairing = String(data: xml, encoding: .utf8)
            else { throw HostError.unavailable }
            stage = "validating the pairing record (it must be a current RemotePairing record, not a lockdown plist)"
            _ = try bridge(["command": "validate_pairing", "pairing_plist": pairing])
            stage = "saving to the Keychain"
            try Credentials.save("pairing", xml)
            status = "Pairing stored in this device’s Keychain. Connect when the VPN is ready."
            return true
        } catch {
            status = "Could not import pairing while \(stage). No credentials were changed."
            return false
        }
    }

    // MARK: Automatic pairing
    // The Rust host connects to this iPhone's own RemotePairing service through the loopback VPN
    // (10.7.0.1:port), the owner types the 6-digit code iOS shows, and the host builds the record itself.

    func startAutoPairing(port: String) {
        guard !busy, !pairingActive else { return }
        if connected {
            status = "Tap Stop and revoke before pairing again."
            return
        }
        guard let port = UInt16(port), port > 0 else {
            status = "Enter the current RemotePairing port first."
            return
        }
        busy = true
        pairingActive = true
        pinRequested = false
        phoneBegin()
        let session = UUID()
        pairingSession = session
        pairingID = nil
        background = UIApplication.shared.beginBackgroundTask(withName: "Automatic pairing") { [weak self] in
            self?.endAutoPairing("Pairing stopped because iOS suspended the app. Keep Praefectus open and try again.")
        }
        status = "Starting automatic pairing through the loopback VPN…"
        queue.async { [weak self] in
            let result = Result { try bridge(["command": "start_local_pairing", "port": Int(port)]) }
            DispatchQueue.main.async {
                guard let self, self.pairingSession == session else {
                    // Cancelled while starting: release the attempt the host just created.
                    if case .success(let data) = result, let id = data["identifier"] as? String {
                        DispatchQueue.global().async { _ = try? bridge(["command": "cancel_pairing", "identifier": id]) }
                    }
                    return
                }
                switch result {
                case .success(let data):
                    guard let id = data["identifier"] as? String else {
                        self.endAutoPairing("Could not start pairing.")
                        return
                    }
                    self.pairingID = id
                    self.status = "Connecting to this iPhone’s pairing service through the loopback VPN…"
                    self.pollAutoPairing(session)
                case .failure:
                    let tunnels = tunnelAddresses()
                    let found = tunnels.isEmpty ? "No VPN tunnel is active." : "Active tunnels: \(tunnels.joined(separator: ", "))."
                    self.endAutoPairing("Could not start pairing. It needs a loopback VPN tunnel with an address like 10.7.x.x (LocalDevVPN uses 10.7.1.1). \(found) Turn the VPN on, tap Stop and revoke if a session is open, then try again.")
                }
            }
        }
    }

    /// iOS 27 flow: this app advertises itself as a pairable host and shows a code; the owner picks the host
    /// in Developer Mode settings and types the code there. No VPN, port or Wi-Fi is involved.
    func startHostPairing() {
        guard !busy, !pairingActive else { return }
        if connected {
            status = "Tap Stop and revoke before pairing again."
            return
        }
        busy = true
        pairingActive = true
        pinRequested = false
        pairingCode = nil
        phoneBegin()
        let session = UUID()
        pairingSession = session
        pairingID = nil
        background = UIApplication.shared.beginBackgroundTask(withName: "Developer Mode pairing") { [weak self] in
            self?.endAutoPairing("Pairing stopped because iOS suspended the app. Switch between Settings and Praefectus quickly and try again.")
        }
        status = "Starting pairing…"
        queue.async { [weak self] in
            let result = Result { try bridge(["command": "start_pairing"]) }
            DispatchQueue.main.async {
                guard let self, self.pairingSession == session else {
                    // Cancelled while starting: release the attempt the host just created.
                    if case .success(let data) = result, let id = data["identifier"] as? String {
                        DispatchQueue.global().async { _ = try? bridge(["command": "cancel_pairing", "identifier": id]) }
                    }
                    return
                }
                switch result {
                case .success(let data):
                    guard let id = data["identifier"] as? String, let port = data["port"] as? Int,
                          let txt = data["txt"] as? [String: String] else {
                        self.endAutoPairing("Could not start pairing.")
                        return
                    }
                    self.pairingID = id
                    self.advertiser.onFailure = { [weak self] code in
                        self?.endAutoPairing("Could not publish the pairing service (error \(code)). Allow Local Network access for Praefectus in Settings, then try again.")
                    }
                    self.advertiser.publish(name: id, port: port, txt: txt)
                    let host = txt["name"] ?? "Praefectus"
                    self.status = "Open Settings → Privacy & Security → Developer Mode and choose “\(host)”. The code to enter there appears here."
                    self.pollAutoPairing(session)
                case .failure:
                    self.endAutoPairing("Could not start pairing. Tap Stop and revoke if a session is open, then try again.")
                }
            }
        }
    }

    func submitPairingPin(_ pin: String) {
        guard pinRequested, let id = pairingID, let session = pairingSession else { return }
        guard pin.utf8.count == 6, pin.utf8.allSatisfy({ (48...57).contains($0) }) else {
            status = "The pairing code must be exactly 6 digits."
            return
        }
        pinRequested = false
        status = "Verifying the code with the iPhone…"
        queue.async { [weak self] in
            let result = Result { try bridge(["command": "submit_local_pairing_pin", "identifier": id, "pin": pin]) }
            DispatchQueue.main.async {
                guard let self, self.pairingSession == session else { return }
                if case .failure = result {
                    self.endAutoPairing("The code could not be submitted. Tap the pairing button to start again.")
                }
            }
        }
    }

    func cancelAutoPairing() {
        guard pairingActive else { return }
        endAutoPairing("Pairing cancelled.")
    }

    private func pollAutoPairing(_ session: UUID) {
        guard pairingSession == session, let id = pairingID else { return }
        queue.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            let result = Result { try bridge(["command": "poll_pairing", "identifier": id]) }
            DispatchQueue.main.async {
                guard let self, self.pairingSession == session else { return }
                switch result {
                case .success(let update): self.handlePairingUpdate(update, session: session)
                case .failure:
                    self.endAutoPairing("Pairing stopped unexpectedly. Check the loopback VPN and the RemotePairing port, then try again.")
                }
            }
        }
    }

    private func handlePairingUpdate(_ update: [String: Any], session: UUID) {
        if let record = update["record"] as? String {
            finishAutoPairing(record)
        } else if update["expired"] as? Bool == true {
            endAutoPairing("Pairing timed out after 90 seconds. Tap the pairing button to try again.")
        } else if let rejection = update["rejection"] as? [String: Any] {
            let reason = rejection["reason"] as? String ?? "unknown"
            let retry = (rejection["retry_after_seconds"] as? Int).map { " Try again in \($0) seconds." } ?? ""
            endAutoPairing("The iPhone rejected pairing (\(reason)).\(retry)")
        } else if let failure = update["failure"] as? [String: Any] {
            let stage = failure["stage"] as? String ?? "an unknown step"
            let reason = failure["reason"] as? String ?? "unknown"
            endAutoPairing("Pairing failed during \(stage) (\(reason)). Check that the loopback VPN is on and the RemotePairing port is current.")
        } else {
            if let code = update["pin"] as? String {
                pairingCode = code
                status = "Enter the code shown below in Developer Mode settings. It expires within 90 seconds of starting."
            } else if update["pin_required"] as? Bool == true {
                pinRequested = true
                status = "Enter the 6-digit pairing code that iOS is showing, then tap Submit code."
            } else if update["handshake"] as? Bool == true {
                status = "Handshake accepted. Waiting for the iPhone to ask for its pairing code…"
            } else if update["connected"] as? Bool == true {
                status = pairingCode == nil && !pinRequested
                    ? "Connected. Starting the handshake…"
                    : status
            }
            pollAutoPairing(session)
        }
    }

    private func finishAutoPairing(_ hex: String) {
        // The host already dropped the attempt when it returned the record, so only local state is reset.
        resetAutoPairing()
        guard let record = Data(hex: hex) else {
            status = "The iPhone returned a pairing record that could not be read. Try pairing again."
            return
        }
        if store(pairing: record) {
            status = "Paired automatically. The record is in this device’s Keychain. Tap Connect to this iPhone."
        }
    }

    private func resetAutoPairing() {
        pairingSession = nil
        pairingID = nil
        pairingActive = false
        pinRequested = false
        pairingCode = nil
        advertiser.onFailure = nil
        advertiser.stop()
        busy = false
        endBackgroundTask()
    }

    private func endAutoPairing(_ message: String) {
        let id = pairingID
        resetAutoPairing()
        if let id { queue.async { _ = try? bridge(["command": "cancel_pairing", "identifier": id]) } }
        status = message
    }

    func connect(port: String) {
        guard !busy else { return }
        connected = false
        authorizedUntil = nil
        coordinates = nil
        screen = nil
        do {
            guard let port = UInt16(port), port > 0,
                  let data = Credentials.load("pairing"), let pairing = String(data: data, encoding: .utf8)
            else { throw HostError.unavailable }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
            let key = try Credentials.signingKey()
            let path = directory.path
            run(delay: 0) {
                _ = try bridge(["command": "connect", "port": port, "pairing_plist": pairing,
                    "public_key": key.publicKey.rawRepresentation.hex, "directory": path])
                return ("Connected. Local session execution is enabled for 15 minutes without per-action approval.", nil, true)
            }
        } catch { status = "A pairing record and valid RemotePairing port are required." }
    }

    func observe() {
        run(delay: 3) {
            let coordinates = try bridge(["command": "observe"])
            return ("Screen captured. Targets expire after 30 seconds; changed screens are rejected.", coordinates, nil)
        }
    }

    func discover() {
        run(delay: 0) {
            let result = try bridge(["command": "discover"])
            let apps = result["applications"] as? [String] ?? []
            let session = result["session"] as? [String: Any] ?? [:]
            let services = session["services"] as? [String] ?? []
            return ("Discovered \(services.count) services and \(apps.count) apps. Native input advertised: \(session["native_input"] as? Bool ?? false).", nil, nil)
        }
    }

    // The host's session lease permits signing; the executor never owns that policy.
    func authorize(operation: String, x: String, y: String, endX: String, endY: String, text: String) {
        do {
            guard connected, let authorizedUntil, authorizedUntil > Date() else {
                revoke()
                status = "Session authorization expired. Reconnect to enable execution."
                return
            }
            let action: [String: Any]
            var target: [String: Any] = ["kind": "none"]
            if operation != "Launch app" { target = try point(x, y) }
            switch operation {
            case "Tap": action = ["kind": "click", "button": "left", "count": 1, "allow_coordinate_fallback": false]
            case "Swipe": action = ["kind": "drag", "button": "left", "to": try point(endX, endY)]
            case "Scroll down": action = ["kind": "scroll", "direction": "down", "amount": 1]
            case "Paste text": action = ["kind": "paste", "text": text]
            case "Home": action = ["kind": "press", "key": "home", "count": 1, "delay_ms": NSNull()]
            default: action = ["kind": "application", "operation": "launch", "name": text]
            }
            let key = try Credentials.signingKey()
            run(delay: 3) {
                guard authorizedUntil > Date() else { throw HostError.unavailable }
                let prepared = try bridge(["command": "prepare", "action": action, "target": target,
                    "not_after_ms": Int64(authorizedUntil.timeIntervalSince1970 * 1000)])
                guard var request = prepared["request"] as? [String: Any],
                      var authority = request["authority"] as? [String: Any],
                      let encoded = prepared["signing_bytes"] as? String, let bytes = Data(hex: encoded)
                else { throw HostError.unavailable }
                authority["signature"] = try key.signature(for: bytes).hex
                request["authority"] = authority
                let report = try bridge(["command": "execute", "request": request])
                let acknowledgements = report["acknowledgements"] as? [[String: Any]] ?? []
                let state = acknowledgements.last?["state"] as? [String: Any] ?? [:]
                let terminal = state["terminal"] as? [String: Any] ?? [:]
                let kind = terminal["kind"] as? String ?? "unknown"
                return ("Result: \(kind). Success is unverified delivery, not proof of the intended app effect. Never automatically retry an unknown outcome.", nil, nil)
            }
        } catch { status = "Observe first and choose valid screenshot pixel coordinates." }
    }

    private func point(_ x: String, _ y: String) throws -> [String: Any] {
        guard let coordinates, let x = Int(x), let y = Int(y),
              let displays = coordinates["displays"] as? [[String: Any]], let display = displays.first,
              let width = display["width"] as? Int, let height = display["height"] as? Int,
              (0..<width).contains(x), (0..<height).contains(y) else { throw HostError.unavailable }
        return ["kind": "coordinates", "x": x, "y": y, "display_id": "iphone-primary",
            "display_geometry_hash": coordinates["display_geometry_hash"]!,
            "snapshot_id": coordinates["snapshot_id"]!, "snapshot_content_hash": coordinates["snapshot_content_hash"]!]
    }

    func cancel() {
        phoneCancel()
        status = "Stop requested. If dispatch began, inspect the phone before retrying."
    }

    func revoke() {
        cancelAutoPairing()
        cancel()
        revoked = true
        authorizedUntil = nil
        connected = false
        coordinates = nil
        screen = nil
        queue.async { _ = try? bridge(["command": "disconnect"]) }
        status = "Session revoked. Inspect any interrupted effect before reconnecting."
    }

    /// Explains a failed operation. A stage between 1 and 6 means a connection attempt stopped at that step.
    private static func failureMessage(stage: Int) -> String {
        let steps = [
            1: "reaching the phone’s pairing service at 10.7.0.1. Check that the loopback VPN is on and that the RemotePairing port is current",
            2: "the RemotePairing handshake",
            3: "verifying the stored pairing. If this repeats, pair again",
            4: "opening the developer tunnel",
            5: "finding developer services. Check that the developer disk image is mounted",
            6: "opening the screen capture service",
        ]
        guard let step = steps[stage] else {
            return "Operation unavailable. Verify VPN, pairing, developer image and services; reconnect after a transport failure."
        }
        let tunnelActive = tunnelAddresses().contains { $0.contains(" 10.7.") }
        let vpn = stage == 1 && !tunnelActive ? " No loopback VPN tunnel (10.7.x.x) is active right now: turn on LocalDevVPN first." : ""
        return "Connection failed while \(step).\(vpn)"
    }

    private func endBackgroundTask() {
        let task = background
        background = .invalid
        if task != .invalid { UIApplication.shared.endBackgroundTask(task) }
    }

    private func run(delay: TimeInterval, _ work: @escaping () throws -> (String, [String: Any]?, Bool?)) {
        guard !busy else { return }
        busy = true
        revoked = false
        phoneBegin()
        generation = UUID()
        let id = generation
        background = UIApplication.shared.beginBackgroundTask(withName: "One authorized phone operation") { [weak self] in
            self?.revoke()
            self?.endBackgroundTask()
        }
        status = delay > 0 ? "Switch to the target app now. Running in 3 seconds…" : "Connecting to phone services…"
        // A cancelled delay still runs to completion with a cancelled token.
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let result = Result { try work() }
            DispatchQueue.main.async {
                guard self.generation == id else { return }
                self.busy = false
                self.pending = nil
                switch self.revoked ? .failure(HostError.unavailable) : result {
                case .success(let (message, coordinates, connected)):
                    self.status = message
                    if let connected {
                        self.connected = connected
                        self.authorizedUntil = connected ? Date().addingTimeInterval(15 * 60) : nil
                    }
                    if let coordinates {
                        self.coordinates = coordinates
                        self.screen = UIImage(contentsOfFile: self.directory.appendingPathComponent("screen.png").path)
                    }
                case .failure:
                    self.status = Self.failureMessage(stage: Int(phoneStage()))
                }
                self.endBackgroundTask()
            }
        }
        pending = item
        queue.asyncAfter(deadline: .now() + delay, execute: item)
    }
}

@main
struct PraefectusPhoneApp: App {
    var body: some Scene { WindowGroup { PhoneView() } }
}

private struct PhoneView: View {
    @StateObject private var host = PhoneHost()
    @State private var port = "49152"
    @State private var pairingPin = ""
    @State private var operation = "Tap"
    @State private var x = ""
    @State private var y = ""
    @State private var endX = ""
    @State private var endY = ""
    @State private var text = ""
    @State private var confirmEachAction = false
    @State private var confirming = false
    var body: some View {
        NavigationStack {
            Form {
                Section("Experimental · CoreDevice") {
                    Text("Requires real device pairing, a mounted developer image and a loopback VPN. No computer relay runs during an operation.")
                    Text("Physical-device control has not been verified.").font(.caption)
                    Text(host.status).accessibilityIdentifier("phone-status")
                }
                Section("Device setup") {
                    Button("Pair via Developer Mode (iOS 27, no Wi-Fi needed)") { host.startHostPairing() }
                        .disabled(host.busy || host.connected)
                    Button("Pair through loopback VPN") { host.startAutoPairing(port: port) }
                        .disabled(host.busy || host.connected)
                    if host.pairingActive {
                        if let code = host.pairingCode {
                            LabeledContent("Pairing code") {
                                Text(code).font(.system(.title, design: .monospaced)).bold()
                            }
                        }
                        if host.pinRequested {
                            TextField("6-digit pairing code", text: $pairingPin).keyboardType(.numberPad)
                                .textContentType(.oneTimeCode).autocorrectionDisabled()
                            Button("Submit code") {
                                host.submitPairingPin(pairingPin)
                                pairingPin = ""
                            }.disabled(pairingPin.utf8.count != 6)
                        }
                        Button("Cancel pairing", role: .destructive) { host.cancelAutoPairing() }
                    }
                    Button("Import pairing plist") { host.pickPairing() }.disabled(host.busy)
                    LabeledContent("RemotePairing port") {
                        TextField("Port", text: $port).keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing).accessibilityLabel("RemotePairing port")
                    }
                    Button("Connect to this iPhone") { host.connect(port: port) }.disabled(host.busy)
                    Button("Discover services and apps") { host.discover() }.disabled(host.busy || !host.connected)
                }
                Section("Observe") {
                    Button("Observe after 3 seconds") { host.observe() }.disabled(host.busy || !host.connected)
                    if let image = host.screen { Image(uiImage: image).resizable().scaledToFit().accessibilityLabel("Last device screenshot") }
                    Text("Switch to the target app during the delay. Return here to select pixels, then switch back during the action delay. Screens must still match.").font(.caption)
                }
                Section("Session execution") {
                    Text("Connecting enables local execution for 15 minutes. Each request is still host-signed. Stop and revoke ends the session.").font(.caption)
                    Toggle("Confirm each action", isOn: $confirmEachAction).disabled(host.busy)
                    Picker("Operation", selection: $operation) {
                        ForEach(["Tap", "Swipe", "Scroll down", "Paste text", "Home", "Launch app"], id: \.self) { Text($0) }
                    }.accessibilityIdentifier("operation-picker")
                    if operation != "Launch app" {
                        TextField("X (screenshot pixels)", text: $x).keyboardType(.numberPad)
                        TextField("Y (screenshot pixels)", text: $y).keyboardType(.numberPad)
                    }
                    if operation == "Swipe" {
                        TextField("End X", text: $endX).keyboardType(.numberPad)
                        TextField("End Y", text: $endY).keyboardType(.numberPad)
                    }
                    if operation == "Paste text" || operation == "Launch app" {
                        TextField(operation == "Launch app" ? "Bundle identifier" : "Text to paste (replaces clipboard)", text: $text)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                    }
                    Button("Run after 3 seconds") {
                        if confirmEachAction { confirming = true }
                        else { execute() }
                    }.disabled(host.busy || !host.connected)
                    Text("Per-action confirmation is off by default. The host signs within the active session using a device-only Keychain key; it is not an autonomous AI planner.").font(.caption)
                }
                Button("Stop and revoke", role: .destructive) { host.revoke() }.disabled(!host.busy && !host.connected)
            }
            .navigationTitle("Praefectus iPhone")
            .confirmationDialog("Run this action?", isPresented: $confirming, titleVisibility: .visible) {
                Button("Authorize this action") { execute() }
            }
        }
    }

    private func execute() {
        host.authorize(operation: operation, x: x, y: y, endX: endX, endY: endY, text: text)
    }
}
