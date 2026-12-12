import AppKit

struct CommandFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

func execute(_ program: String, _ arguments: [String]) throws -> String {
    let process = Process()
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: program)
    process.arguments = arguments
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let contents = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    let text = String(decoding: contents, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    if process.terminationStatus != 0 {
        throw CommandFailure(message: text.isEmpty ? "The command did not complete." : text)
    }
    return text
}

struct Endpoint {
    let address: String
    let port: UInt16

    init(_ text: String) throws {
        let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: ":")
        if parts.count == 2, let port = UInt16(parts[1]), port > 0, String(port) == parts[1] {
            let tokens = parts[0].components(separatedBy: ".")
            let octets = tokens.compactMap(UInt8.init)
            if tokens.count == 4, octets.count == 4,
               octets.map(String.init) == tokens,
               octets[0] > 0, octets[0] != 127, octets[0] < 224,
               !(octets[0] == 169 && octets[1] == 254) {
                self.address = parts[0]
                self.port = port
                return
            }
        }
        throw CommandFailure(message: "Enter a numeric IPv4 address and port from your VPN profile, such as 192.0.2.10:1194.")
    }
}

@MainActor
final class GuardApp: NSObject, NSApplicationDelegate {
    private let tool = "/usr/local/sbin/vpn-guard"
    private let files = FileManager.default
    private let summary = NSTextField(wrappingLabelWithString: "")
    private var window: NSWindow!
    private var actions: [NSButton] = []
    private var busy = false
    private var staged: Bool { files.isExecutableFile(atPath: tool) }

    private var bundleFiles: URL {
        Bundle.main.resourceURL!.appendingPathComponent("guard", isDirectory: true)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 510, height: 285),
                          styleMask: [.titled, .closable, .miniaturizable],
                          backing: .buffered, defer: false)
        window.title = "VPN Guard Setup"
        let title = NSTextField(labelWithString: "VPN Guard")
        title.font = .systemFont(ofSize: 27, weight: .semibold)
        summary.font = .systemFont(ofSize: 14)
        summary.preferredMaxLayoutWidth = 455
        let install = button("Set Up VPN Guard", #selector(setup))
        install.keyEquivalent = "\r"
        let trial = button("Start Safety Trial", #selector(startTrial))
        let stop = button("Restore Internet", #selector(restore))
        let verify = button("Keep Protection…", #selector(confirm))
        actions = [install, trial, stop, verify]
        let content = NSStackView(views: [title, summary, NSStackView(views: [install, trial]),
                                         NSStackView(views: [stop, verify])])
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 17
        content.translatesAutoresizingMaskIntoConstraints = false
        let view = NSView()
        view.addSubview(content)
        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 25),
            content.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -25),
            content.topAnchor.constraint(equalTo: view.topAnchor, constant: 25),
            summary.widthAnchor.constraint(lessThanOrEqualToConstant: 455)
        ])
        window.contentView = view
        refresh()
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func button(_ label: String, _ action: Selector) -> NSButton {
        NSButton(title: label, target: self, action: action)
    }

    private func refresh() {
        summary.stringValue = staged ? "VPN Guard is installed. Start a timed trial or restore normal access here." :
            "Connect your VPN, then choose Set Up VPN Guard. The app checks the tunnel before asking for the VPN server."
        for (index, action) in actions.enumerated() {
            action.isEnabled = !busy && (index == 0 ? !staged : staged)
        }
    }

    private func dialog(_ title: String, _ message: String, primary: String = "OK",
                        secondary: String? = nil) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: primary)
        if let secondary { alert.addButton(withTitle: secondary) }
        return alert
    }

    private func privileged(_ executable: String, _ args: [String]) throws -> String {
        let script = """
        on run argv
            set cmd to quoted form of item 1 of argv
            repeat with arg in rest of argv
                set cmd to cmd & space & quoted form of (contents of arg)
            end repeat
            do shell script cmd with administrator privileges
        end run
        """
        return try execute("/usr/bin/osascript", ["-e", script, executable] + args)
    }

    @objc private func setup() {
        do {
            let result = try execute(bundleFiles.appendingPathComponent("setup.sh").path, ["--detect"])
            let fields = result.split(separator: "\n").map(String.init)
            guard fields.count == 3 else { throw CommandFailure(message: "The connected VPN could not be identified.") }
            let prompt = dialog("VPN server details", "Detected \(fields[1]). Enter the server address and port from your VPN profile.",
                                primary: "Install", secondary: "Cancel")
            let address = NSTextField(string: "")
            address.placeholderString = "192.0.2.10:1194"
            address.widthAnchor.constraint(equalToConstant: 245).isActive = true
            let transport = NSPopUpButton()
            transport.addItems(withTitles: ["UDP", "TCP"])
            let inputs = NSStackView(views: [address, transport])
            inputs.orientation = .vertical
            inputs.alignment = .leading
            inputs.spacing = 8
            prompt.accessoryView = inputs
            prompt.window.initialFirstResponder = address
            guard prompt.runModal() == .alertFirstButtonReturn else { return }
            let endpoint = try Endpoint(address.stringValue)
            let proto = transport.indexOfSelectedItem == 0 ? "udp" : "tcp"
            let temporary = files.temporaryDirectory.appendingPathComponent("vpn-guard-\(UUID())", isDirectory: true)
            try files.createDirectory(at: temporary, withIntermediateDirectories: false,
                                      attributes: [.posixPermissions: 0o700])
            defer { try? files.removeItem(at: temporary) }
            let config = temporary.appendingPathComponent("vpn-guard.conf")
            let text = """
            service_uuid=\(fields[0])
            endpoint_ipv4=\(endpoint.address)
            endpoint_port=\(endpoint.port)
            endpoint_protocol=\(proto)
            tunnel_ipv4=\(fields[2])

            """
            try text.write(to: config, atomically: true, encoding: .utf8)
            _ = try privileged(bundleFiles.appendingPathComponent("bin/vpn-guard").path, ["install", config.path])
            refresh()
        } catch {
            _ = dialog("Setup stopped", error.localizedDescription).runModal()
            refresh()
        }
    }

    private func action(_ title: String, _ args: [String]) {
        busy = true
        refresh()
        defer { busy = false; refresh() }
        do {
            _ = dialog(title, try privileged(tool, args)).runModal()
        } catch {
            _ = dialog("VPN Guard could not complete the action", error.localizedDescription).runModal()
        }
    }

    @objc private func startTrial() {
        let alert = dialog("Start the 10-minute trial?", "This changes the system firewall and may interrupt your connection. Use a local console. VPN Guard rolls back an unconfirmed trial automatically.",
                           primary: "Start Trial", secondary: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn {
            action("Trial started", ["enable", "--approve-live"])
        }
    }

    @objc private func restore() {
        let alert = dialog("Restore normal internet access?", "This removes VPN Guard's firewall policy.",
                           primary: "Restore", secondary: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn {
            action("VPN Guard disabled", ["rollback"])
        }
    }

    @objc private func confirm() {
        let alert = dialog("Keep protection after testing?", "Use this only after verifying the physical-egress checks in the acceptance guide.",
                           primary: "I verified the capture", secondary: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn {
            action("Protection kept", ["confirm", "--capture-verified"])
        }
    }
}

@main
struct VpnGuardLauncher {
    @MainActor
    static func main() {
        let application = NSApplication.shared
        let delegate = GuardApp()
        application.setActivationPolicy(.regular)
        application.delegate = delegate
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}
