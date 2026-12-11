import Foundation
import Darwin

func output(_ state: String, _ detail: String, ok: Bool = true) {
    let data = try! JSONSerialization.data(withJSONObject: ["state": state, "detail": detail, "ok": ok, "protocol": 2], options: [.sortedKeys])
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([10]))
}

private final class FinishGate: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false

    func tryEnter() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !finished else { return false }
        finished = true
        return true
    }
}

@main struct Bridge {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let action = args.first, ["status", "set", "guard", "uninstall"].contains(action) else {
            output("invalid", "Unsupported action", ok: false); exit(1)
        }
        if action == "set" && (args.count != 3 || !validZone(args[1]) || !["true", "false"].contains(args[2])) {
            output("invalid", "Invalid timezone request", ok: false); exit(1)
        }
        if action == "guard" && (args.count != 3 || !["true", "false"].contains(args[1]) || (try? guardDomains(args[2], blocked: args[1] == "true")) == nil) {
            output("invalid", "Invalid hosts guard request", ok: false); exit(1)
        }
        guard FileManager.default.fileExists(atPath: installedDaemon) else {
            output("notInstalled", "Timezone service is not installed", ok: action == "status"); exit(action == "status" ? 0 : 1)
        }
        guard rootOwned("/Library/PrivilegedHelperTools", directory: true), rootOwned("/Library/LaunchDaemons", directory: true),
              rootOwned(installedDaemon), rootOwned(installedPlist), let requirement = try? codeRequirement(installedDaemon) else {
            output("unavailable", "Installed service ownership or signature is invalid", ok: false); exit(1)
        }
        let connection = NSXPCConnection(machServiceName: serviceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: TimezoneServiceProtocol.self)
        connection.setCodeSigningRequirement(requirement)
        connection.resume()
        let finishQueue = DispatchQueue(label: "timezone-bridge-finish")
        let gate = FinishGate()
        let finish: (String, String, Bool, Int32, Bool) -> Void = { state, detail, ok, exitCode, invalidate in
            finishQueue.async {
                guard gate.tryEnter() else { return }
                output(state, detail, ok: ok)
                if invalidate { connection.invalidate() }
                exit(exitCode)
            }
        }
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
            finish("updateRequired", "Service unavailable or this build needs administrator approval again", false, 1, true)
        } as! TimezoneServiceProtocol
        let reply: (Bool, String) -> Void = { success, detail in
            finish(success ? (action == "uninstall" ? "notInstalled" : "ready") : "unavailable", detail, success, success ? 0 : 1, true)
        }
        switch action {
        case "status": proxy.ping(withReply: reply)
        case "set": proxy.configure(args[1], automatic: args[2] == "true", withReply: reply)
        case "guard": proxy.configureHosts(args[1] == "true", domainsJSON: args[2], withReply: reply)
        default: proxy.uninstall(withReply: reply)
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 55) {
            finish("unavailable", "Timezone service did not respond", false, 1, true)
        }
        dispatchMain()
    }
}
