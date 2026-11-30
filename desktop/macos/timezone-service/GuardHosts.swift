import Foundation
import Darwin

let guardStartMarker = "# >>> EnvGuardCC Local Guard START"
let guardEndMarker = "# <<< EnvGuardCC Local Guard END"

func guardDomains(_ json: String, blocked: Bool) throws -> [String] {
    guard json.utf8.count <= 65536, let data = json.data(using: .utf8),
          let domains = try JSONSerialization.jsonObject(with: data) as? [String],
          domains.count <= 256, blocked || domains.isEmpty else {
        throw NSError(domain: "GuardHosts", code: 1)
    }
    for domain in domains {
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard domain.utf8.count <= 253, labels.count >= 2,
              domain.range(of: "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$", options: .regularExpression) != nil,
              labels.allSatisfy({ $0.utf8.count <= 63 }),
              !["localhost", "lan", "local"].contains(String(labels.last!)),
              domain != "home.arpa", !domain.hasSuffix(".home.arpa"),
              !labels.allSatisfy({ $0.allSatisfy({ $0.isNumber }) }) else {
            throw NSError(domain: "GuardHosts", code: 2, userInfo: [NSLocalizedDescriptionKey: "Invalid public hostname"])
        }
    }
    var seen = Set<String>()
    return domains.filter { seen.insert($0).inserted }
}

// Only EnvGuardCC-owned blocks may be changed; all other bytes remain intact.
func renderGuardHosts(_ content: String, domains: [String], blocked: Bool) throws -> String {
    let patterns = [
        #"(?m)^# >>> EnvGuardCC Local Guard START[ \t]*\r?\n(?:(?!^# [<>]{3} EnvGuardCC )[^\n]*\n)*^# <<< EnvGuardCC Local Guard END[ \t]*(?:\r?\n|$)"#,
        #"(?m)^# >>> EnvGuardCC fail-closed \(([\w-]+)\) >>>[ \t]*\r?\n(?:(?!^# [<>]{3} EnvGuardCC )[^\n]*\n)*^# <<< EnvGuardCC fail-closed \(\1\) <<<[ \t]*(?:\r?\n|$)"#,
    ]
    var cleaned = content
    for pattern in patterns {
        let regex = try NSRegularExpression(pattern: pattern)
        cleaned = regex.stringByReplacingMatches(in: cleaned, range: NSRange(cleaned.startIndex..., in: cleaned), withTemplate: "")
    }
    if !blocked { return cleaned }
    let eol = content.contains("\r\n") ? "\r\n" : "\n"
    // Swift treats CRLF as one grapheme; hasSuffix("\n") misses that case.
    let separator = cleaned.isEmpty || cleaned.utf8.last == 10 ? "" : eol
    let lines = [guardStartMarker] + domains.flatMap { ["0.0.0.0 " + $0, ":: " + $0] } + [guardEndMarker]
    return cleaned + separator + lines.joined(separator: eol) + eol
}

// The XPC request supplies validated hostnames only, never a path, file contents,
// executable or shell command. Write atomically in the root-owned /private/etc.
func configureGuardHosts(blocked: Bool, domainsJSON: String) throws {
    let domains = try guardDomains(domainsJSON, blocked: blocked)
    let hosts = "/private/etc/hosts"
    guard rootOwned("/private/etc", directory: true), rootOwned(hosts) else {
        throw NSError(domain: "GuardHosts", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid hosts ownership or file type"])
    }
    var before = stat()
    guard lstat(hosts, &before) == 0, before.st_nlink == 1 else { throw NSError(domain: "GuardHosts", code: 4) }
    let original = try String(contentsOfFile: hosts, encoding: .utf8)
    let updated = try renderGuardHosts(original, domains: domains, blocked: blocked)
    if updated == original { return }
    let temporary = "/private/etc/.envguardcc-hosts-" + UUID().uuidString
    let descriptor = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    defer { try? handle.close(); try? FileManager.default.removeItem(atPath: temporary) }
    try handle.write(contentsOf: Data(updated.utf8))
    guard fchown(descriptor, before.st_uid, before.st_gid) == 0,
          fchmod(descriptor, before.st_mode & 0o777) == 0,
          fsync(descriptor) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    var current = stat()
    guard lstat(hosts, &current) == 0, current.st_ino == before.st_ino, current.st_size == before.st_size,
          current.st_mtimespec.tv_sec == before.st_mtimespec.tv_sec,
          current.st_mtimespec.tv_nsec == before.st_mtimespec.tv_nsec else {
        throw NSError(domain: "GuardHosts", code: 5, userInfo: [NSLocalizedDescriptionKey: "Hosts changed concurrently; retry required"])
    }
    guard rename(temporary, hosts) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    try fixedCommand("/usr/bin/dscacheutil", ["-flushcache"])
    try fixedCommand("/usr/bin/killall", ["-HUP", "mDNSResponder"])
}
