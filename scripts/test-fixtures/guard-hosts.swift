import Foundation

@main struct GuardHostsFixture {
    static func main() throws {
        let data = Data(CommandLine.arguments[1].utf8)
        let requests = try JSONSerialization.jsonObject(with: data) as! [[String: Any]]
        let results: [[String: Any]] = requests.map { request in
            do {
                let json = try JSONSerialization.data(withJSONObject: request["domains"]!)
                let blocked = request["blocked"] as! Bool
                let domains = try guardDomains(String(data: json, encoding: .utf8)!, blocked: blocked)
                let content = try renderGuardHosts(request["content"] as! String, domains: domains, blocked: blocked)
                return ["ok": true, "content": content]
            } catch { return ["ok": false] }
        }
        print(String(data: try JSONSerialization.data(withJSONObject: results), encoding: .utf8)!)
    }
}
