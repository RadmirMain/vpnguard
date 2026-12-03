import Foundation

public struct ServerProfile: Codable, Identifiable, Equatable {
    public let id: String
    public let name: String
    public let `protocol`: String
    public let host: String
    public let port: Int
    public let transport: String
    public let security: String
    public let sni: String?
    public let flow: String?
    public let allowInsecure: Bool
    public let isActive: Bool

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case `protocol` = "protocol"
        case host
        case port
        case transport
        case security
        case sni
        case flow
        case allowInsecure
        case isActive
    }

    public init(
        id: String,
        name: String,
        protocol: String = "vless",
        host: String,
        port: Int,
        transport: String,
        security: String,
        sni: String? = nil,
        flow: String? = nil,
        allowInsecure: Bool = false,
        isActive: Bool = false
    ) {
        self.id = id
        self.name = name
        let cleanProto = `protocol`.trimmingCharacters(in: .whitespacesAndNewlines)
        self.protocol = cleanProto.isEmpty ? "vless" : cleanProto
        self.host = host
        self.port = port
        self.transport = transport
        self.security = security
        self.sni = sni
        self.flow = flow
        self.allowInsecure = allowInsecure
        self.isActive = isActive
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        let rawProto = try container.decodeIfPresent(String.self, forKey: .protocol)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.protocol = rawProto.isEmpty ? "vless" : rawProto
        self.host = try container.decode(String.self, forKey: .host)
        self.port = try container.decode(Int.self, forKey: .port)
        self.transport = try container.decode(String.self, forKey: .transport)
        self.security = try container.decode(String.self, forKey: .security)
        self.sni = try container.decodeIfPresent(String.self, forKey: .sni)
        self.flow = try container.decodeIfPresent(String.self, forKey: .flow)
        self.allowInsecure = try container.decodeIfPresent(Bool.self, forKey: .allowInsecure) ?? false
        self.isActive = try container.decodeIfPresent(Bool.self, forKey: .isActive) ?? false
    }
}

public struct ImportVlessResponse: Codable {
    public let status: String
    public let server: ServerProfile?
    public let message: String?
}

public struct ServerPingResult: Codable, Identifiable, Equatable {
    public let id: String
    public let name: String
    public let host: String
    public let ip: String?
    public let port: Int
    public let latencyMs: Int?
    public let reachable: Bool
    public let error: String?
}

public struct UpdateCheckResult: Codable, Equatable {
    public let updateAvailable: Bool
    public let backendUpdateNeeded: Bool
    public let frontendUpdateNeeded: Bool
    public let remoteAheadCount: Int
    public let localDirty: Bool
    public let headCommit: String
    public let installedBackendHash: String
    public let currentBackendHash: String
    public let installedFrontendHash: String
    public let currentFrontendHash: String
    public let fetchFailed: Bool?
}

public struct VlessParsedPreview: Equatable {
    public let name: String
    public let `protocol`: String
    public let host: String
    public let port: Int
    public let transport: String
    public let security: String
    public let sni: String
    public let flow: String
    public let allowInsecure: Bool

    public init(
        name: String,
        protocol: String = "vless",
        host: String,
        port: Int,
        transport: String,
        security: String,
        sni: String,
        flow: String,
        allowInsecure: Bool = false
    ) {
        self.name = name
        self.protocol = `protocol`
        self.host = host
        self.port = port
        self.transport = transport
        self.security = security
        self.sni = sni
        self.flow = flow
        self.allowInsecure = allowInsecure
    }
}

public enum VlessParseError: LocalizedError, Equatable {
    case invalid(String)
    
    public var errorDescription: String? {
        switch self {
        case .invalid(let msg): return msg
        }
    }
}

public enum VlessPreviewParser {
    public static func parse(uri: String) -> Result<VlessParsedPreview, VlessParseError> {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{") {
            return parseJson(jsonString: trimmed)
        }
        guard trimmed.hasPrefix("vless://") else {
            return .failure(.invalid("Вставьте vless:// ссылку или JSON-конфиг сервера"))
        }

        // Split #remark
        let hashParts = trimmed.components(separatedBy: "#")
        let beforeHash = hashParts[0]
        let rawRemark = hashParts.count > 1 ? hashParts.dropFirst().joined(separator: "#") : ""
        let remark = rawRemark.removingPercentEncoding?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        // Split ?query
        let queryParts = beforeHash.components(separatedBy: "?")
        let mainPart = queryParts[0]
        let queryString = queryParts.count > 1 ? queryParts.dropFirst().joined(separator: "?") : ""

        // Parse query params
        var params: [String: String] = [:]
        for item in queryString.components(separatedBy: "&") {
            let pair = item.components(separatedBy: "=")
            if pair.count >= 2 {
                let key = pair[0].lowercased()
                let val = pair.dropFirst().joined(separator: "=").removingPercentEncoding ?? pair[1]
                params[key] = val
            }
        }

        // UUID & host:port
        guard mainPart.count > 8 else {
            return .failure(.invalid("Слишком короткая ссылка VLESS"))
        }
        let afterScheme = String(mainPart.dropFirst(8))
        let atParts = afterScheme.components(separatedBy: "@")
        guard atParts.count == 2 else {
            return .failure(.invalid("Отсутствует разделитель '@' между UUID и адресом"))
        }

        let uuidStr = atParts[0].trimmingCharacters(in: .whitespacesAndNewlines)
        guard UUID(uuidString: uuidStr) != nil else {
            return .failure(.invalid("Некорректный UUID пользователя"))
        }

        let hostPortStr = atParts[1].trimmingCharacters(in: .whitespacesAndNewlines)
        var host = ""
        var port = 443

        if hostPortStr.hasPrefix("[") {
            let closeBracket = hostPortStr.components(separatedBy: "]:")
            if closeBracket.count == 2 {
                host = String(closeBracket[0].dropFirst())
                guard let parsedPort = Int(closeBracket[1].trimmingCharacters(in: .whitespacesAndNewlines)),
                      (1...65535).contains(parsedPort) else {
                    return .failure(.invalid("Некорректный порт (допустимо 1–65535)"))
                }
                port = parsedPort
            } else {
                host = hostPortStr.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            }
        } else {
            let hpParts = hostPortStr.components(separatedBy: ":")
            host = hpParts[0].trimmingCharacters(in: .whitespacesAndNewlines)
            if hpParts.count > 1 {
                guard let parsedPort = Int(hpParts[1].trimmingCharacters(in: .whitespacesAndNewlines)),
                      (1...65535).contains(parsedPort) else {
                    return .failure(.invalid("Некорректный порт (допустимо 1–65535)"))
                }
                port = parsedPort
            }
        }

        guard !host.isEmpty else {
            return .failure(.invalid("Адрес хоста не может быть пустым"))
        }

        let transport = (params["type"] ?? "tcp").lowercased()
        let security = (params["security"] ?? "none").lowercased()
        let sni = params["sni"] ?? params["servername"] ?? host
        let flow = params["flow"] ?? ""
        let allowInsecureVal = (params["allowinsecure"] ?? "0").lowercased()
        let allowInsecure = (security == "tls") && ["1", "true", "yes"].contains(allowInsecureVal)
        let name = remark.isEmpty ? "\(host):\(port)" : remark

        if security == "reality" {
            guard let pbk = params["pbk"] ?? params["publickey"], !pbk.isEmpty else {
                return .failure(.invalid("Для Reality требуется публичный ключ (pbk)"))
            }
        }

        return .success(VlessParsedPreview(
            name: name,
            protocol: "vless",
            host: host,
            port: port,
            transport: transport,
            security: security,
            sni: sni,
            flow: flow,
            allowInsecure: allowInsecure
        ))
    }

    public static func parseJson(jsonString: String) -> Result<VlessParsedPreview, VlessParseError> {
        guard let data = jsonString.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failure(.invalid("Невалидный JSON формат"))
        }

        let name = (root["remarks"] as? String) ?? (root["name"] as? String) ?? "Импортированный сервер"

        var outbounds = root["outbounds"] as? [[String: Any]] ?? []
        if outbounds.isEmpty, root["protocol"] != nil {
            outbounds = [root]
        }

        guard let proxyOut = outbounds.first(where: { out in
            let proto = (out["protocol"] as? String)?.lowercased() ?? ""
            let tag = (out["tag"] as? String)?.lowercased() ?? ""
            if proto == "freedom" || proto == "direct" || tag == "direct" { return false }
            return proto == "vless" || proto == "vmess" || proto == "trojan" || proto == "shadowsocks" || tag == "proxy"
        }) else {
            return .failure(.invalid("Не найден outbound прокси (vless/vmess/trojan/shadowsocks)"))
        }

        let proto = ((proxyOut["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()).flatMap { $0.isEmpty ? nil : $0 } ?? "vless"
        var host = ""
        var rawPort: Any? = 443
        var flow = ""

        let settings = proxyOut["settings"] as? [String: Any] ?? [:]
        if let vnext = settings["vnext"] as? [[String: Any]], let firstV = vnext.first {
            host = (firstV["address"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            rawPort = firstV["port"] ?? 443
            if let users = firstV["users"] as? [[String: Any]], let u = users.first {
                flow = (u["flow"] as? String) ?? ""
            }
        } else if let servers = settings["servers"] as? [[String: Any]], let firstS = servers.first {
            host = (firstS["address"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            rawPort = firstS["port"] ?? 443
        }

        let parsedPort: Int?
        if let intPort = rawPort as? Int {
            parsedPort = intPort
        } else if let strPort = rawPort as? String {
            parsedPort = Int(strPort.trimmingCharacters(in: .whitespacesAndNewlines))
        } else {
            parsedPort = nil
        }
        guard let port = parsedPort, (1...65535).contains(port) else {
            return .failure(.invalid("Некорректный порт (допустимо 1–65535)"))
        }

        guard !host.isEmpty else {
            return .failure(.invalid("В outbound отсутствует адрес сервера"))
        }

        let stream = proxyOut["streamSettings"] as? [String: Any] ?? [:]
        let transport = (stream["network"] as? String)?.lowercased() ?? "tcp"
        let security = (stream["security"] as? String)?.lowercased() ?? "none"

        var sni = host
        var allowInsecure = false
        if security == "reality", let r = stream["realitySettings"] as? [String: Any] {
            sni = (r["serverName"] as? String) ?? host
        } else if security == "tls", let t = stream["tlsSettings"] as? [String: Any] {
            sni = (t["serverName"] as? String) ?? host
            if let boolVal = t["allowInsecure"] as? Bool {
                allowInsecure = boolVal
            } else if let intVal = t["allowInsecure"] as? Int {
                allowInsecure = (intVal != 0)
            } else if let strVal = (t["allowInsecure"] as? String)?.lowercased() {
                allowInsecure = ["1", "true", "yes"].contains(strVal)
            }
        }

        return .success(VlessParsedPreview(
            name: name,
            protocol: proto,
            host: host,
            port: port,
            transport: transport,
            security: security,
            sni: sni,
            flow: flow,
            allowInsecure: allowInsecure
        ))
    }
}
