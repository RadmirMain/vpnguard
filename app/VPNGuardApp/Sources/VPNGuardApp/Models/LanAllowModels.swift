import Foundation

public struct LanHostEntry: Codable, Identifiable, Equatable {
    public var id: String { ip }
    public var ip: String
    public var label: String

    public init(ip: String, label: String = "") {
        self.ip = ip
        self.label = label
    }

    enum CodingKeys: String, CodingKey {
        case ip
        case label
    }
}

public struct LanAllowStatus: Codable, Equatable {
    public var enabled: Bool
    public var hosts: [LanHostEntry]
    public var activePfIps: [String]
    public var defaultGateway: String?

    public init(
        enabled: Bool = false,
        hosts: [LanHostEntry] = [],
        activePfIps: [String] = [],
        defaultGateway: String? = nil
    ) {
        self.enabled = enabled
        self.hosts = hosts
        self.activePfIps = activePfIps
        self.defaultGateway = defaultGateway
    }

    public static let empty = LanAllowStatus()

    enum CodingKeys: String, CodingKey {
        case enabled
        case hosts
        case activePfIps
        case defaultGateway = "default_gateway"
    }
}

public struct LanAllowApplyPayload: Codable, Equatable {
    public var enabled: Bool
    public var hosts: [LanHostEntry]

    public init(enabled: Bool, hosts: [LanHostEntry]) {
        self.enabled = enabled
        self.hosts = hosts
    }
}

public struct LanAllowApplyResponse: Codable, Equatable {
    public var status: String
    public var enabled: Bool
    public var hosts: [LanHostEntry]
    public var activePfIps: [String]
}

public struct LanDiscoveredDevice: Codable, Identifiable, Equatable {
    public var id: String { ip }
    public var ip: String
    public var mac: String?
    public var hostname: String?
    public var vendor: String?
    public var services: [String]
    public var suggestedLabel: String
    public var isGateway: Bool

    enum CodingKeys: String, CodingKey {
        case ip
        case mac
        case hostname
        case vendor
        case services
        case suggestedLabel = "suggested_label"
        case isGateway = "is_gateway"
    }
}

public struct LanDiscoverResponse: Codable, Equatable {
    public var interface: String?
    public var subnet: String?
    public var devices: [LanDiscoveredDevice]
}

public enum LanAllowValidator {
    public static let maxHosts = 32

    public static func isValidRFC1918HostIP(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/"),
              trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return false
        }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for p in parts {
            guard !p.isEmpty, p.allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
            if p.count > 1 && p.first == "0" { return false }
            guard let val = UInt8(p) else { return false }
            octets.append(val)
        }
        let a = octets[0], b = octets[1]
        if a == 10 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 192 && b == 168 { return true }
        return false
    }
}
