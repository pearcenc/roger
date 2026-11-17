import CryptoKit
import Foundation

/// Untrusted public settings. No field accepts credentials, keys or endpoint overrides.
public struct AWSProfileFields: Codable, Sendable {
    public var v: Int
    public var profileId: String
    public var displayName: String
    public var ssoStartUrl: String
    public var ssoRegion: String
    public var accountId: String
    public var bootstrapRole: String
    public var region: String
    public var trustAnchorArn: String
    public var profileArn: String
    public var roleArn: String
    public var certificateOu: String
    public var permissionScope: String
    public var duration: UInt32
    enum CodingKeys: String, CodingKey, CaseIterable {
        case v, profileId, displayName, ssoStartUrl, ssoRegion, accountId, bootstrapRole, region, trustAnchorArn, profileArn, roleArn, certificateOu, permissionScope, duration
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        profileId = try c.decode(String.self, forKey: .profileId)
        displayName = try c.decode(String.self, forKey: .displayName)
        ssoStartUrl = try c.decode(String.self, forKey: .ssoStartUrl)
        ssoRegion = try c.decode(String.self, forKey: .ssoRegion)
        accountId = try c.decode(String.self, forKey: .accountId)
        bootstrapRole = try c.decode(String.self, forKey: .bootstrapRole)
        region = try c.decode(String.self, forKey: .region)
        trustAnchorArn = try c.decode(String.self, forKey: .trustAnchorArn)
        profileArn = try c.decode(String.self, forKey: .profileArn)
        roleArn = try c.decode(String.self, forKey: .roleArn)
        certificateOu = try c.decode(String.self, forKey: .certificateOu)
        permissionScope = try c.decode(String.self, forKey: .permissionScope)
        duration = try c.decode(UInt32.self, forKey: .duration)
    }
}

/// Immutable validated profile, not accepted trust or an enrollment record.
public struct AWSProfile: Sendable {
    public let fields: AWSProfileFields
    public let revision: Data
    public static func load(_ data: Data) throws -> Self {
        try Self(StrictJSON.decode(AWSProfileFields.self, from: data))
    }
    public init(_ f: AWSProfileFields) throws {
        func match(_ pattern: String, _ value: String) -> Bool {
            value.range(of: pattern, options: .regularExpression) != nil
        }
        func text(_ value: String, _ maximum: Int) -> Bool {
            !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && value.utf8.count <= maximum && CertificateIntent.reason(value)
        }
        let region = #"\A[a-z]{2,8}(-[a-z]{2,16}){1,3}-[1-9][0-9]?\z"#
        guard f.v == 1, f.duration == 900, CertificateIntent.identifier(f.profileId),
              text(f.displayName, 256), text(f.permissionScope, 256), text(f.certificateOu, 64),
              match(#"\Ahttps://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.awsapps\.com/start\z"#, f.ssoStartUrl),
              match(region, f.ssoRegion), match(region, f.region),
              !f.region.hasPrefix("cn-"), !f.region.hasPrefix("us-gov-"),
              !f.ssoRegion.hasPrefix("cn-"), !f.ssoRegion.hasPrefix("us-gov-"),
              match(#"\A[0-9]{12}\z"#, f.accountId),
              match(#"\A[A-Za-z0-9+=,.@_-]{1,64}\z"#, f.bootstrapRole)
        else { throw WireError.invalid }
        let prefix = "arn:aws:rolesanywhere:\(f.region):\(f.accountId):"
        let uuid = #"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z"#
        for (kind, value) in [("trust-anchor", f.trustAnchorArn), ("profile", f.profileArn)] {
            let expected = prefix + kind + "/"
            guard value.hasPrefix(expected), match(uuid, String(value.dropFirst(expected.count)))
            else { throw WireError.invalid }
        }
        let rolePrefix = "arn:aws:iam::\(f.accountId):role/"
        guard f.roleArn.hasPrefix(rolePrefix) else { throw WireError.invalid }
        let role = String(f.roleArn.dropFirst(rolePrefix.count))
        guard role.utf8.count <= 576,
              match(#"\A([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]{1,64}\z"#, role),
              role.split(separator: "/").allSatisfy({ $0 != "." && $0 != ".." })
        else { throw WireError.invalid }
        var wire = SSHWireEncoder()
        for value in ["roger.aws-profile.v1", f.profileId, f.displayName, f.ssoStartUrl, f.ssoRegion, f.accountId, f.bootstrapRole, f.region, f.trustAnchorArn, f.profileArn, f.roleArn, f.certificateOu, f.permissionScope] {
            try wire.string(value)
        }
        wire.uint32(f.duration)
        fields = f
        revision = Data(SHA256.hash(data: wire.data))
    }
}

extension AWSLocalGrant {
    /// Binds a separately approved requester grant to every validated profile setting.
    public init(profile: AWSProfile, requesterId: String, requesterKey: SSHPublicKey) throws {
        try self.init(profileId: profile.fields.profileId, profileRevision: profile.revision,
                      requesterId: requesterId, requesterKey: requesterKey)
    }
}
