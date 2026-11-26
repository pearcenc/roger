import CryptoKit
import Foundation

/// Protocol version shared by the wire codec and future approval pipeline.
public enum RogerCore {
    public static let protocolVersion = 2

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
