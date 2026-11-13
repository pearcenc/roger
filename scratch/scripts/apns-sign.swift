import Foundation
import CryptoKit
// Input is the public JWT header/claims. The private key is read only here.
let keyURL = URL(fileURLWithPath: CommandLine.arguments[1])
let key = try P256.Signing.PrivateKey(pemRepresentation: String(contentsOf: keyURL, encoding: .utf8))
let data = FileHandle.standardInput.readDataToEndOfFile()
let signature = try key.signature(for: data).rawRepresentation
print(signature.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""))
