import Foundation
import RogerCore

do {
    guard CommandLine.arguments.count == 2 else { throw WireError.invalid }
    let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
    _ = try PhonePolicy.load(data)
    print("Policy SHA256 \(PhonePolicy.digest(data))")
} catch {
    FileHandle.standardError.write(Data("Invalid POLICY_FILE: \(error)\n".utf8))
    exit(1)
}
