#if os(iOS)
import Foundation
import RogerCore

/// Dedicated archive under the app's protected, backup-excluded support directory.
actor AWSTrustStore: AWSTrustStorage {
    private let url: URL
    init(directory: URL) { url = directory.appendingPathComponent("aws-trust.json") }
    func load() throws -> AWSTrustArchive {
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize
            guard let size, size <= 1_048_576 else { throw AWSTrustError.invalidArchive }
            return try AWSTrustArchive.load(Data(contentsOf: url))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return .init()
        }
    }
    func save(_ archive: AWSTrustArchive) throws {
        try archive.encoded().write(to: url, options: [.atomic, .completeFileProtection])
        var file = url; var values = URLResourceValues(); values.isExcludedFromBackup = true
        try file.setResourceValues(values)
    }
}
#endif
