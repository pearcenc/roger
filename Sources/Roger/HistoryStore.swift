#if os(iOS)
import Foundation
import RogerCore


actor HistoryStore: DecisionStorage {
    private let url: URL
    init(directory: URL) { url = directory.appendingPathComponent("history.json") }
    func load() throws -> DecisionArchive {
        FileManager.default.fileExists(atPath: url.path) ? try JSONDecoder().decode(DecisionArchive.self, from: Data(contentsOf: url)) : DecisionArchive(records: [])
    }
    func save(_ archive: DecisionArchive) throws {
        try JSONEncoder().encode(archive).write(to: url, options: [.atomic, .completeFileProtection])
        var file = url; var values = URLResourceValues(); values.isExcludedFromBackup = true
        try file.setResourceValues(values)
    }
}

actor SecretHistoryStore: SecretDecisionStorage {
    private let url: URL
    init(directory: URL) { url = directory.appendingPathComponent("secret-history.json") }
    func load() throws -> SecretArchive {
        FileManager.default.fileExists(atPath: url.path) ? try JSONDecoder().decode(SecretArchive.self, from: Data(contentsOf: url)) : SecretArchive()
    }
    func save(_ archive: SecretArchive) throws {
        try JSONEncoder().encode(archive).write(to: url, options: [.atomic, .completeFileProtection])
        var file = url; var values = URLResourceValues(); values.isExcludedFromBackup = true
        try file.setResourceValues(values)
    }
}

actor AWSReleaseHistoryStore: AWSReleaseStorage {
    private let url: URL
    init(directory: URL) { url = directory.appendingPathComponent("aws-release-history.json") }
    func load() throws -> AWSReleaseArchive {
        FileManager.default.fileExists(atPath: url.path) ? try AWSReleaseArchive.load(Data(contentsOf: url)) : AWSReleaseArchive()
    }
    func save(_ archive: AWSReleaseArchive) throws {
        try archive.encoded().write(to: url, options: [.atomic, .completeFileProtection])
        var values = URLResourceValues(); values.isExcludedFromBackup = true
        var target = url; try target.setResourceValues(values)
    }
}
#endif
