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
#endif
