import Foundation
import WasmKit

/// The store stays on its worker thread. Only the runtime's atomic epoch ticker
/// crosses threads. Cancel synchronously fences a late tick before the next call
/// arms the same store, so an old deadline cannot interrupt a later approval.
final class WasmDeadline: @unchecked Sendable {
    private let lock = NSLock()
    private let timer: DispatchSourceTimer
    private var armed = true

    init(store: Store, deadline: ContinuousClock.Instant) throws {
        guard ContinuousClock.now < deadline else { throw CoreError.timeout }
        store.setEpochDeadline(ticksBeyondCurrent: 1)
        let ticker = store.engine.epochTicker
        timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "Roger Wasm deadline", qos: .userInitiated))
        // Poll a continuous clock: time spent asleep counts toward the limit.
        // Interruption is cooperative at the next function entry/loop header;
        // timer scheduling and a single bounded instruction are not real-time.
        timer.schedule(deadline: .now(), repeating: .milliseconds(10), leeway: .milliseconds(1))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.lock()
            defer { self.lock.unlock() }
            if self.armed && ContinuousClock.now >= deadline {
                self.armed = false
                ticker.increment()
            }
        }
        timer.resume()
    }

    func cancel() {
        lock.lock()
        armed = false
        lock.unlock()
        timer.cancel()
    }

    deinit { cancel() }
}
