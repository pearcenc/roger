import Foundation
import Testing
import WasmKit
import WAT
@testable import OnePasswordCore

private func deadlineStore(_ mode: EngineConfiguration.ThreadingModel) -> Store {
    // No fuel limit: these checks must stop using elapsed time alone.
    Store(engine: Engine(configuration: EngineConfiguration(threadingModel: mode, epochInterruption: true)))
}

private func functions(_ store: Store) throws -> Instance {
    try parseWasm(bytes: wat2wasm("""
        (module
          (func (export "spin") (loop $forever (br $forever)))
          (func (export "answer") (result i32) (i32.const 42)))
        """)).instantiate(store: store)
}

@Test(arguments: [EngineConfiguration.ThreadingModel.direct, .token])
func wasmDeadlineInterruptsPureLoop(mode: EngineConfiguration.ThreadingModel) throws {
    let store = deadlineStore(mode)
    let instance = try functions(store)
    let spin = try #require(instance.exports[function: "spin"])
    let start = ContinuousClock.now
    let watchdog = try WasmDeadline(store: store, deadline: start.advanced(by: .milliseconds(40)))
    defer { watchdog.cancel() }
    #expect {
        try spin([])
    } throws: { error in
        error is Trap && String(describing: error).split(separator: "\n").first == "Trap: epoch deadline reached"
    }
    let elapsed = start.duration(to: .now)
    #expect(elapsed >= .milliseconds(40))
    #expect(elapsed < .seconds(2))
}

@Test(arguments: [EngineConfiguration.ThreadingModel.direct, .token])
func wasmDeadlineCancellationCannotInterruptNextCall(mode: EngineConfiguration.ThreadingModel) throws {
    let store = deadlineStore(mode)
    let answer = try #require(try functions(store).exports[function: "answer"])
    let old = try WasmDeadline(store: store, deadline: .now.advanced(by: .milliseconds(40)))
    #expect(try answer([]) == [.i32(42)])
    old.cancel()
    // The next operation outlives the old deadline. A late old tick must not
    // expire the new epoch deadline, including when the old handler was queued.
    let next = try WasmDeadline(store: store, deadline: .now.advanced(by: .seconds(2)))
    defer { next.cancel() }
    Thread.sleep(forTimeInterval: 0.08)
    #expect(try answer([]) == [.i32(42)])
}

@Test func wasmDeadlineRejectsAlreadyExpiredRead() {
    let store = deadlineStore(.direct)
    #expect(throws: CoreError.timeout) {
        try WasmDeadline(store: store, deadline: .now.advanced(by: .seconds(-1)))
    }
}
