// Disposable simulator application only. No UI, printing of identifiers or external input.
import CTessera
import Foundation

typealias Payload = [String: Any]
let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
let a = dir.appendingPathComponent("one.db").path
let b = dir.appendingPathComponent("two.db").path
let c = dir.appendingPathComponent("three.db").path
let kit = dir.appendingPathComponent("backup").path

func finish(_ handle: OpaquePointer?, denied: Bool = false, line: UInt = #line) -> Payload {
    guard let handle else { fatalError("Job unavailable at \(line)") }
    defer { tessera_release_v1(handle) }
    var out = [UInt8](repeating: 0, count: 16384)
    for _ in 0..<2000 {
        let n = tessera_poll_v1(handle, &out, 16384)
        if n == 0 { Thread.sleep(forTimeInterval: 0.015); continue }
        if denied && n == -2 { return [:] }
        guard n > 0 && !denied else { fatalError("Job failed at \(line), status \(n)") }
        return try! JSONSerialization.jsonObject(with: Data(out.prefix(Int(n)))) as! Payload
    }
    fatalError("Timed out at \(line)")
}

func receive(_ handle: OpaquePointer, _ expected: Int32) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: 512)
    var length = 0
    for _ in 0..<1500 {
        let event = tessera_pair_notice_v1(handle, &bytes, &length)
        if event == 0 { Thread.sleep(forTimeInterval: 0.02); continue }
        precondition(event == expected)
        return Array(bytes.prefix(length))
    }
    fatalError("Missing notice \(expected)")
}

precondition(tessera_pair_available_v1() == 1)
let original = finish(tessera_start_v2(1, a, kit))
precondition(original["state"] as? String == "connected")
let host = tessera_pair_v1(2, a, "example", nil, 0)!
var qr = receive(host, 2)
let guest = tessera_pair_v1(4, b, "example", qr, qr.count)!
_ = qr.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
_ = receive(guest, 6)
let target = receive(host, 5)
precondition(tessera_pair_reply_v1(host, 5, target, target.count) == 0)
precondition(finish(host)["state"] as? String == "paired")
precondition(finish(guest)["state"] as? String == "paired")
let after = finish(tessera_start_v2(3, b, ""))
precondition(after["rights"] as? Int == 4)
precondition(after["device"] as? String == String(decoding: target, as: UTF8.self))
let review = finish(tessera_preview_recovery_v1(c, kit))
precondition(review["deviceCount"] as? Int == 2)
_ = finish(tessera_recover_confirmed_v1(c, kit, review["head"] as! String))
_ = finish(tessera_start_v2(3, a, ""), denied: true)
_ = finish(tessera_start_v2(3, b, ""), denied: true)
let restored = finish(tessera_start_v2(3, c, ""))
precondition(restored["identity"] as? String == original["identity"] as? String)
_ = finish(tessera_manage_v1(3, c, restored["identity"] as! String, restored["head"] as! String, "", 0))
print("PASS native Apple registration, QR payload, Keychain reopen, two-device takeover, closure")
