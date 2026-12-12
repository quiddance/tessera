import CTessera
import Foundation

// Exercise only an absent database. No keychain or network access.
let path = FileManager.default.temporaryDirectory
    .appendingPathComponent(UUID().uuidString).appendingPathExtension("sqlite").path
precondition(tessera_capabilities_v1() == 3)
precondition(tessera_manage_v1(0, path, "", "", "", 0) == nil)
guard let job = tessera_start_v2(0, path, "") else { fatalError("Missing native provider") }
defer { tessera_release_v1(job) }
var bytes = [UInt8](repeating: 0, count: 16384)
var status = TesseraJobStatusV1()
var count: Int32 = 0
for _ in 0..<500 {
    count = bytes.withUnsafeMutableBufferPointer {
        tessera_poll_v1(job, $0.baseAddress, $0.count)
    }
    if count != 0 { break }
    Thread.sleep(forTimeInterval: 0.01)
}
precondition(count > 0)
precondition(tessera_job_status_v1(job, &status) == 0)
precondition(status.outcome == TESSERA_COMPLETE.rawValue)
precondition(String(decoding: bytes.prefix(Int(count)), as: UTF8.self) == #"{"state":"empty"}"#)
precondition(!FileManager.default.fileExists(atPath: path))
print("CTessera Swift consumer passed")
