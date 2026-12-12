// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Tessera",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "CTessera", targets: ["CTessera"])],
    targets: [.systemLibrary(name: "CTessera", path: "include")]
)
