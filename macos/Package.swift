// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "OkCertMenu",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "OkCertMenu", targets: ["OkCertMenu"])
    ],
    targets: [
        .executableTarget(
            name: "OkCertMenu",
            path: "Sources/OkCertMenu"
        )
    ]
)
