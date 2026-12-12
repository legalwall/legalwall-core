// swift-tools-version:5.10
// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import PackageDescription

let package = Package(
    name: "LegalWallCore",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "LegalWallRules", targets: ["LegalWallRules"]),
        .library(name: "LegalWallFilter", targets: ["LegalWallFilter"]),
    ],
    targets: [
        .target(name: "LegalWallRules"),
        .target(name: "LegalWallFilter", dependencies: ["LegalWallRules"]),
        .testTarget(name: "LegalWallRulesTests", dependencies: ["LegalWallRules"]),
        .testTarget(name: "LegalWallFilterTests", dependencies: ["LegalWallFilter", "LegalWallRules"]),
    ]
)
