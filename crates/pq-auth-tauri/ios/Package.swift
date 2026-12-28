// swift-tools-version: 5.9
// SPDX-License-Identifier: Apache-2.0

import PackageDescription

let package = Package(
  name: "pq-auth-tauri",
  platforms: [
    .iOS(.v16),
    .macOS(.v13),
  ],
  products: [
    .library(
      name: "pq-auth-tauri",
      type: .static,
      targets: ["PqAuthTauriPlugin"]
    ),
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api"),
  ],
  targets: [
    .target(
      name: "PqAuthTauriPlugin",
      dependencies: [
        .byName(name: "Tauri"),
      ],
      path: "Sources/PqAuthTauriPlugin"
    ),
  ]
)
