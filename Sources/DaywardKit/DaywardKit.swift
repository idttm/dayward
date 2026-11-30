// DaywardKit.swift
// DaywardKit
//
// Package-level metadata. Kept intentionally tiny — this file exists so
// consumers (and this package's own tests) have a stable, dependency-free
// symbol to check that the module loaded and to key future compatibility
// checks against.

/// Top-level metadata for the DaywardKit package.
///
/// `version` follows semver but the package itself is pre-1.0: no API
/// stability is promised below `1.0.0`.
public enum DaywardKitInfo {
    /// The current DaywardKit package version.
    public static let version = "0.6.0"
}
