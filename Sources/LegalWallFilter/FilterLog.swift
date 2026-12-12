// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import os

/// The filter's unified-log logger, under `FilterEnvironment.logSubsystem`. Created at the first
/// entry, so the environment must be set before it.
public enum FilterLog {
    public static let main = Logger(subsystem: FilterEnvironment.current.logSubsystem, category: "filter")
}
