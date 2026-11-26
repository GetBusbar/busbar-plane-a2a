// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `cdylib` plugin wrapper exporting `busbar_plane_agents::PLUGIN` under the `dropped-in` feature.

#![forbid(unsafe_code)]

pub use busbar_plane_agents::{A2a, ERRORS, PLUGIN};

// Gate symbol export to cdylib builds so statically linking this crate never collides on `busbar_plugin`.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_plane_agents::PLUGIN);
