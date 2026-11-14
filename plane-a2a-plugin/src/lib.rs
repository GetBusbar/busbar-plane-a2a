// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `a2a` plane as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: plane`, section `agents`).

#![forbid(unsafe_code)]

busbar_contract::export_door!(busbar_plane_a2a::door);
