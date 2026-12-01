// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The refusal text the request path needs now and then, out of line: each builds its words for one
//! rare event (a message the method's model cannot hold), so none is on a request's way.

use crate::ir::RpcFail;

impl RpcFail {
    /// `INVALID_PARAMS` naming why the params could not be read or written (a decode, normalization or
    /// serializer failure, or the reason a request cannot be stated on the gRPC interface).
    #[cold]
    #[inline(never)]
    pub(crate) fn invalid_params_detail(detail: impl std::fmt::Display) -> Self {
        Self::new(-32602, "INVALID_PARAMS", 400, format!("{detail}"))
    }
}
