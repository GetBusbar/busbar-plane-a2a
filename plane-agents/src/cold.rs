// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Out-of-line cold error constructors kept off the request-path linted modules.

use crate::ir::RpcFail;

impl RpcFail {
    #[cold]
    #[inline(never)]
    pub(crate) fn invalid_params_detail(detail: impl std::fmt::Display) -> Self {
        Self::new(-32602, "INVALID_PARAMS", 400, format!("{detail}"))
    }
}
