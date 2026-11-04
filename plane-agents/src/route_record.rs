// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire encoding for per-route `D_ROUTE_ADMISSION` records (scope, billing unit, caller isolation).

const SCOPE_NONE: u32 = 1;
const SCOPE_WALK: u32 = 2;
const MONEY_NONE: u32 = 1;
const MONEY_UNIT: u32 = 2;
const CALLERS_SHARED: u32 = 1;
const CALLERS_DISTINCT: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    None,
    Walk(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Money {
    None,
    Unit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Callers {
    Shared,
    Distinct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub scope: Scope,
    pub money: Money,
    pub callers: Callers,
}

impl Admission {
    pub(crate) const fn walk(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::Unit,
            callers: Callers::Shared,
        }
    }

    pub(crate) const fn free() -> Self {
        Self {
            scope: Scope::None,
            money: Money::None,
            callers: Callers::Shared,
        }
    }

    pub(crate) const fn distinct(mut self) -> Self {
        self.callers = Callers::Distinct;
        self
    }

    pub(crate) fn words(&self) -> (u32, u32, u32, &'static str) {
        let (scope, kind) = match self.scope {
            Scope::None => (SCOPE_NONE, ""),
            Scope::Walk(kind) => (SCOPE_WALK, kind),
        };
        let money = match self.money {
            Money::None => MONEY_NONE,
            Money::Unit => MONEY_UNIT,
        };
        let callers = match self.callers {
            Callers::Shared => CALLERS_SHARED,
            Callers::Distinct => CALLERS_DISTINCT,
        };
        (scope, money, callers, kind)
    }

    #[cfg(test)]
    pub(crate) fn item(&self, route: u32) -> Vec<u8> {
        let (scope, money, callers, kind) = self.words();
        let mut body = Vec::with_capacity(16 + kind.len());
        for word in [route, scope, money, callers] {
            body.extend_from_slice(&word.to_le_bytes());
        }
        body.extend_from_slice(kind.as_bytes());
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_admission_item_is_four_words_and_the_walk_kind() {
        let body = Admission::walk("pool").item(7);
        assert_eq!(&body[..4], &7u32.to_le_bytes());
        assert_eq!(&body[4..8], &SCOPE_WALK.to_le_bytes());
        assert_eq!(&body[8..12], &MONEY_UNIT.to_le_bytes());
        assert_eq!(&body[12..16], &CALLERS_SHARED.to_le_bytes());
        assert_eq!(&body[16..], b"pool");
        let free = Admission::free().item(1);
        assert_eq!(free.len(), 16);
        assert_eq!(&free[4..8], &SCOPE_NONE.to_le_bytes());
        assert_eq!(&free[8..12], &MONEY_NONE.to_le_bytes());
        let stateful = Admission::walk("mcp_server").distinct().item(2);
        assert_eq!(&stateful[12..16], &CALLERS_DISTINCT.to_le_bytes());
    }
}
