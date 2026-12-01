// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The record every route states (plane kind, route record): what the key is judged against,
//! whether money moves and whether the route keeps state per caller. Every field is stated for
//! every route; nothing is a default. Core refuses a plane whose route leaves one out, so a route
//! cannot be declared without its admission. Who may call is the route's caller class
//! (`D_ROUTE_CALLER`). A route states no challenge and no credential header: core answers its 401
//! for the resource the plane's mount names (`D_MOUNT`, RFC 9728), and the credential a route
//! reads is carried where its bound auth instances say (`D_CARRIER`).
//!
//! This file is the same in every plane: it is the wire layout, not the plane's choices. The
//! choices are the plane's route table.

const SCOPE_NONE: u32 = 1;
const SCOPE_WALK: u32 = 2;
const MONEY_NONE: u32 = 1;
const MONEY_UNIT: u32 = 2;
const CALLERS_SHARED: u32 = 1;
const CALLERS_DISTINCT: u32 = 2;

/// What the key is judged against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Nothing, said outright.
    None,
    /// The name the plane hands core's walk is judged under this kind.
    Walk(&'static str),
}

/// Whether money moves on the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Money {
    None,
    /// A unit: limits and money run, and a 2xx before money was admitted is this plane's fault.
    Unit,
}

/// Whether the route keeps state per caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Callers {
    Shared,
    /// Served under every chain: for the anonymous caller core keys its state by the handle the
    /// session states (HANDLE: the task id), never by the subject every anonymous caller shares.
    Distinct,
}

/// One route's admission, as its plane states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub scope: Scope,
    pub money: Money,
    pub callers: Callers,
}

impl Admission {
    /// A principal's request that core's walk judges under `kind` and that opens a unit.
    pub(crate) const fn walk(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::Unit,
            callers: Callers::Shared,
        }
    }

    /// Scope none and money none: a public, optional, signed or operator route, and a
    /// principal's route that moves no money.
    pub(crate) const fn free() -> Self {
        Self {
            scope: Scope::None,
            money: Money::None,
            callers: Callers::Shared,
        }
    }

    /// A principal's request that core's walk judges under `kind` and that moves no money: a read
    /// of a fronted agent's card.
    pub(crate) const fn listing(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::None,
            callers: Callers::Shared,
        }
    }

    pub(crate) const fn distinct(mut self) -> Self {
        self.callers = Callers::Distinct;
        self
    }

    /// This route's `D_ROUTE_ADMISSION` words: scope, money, callers, then the walk kind (empty when the scope
    /// has no walk).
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

    /// The body of the item those words make: four little-endian words (route, scope, money, callers), then the
    /// kind.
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
