// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A records buffer as a plane sink, for tests that read the records a plane function wrote back.

use std::ops::{Deref, DerefMut};

use busbar_plugin_sdk::records::Reply;
use busbar_plugin_sdk::typed::plane::Sink;

/// A growable answer: the plane's sink over a records writer, readable and writable as the writer itself.
#[derive(Default)]
pub(crate) struct Sunk(Reply);

impl Sunk {
    pub(crate) fn new() -> Self {
        Sunk(Reply::new())
    }
}

impl Deref for Sunk {
    type Target = Reply;
    fn deref(&self) -> &Reply {
        &self.0
    }
}

impl DerefMut for Sunk {
    fn deref_mut(&mut self) -> &mut Reply {
        &mut self.0
    }
}

impl Sink for Sunk {
    type W = Reply;
    fn w(&mut self) -> &mut Reply {
        &mut self.0
    }
}
