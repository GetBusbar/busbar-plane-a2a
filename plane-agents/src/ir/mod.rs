// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-owned A2A content, Task, event and send-control IR. Only scalar values and opaque metadata/data borrow
//! wire values; no Message or Part retains its source object. Member order is retained
//! because the recorded upstream bytes are part of the compatibility contract.

mod read;
pub(crate) mod wire;
mod write;

pub(crate) use read::{read_message, read_part};
pub(crate) use write::{write_message, write_part};

use crate::json::Value;

/// A message's modelled fields in their original order.
pub(crate) struct Message<'a>(pub(crate) Vec<MessageField<'a>>);

impl Message<'_> {
    /// Forgets every part's `kind`, which only A2A 0.3 defines: a 1.0 part that states one is still read by the
    /// member it sets.
    pub(crate) fn untag(&mut self) {
        for field in &mut self.0 {
            if let MessageField::Parts(parts) = field {
                untag_parts(parts);
            }
        }
    }
}

fn untag_parts(parts: &mut [Part<'_>]) {
    for part in parts {
        part.tag = None;
    }
}

pub(crate) enum MessageField<'a> {
    Id(&'a Value),
    Context(&'a Value),
    Task(&'a Value),
    Metadata(&'a Value),
    Extensions(&'a Value),
    References(&'a Value),
    Role(Role<'a>),
    Parts(Vec<Part<'a>>),
}

pub(crate) enum Role<'a> {
    User,
    Agent,
    Other(&'a Value),
}

/// A part can carry text, inline/remote file content, or structured data.
/// The individual fields also preserve malformed combinations for the existing
/// validation layer to refuse, rather than silently repairing their meaning.
pub(crate) struct Part<'a> {
    pub(crate) tag: Option<&'a str>,
    pub(crate) fields: Vec<PartField<'a>>,
}

pub(crate) enum PartField<'a> {
    Kind(&'a Value),
    Text(&'a Value),
    File(File<'a>),
    Data(&'a Value),
    Inline(&'a Value),
    Url(&'a Value),
    Filename(&'a Value),
    MediaType(&'a Value),
    Metadata(&'a Value),
}

pub(crate) enum File<'a> {
    Object(Vec<FileField<'a>>),
    Malformed(&'a Value),
}

pub(crate) enum FileField<'a> {
    Bytes(&'a Value),
    Uri(&'a Value),
    Name(&'a Value),
    Mime(&'a Value),
    Extension(&'a str, &'a Value),
}

mod model;
pub(crate) use model::*;
pub(crate) use read::{read_artifact_update, read_configuration, read_status_update, read_task};
pub(crate) use write::{
    write_artifact_update, write_configuration, write_status_update, write_task,
};

pub(crate) use crate::output::{
    Answer as OutputAnswer, Message as OutputMessage, Part as OutputPart,
};

mod operation;
pub(crate) use operation::{Op, RpcFail, CODE_REFUSED};
mod exchange;
pub(crate) use exchange::*;
mod push;
pub(crate) use push::{PushConfig, WirePush};
