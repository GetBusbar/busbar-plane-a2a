// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Output facts borrowed from the agent answer IR. One answer is one JSON line; concatenating
//! answers preserves document boundaries, including core's previous-window overlap.

use serde::Serialize;

use crate::json::Value;

// File parts stay marked unread because naming a URI or base64 payload does not screen its content.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Part<'a> {
    Text {
        text: &'a str,
    },
    Data {
        value: &'a Value,
    },
    FileInline {
        bytes: &'a str,
        media_type: Option<&'a str>,
        name: Option<&'a str>,
    },
    FileReference {
        uri: &'a str,
        media_type: Option<&'a str>,
        name: Option<&'a str>,
    },
    Unread,
}

impl Part<'_> {
    fn unread(&self) -> bool {
        matches!(
            self,
            Self::FileInline { .. } | Self::FileReference { .. } | Self::Unread
        )
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Message<'a> {
    pub(crate) parts: Vec<Part<'a>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Artifact<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) description: Option<&'a str>,
    pub(crate) parts: Vec<Part<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Answer<'a> {
    Message {
        message: Message<'a>,
    },
    Task {
        state: Option<&'a str>,
        message: Option<Message<'a>>,
        history: Vec<Message<'a>>,
        artifacts: Vec<Artifact<'a>>,
    },
    Status {
        state: Option<&'a str>,
        message: Option<Message<'a>>,
    },
    Artifact {
        artifact: Artifact<'a>,
        append: bool,
        last_chunk: bool,
    },
    Error {
        code: i64,
        message: &'a str,
    },
    End,
    Unread,
}

impl Answer<'_> {
    pub(crate) fn unread(&self) -> bool {
        fn parts(parts: &[Part<'_>]) -> bool {
            parts.iter().any(Part::unread)
        }
        fn message(message: &Message<'_>) -> bool {
            parts(&message.parts)
        }
        match self {
            Self::Message { message: m } => message(m),
            Self::Task {
                message: m,
                history,
                artifacts,
                ..
            } => {
                m.as_ref().is_some_and(message)
                    || history.iter().any(message)
                    || artifacts.iter().any(|a| parts(&a.parts))
            }
            Self::Status { message: m, .. } => m.as_ref().is_some_and(message),
            Self::Artifact { artifact, .. } => parts(&artifact.parts),
            Self::Error { .. } | Self::End => false,
            Self::Unread => true,
        }
    }

    pub(crate) fn write(
        &self,
        destination: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::json::Error> {
        busbar_plugin_sdk::json::to_writer(&mut *destination, self)?;
        destination.push(b'\n');
        Ok(())
    }
}
