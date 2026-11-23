// SPDX-License-Identifier: Apache-2.0
//! Ordered neutral Task, Artifact, event and send-control fields.
use super::{Message, Part};
use sonic_rs::Value;

pub(crate) struct Task<'a>(pub(crate) Vec<TaskField<'a>>);

pub(crate) enum TaskField<'a> {
    Id(&'a Value),
    Context(&'a Value),
    Metadata(&'a Value),
    Status(Status<'a>),
    Artifacts(Vec<Artifact<'a>>),
    History(Vec<Message<'a>>),
}

pub(crate) struct Artifact<'a>(pub(crate) Vec<ArtifactField<'a>>);

pub(crate) enum ArtifactField<'a> {
    Id(&'a Value),
    Name(&'a Value),
    Description(&'a Value),
    Metadata(&'a Value),
    Extensions(&'a Value),
    Parts(Vec<Part<'a>>),
}

pub(crate) struct Status<'a>(pub(crate) Vec<StatusField<'a>>);

pub(crate) enum StatusField<'a> {
    State(Option<&'static str>),
    Message(Message<'a>),
    Timestamp(&'a Value),
}

pub(crate) struct StatusUpdate<'a>(pub(crate) Vec<StatusUpdateField<'a>>);

pub(crate) enum StatusUpdateField<'a> {
    Task(&'a Value),
    Context(&'a Value),
    Metadata(&'a Value),
    Status(Status<'a>),
    Final(&'a Value),
}

pub(crate) struct ArtifactUpdate<'a>(pub(crate) Vec<ArtifactUpdateField<'a>>);

pub(crate) enum ArtifactUpdateField<'a> {
    Task(&'a Value),
    Context(&'a Value),
    Append(&'a Value),
    LastChunk(&'a Value),
    Metadata(&'a Value),
    Artifact(Artifact<'a>),
}

pub(crate) struct Configuration<'a>(pub(crate) Vec<ConfigurationField<'a>>);

pub(crate) enum ConfigurationField<'a> {
    OutputModes(&'a Value),
    HistoryLength(&'a Value),
    Blocking(&'a Value),
    Immediate(&'a Value),
}
