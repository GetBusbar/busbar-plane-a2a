// SPDX-License-Identifier: Apache-2.0
//! Writers borrow only IR fields. They stream into the serializer without building
//! another output tree or retaining the original Message/Part object.

use super::{wire::J, File, FileField, Message, MessageField, Part, PartField, Role};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use sonic_rs::Value;

pub(crate) fn write_message(message: Message<'_>, v1: bool) -> J<'_> {
    J::Message(message, v1)
}

pub(crate) fn write_part<'a>(part: &'a Part<'a>, v1: bool) -> J<'a> {
    J::Part(part, v1)
}

pub(super) fn message<S: Serializer>(
    message: &Message<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    if !v1 {
        map.serialize_entry("kind", "message")?;
    }
    for field in &message.0 {
        match field {
            MessageField::Id(value) => map.serialize_entry("messageId", value)?,
            MessageField::Context(value) => map.serialize_entry("contextId", value)?,
            MessageField::Task(value) => map.serialize_entry("taskId", value)?,
            MessageField::Metadata(value) => map.serialize_entry("metadata", value)?,
            MessageField::Extensions(value) => map.serialize_entry("extensions", value)?,
            MessageField::References(value) => map.serialize_entry("referenceTaskIds", value)?,
            MessageField::Role(role) => match role {
                Role::User => map.serialize_entry("role", if v1 { "ROLE_USER" } else { "user" })?,
                Role::Agent => {
                    map.serialize_entry("role", if v1 { "ROLE_AGENT" } else { "agent" })?
                }
                Role::Other(value) => map.serialize_entry("role", value)?,
            },
            MessageField::Parts(parts) => map.serialize_entry("parts", &Parts(parts, v1))?,
        }
    }
    map.end()
}

struct Parts<'a, 'b>(&'b [Part<'a>], bool);

impl Serialize for Parts<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for part in self.0 {
            seq.serialize_element(&super::write_part(part, self.1))?;
        }
        seq.end()
    }
}

impl Serialize for File<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Malformed(value) => value.serialize(serializer),
            Self::Object(fields) => {
                let mut map = serializer.serialize_map(Some(fields.len()))?;
                for field in fields {
                    let (name, value) = match field {
                        FileField::Bytes(value) => ("bytes", value),
                        FileField::Uri(value) => ("uri", value),
                        FileField::Name(value) => ("name", value),
                        FileField::Mime(value) => ("mimeType", value),
                        FileField::Extension(name, value) => (*name, value),
                    };
                    map.serialize_entry(name, value)?;
                }
                map.end()
            }
        }
    }
}

fn file_member<'a>(
    file: &File<'a>,
    select: impl Fn(&FileField<'a>) -> Option<&'a Value>,
) -> Option<&'a Value> {
    match file {
        File::Object(fields) => fields.iter().find_map(select),
        File::Malformed(_) => None,
    }
}

struct FileV03<'a> {
    content: &'a Value,
    inline: bool,
    mime: Option<&'a Value>,
    name: Option<&'a Value>,
}

impl Serialize for FileV03<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry(if self.inline { "bytes" } else { "uri" }, self.content)?;
        if let Some(mime) = self.mime {
            map.serialize_entry("mimeType", mime)?;
        }
        if let Some(name) = self.name {
            map.serialize_entry("name", name)?;
        }
        map.end()
    }
}

pub(super) fn part<S: Serializer>(
    part: &Part<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    let metadata = part.fields.iter().find_map(|field| match field {
        PartField::Metadata(value) => Some(*value),
        _ => None,
    });
    if v1 {
        match part.tag {
            Some("text") => {
                match part.fields.iter().find_map(|field| match field {
                    PartField::Text(value) => Some(*value),
                    _ => None,
                }) {
                    Some(text) => map.serialize_entry("text", text)?,
                    None => map.serialize_entry("text", "")?,
                }
            }
            Some("file") => {
                if let Some(file) = part.fields.iter().find_map(|field| match field {
                    PartField::File(file) => Some(file),
                    _ => None,
                }) {
                    if let Some(value) = file_member(file, |field| match field {
                        FileField::Bytes(value) => Some(*value),
                        _ => None,
                    }) {
                        map.serialize_entry("raw", value)?;
                    } else if let Some(value) = file_member(file, |field| match field {
                        FileField::Uri(value) => Some(*value),
                        _ => None,
                    }) {
                        map.serialize_entry("url", value)?;
                    }
                    if let Some(value) = file_member(file, |field| match field {
                        FileField::Name(value) => Some(*value),
                        _ => None,
                    }) {
                        map.serialize_entry("filename", value)?;
                    }
                    if let Some(value) = file_member(file, |field| match field {
                        FileField::Mime(value) => Some(*value),
                        _ => None,
                    }) {
                        map.serialize_entry("mediaType", value)?;
                    }
                }
            }
            Some("data") => {
                if let Some(value) = part.fields.iter().find_map(|field| match field {
                    PartField::Data(value) => Some(*value),
                    _ => None,
                }) {
                    map.serialize_entry("data", value)?;
                }
            }
            _ => {
                for field in &part.fields {
                    let entry = match field {
                        PartField::Text(value) => Some(("text", value)),
                        PartField::Inline(value) => Some(("raw", value)),
                        PartField::Url(value) => Some(("url", value)),
                        PartField::Data(value) => Some(("data", value)),
                        PartField::Filename(value) => Some(("filename", value)),
                        PartField::MediaType(value) => Some(("mediaType", value)),
                        _ => None,
                    };
                    if let Some((name, value)) = entry {
                        map.serialize_entry(name, value)?;
                    }
                }
            }
        }
    } else if part.tag.is_some() {
        for field in &part.fields {
            match field {
                PartField::Kind(value) => map.serialize_entry("kind", value)?,
                PartField::Text(value) => map.serialize_entry("text", value)?,
                PartField::File(file) => map.serialize_entry("file", file)?,
                PartField::Data(value) => map.serialize_entry("data", value)?,
                PartField::Metadata(value) => map.serialize_entry("metadata", value)?,
                _ => {}
            }
        }
        return map.end();
    } else {
        let text = part.fields.iter().find_map(|field| match field {
            PartField::Text(value) => Some(*value),
            _ => None,
        });
        let raw = part.fields.iter().find_map(|field| match field {
            PartField::Inline(value) => Some(*value),
            _ => None,
        });
        let url = part.fields.iter().find_map(|field| match field {
            PartField::Url(value) => Some(*value),
            _ => None,
        });
        let data = part.fields.iter().find_map(|field| match field {
            PartField::Data(value) => Some(*value),
            _ => None,
        });
        if let Some(text) = text {
            map.serialize_entry("kind", "text")?;
            map.serialize_entry("text", text)?;
        } else if let Some(content) = raw.or(url) {
            let mime = part.fields.iter().find_map(|field| match field {
                PartField::MediaType(value) => Some(*value),
                _ => None,
            });
            let name = part.fields.iter().find_map(|field| match field {
                PartField::Filename(value) => Some(*value),
                _ => None,
            });
            map.serialize_entry("kind", "file")?;
            map.serialize_entry(
                "file",
                &FileV03 {
                    content,
                    inline: raw.is_some(),
                    mime,
                    name,
                },
            )?;
        } else if let Some(data) = data {
            map.serialize_entry("kind", "data")?;
            map.serialize_entry("data", data)?;
        } else {
            map.serialize_entry("kind", "text")?;
            map.serialize_entry("text", "")?;
        }
    }
    if let Some(metadata) = metadata {
        map.serialize_entry("metadata", metadata)?;
    }
    map.end()
}

use super::model::*;

pub(crate) fn write_task(value: Task<'_>, v1: bool) -> J<'_> {
    J::Task(value, v1)
}

pub(crate) fn write_status_update(value: StatusUpdate<'_>, v1: bool) -> J<'_> {
    J::StatusUpdate(value, v1)
}

pub(crate) fn write_artifact_update(value: ArtifactUpdate<'_>, v1: bool) -> J<'_> {
    J::ArtifactUpdate(value, v1)
}

pub(crate) fn write_configuration<'a>(value: &'a Configuration<'a>, v1: bool) -> J<'a> {
    J::Configuration(value, v1)
}

struct WrittenArtifact<'a, 'b>(&'b Artifact<'a>, bool);
impl Serialize for WrittenArtifact<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        artifact(self.0, self.1, serializer)
    }
}

struct WrittenStatus<'a, 'b>(&'b Status<'a>, bool);
impl Serialize for WrittenStatus<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        status(self.0, self.1, serializer)
    }
}

struct ArtifactList<'a, 'b>(&'b [Artifact<'a>], bool);
impl Serialize for ArtifactList<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for value in self.0 {
            seq.serialize_element(&WrittenArtifact(value, self.1))?;
        }
        seq.end()
    }
}

pub(super) struct WrittenMessage<'a, 'b>(pub(super) &'b Message<'a>, pub(super) bool);
impl Serialize for WrittenMessage<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        message(self.0, self.1, serializer)
    }
}

struct MessageList<'a, 'b>(&'b [Message<'a>], bool);
impl Serialize for MessageList<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for value in self.0 {
            seq.serialize_element(&WrittenMessage(value, self.1))?;
        }
        seq.end()
    }
}

pub(super) fn task<S: Serializer>(
    value: &Task<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    if !v1 {
        map.serialize_entry("kind", "task")?;
    }
    for field in &value.0 {
        match field {
            TaskField::Id(member) => map.serialize_entry("id", member)?,
            TaskField::Context(member) => map.serialize_entry("contextId", member)?,
            TaskField::Metadata(member) => map.serialize_entry("metadata", member)?,
            TaskField::Status(member) => {
                map.serialize_entry("status", &WrittenStatus(member, v1))?
            }
            TaskField::Artifacts(member) => {
                map.serialize_entry("artifacts", &ArtifactList(member, v1))?
            }
            TaskField::History(member) => {
                map.serialize_entry("history", &MessageList(member, v1))?
            }
        }
    }
    map.end()
}

pub(super) fn artifact<S: Serializer>(
    value: &Artifact<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    for field in &value.0 {
        match field {
            ArtifactField::Id(member) => map.serialize_entry("artifactId", member)?,
            ArtifactField::Name(member) => map.serialize_entry("name", member)?,
            ArtifactField::Description(member) => map.serialize_entry("description", member)?,
            ArtifactField::Metadata(member) => map.serialize_entry("metadata", member)?,
            ArtifactField::Extensions(member) => map.serialize_entry("extensions", member)?,
            ArtifactField::Parts(member) => map.serialize_entry("parts", &Parts(member, v1))?,
        }
    }
    map.end()
}

pub(super) fn status<S: Serializer>(
    value: &Status<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    for field in &value.0 {
        match field {
            StatusField::State(member) => map.serialize_entry(
                "state",
                &(if v1 {
                    state_token(*member)
                } else {
                    member.unwrap_or("unknown")
                }),
            )?,
            StatusField::Message(member) => {
                map.serialize_entry("message", &WrittenMessage(member, v1))?
            }
            StatusField::Timestamp(member) => map.serialize_entry("timestamp", member)?,
        }
    }
    map.end()
}

pub(super) fn status_update<S: Serializer>(
    value: &StatusUpdate<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    if !v1 {
        map.serialize_entry("kind", "status-update")?;
    }
    let mut said_final = false;
    for field in &value.0 {
        match field {
            StatusUpdateField::Task(member) => map.serialize_entry("taskId", member)?,
            StatusUpdateField::Context(member) => map.serialize_entry("contextId", member)?,
            StatusUpdateField::Metadata(member) => map.serialize_entry("metadata", member)?,
            StatusUpdateField::Status(member) => {
                map.serialize_entry("status", &WrittenStatus(member, v1))?
            }
            StatusUpdateField::Final(member) => {
                if !v1 {
                    said_final = true;
                    map.serialize_entry("final", member)?;
                }
            }
        }
    }
    if !v1 && !said_final {
        let ends = value
            .0
            .iter()
            .find_map(|field| match field {
                StatusUpdateField::Status(status) => Some(
                    status
                        .0
                        .iter()
                        .find_map(|field| match field {
                            StatusField::State(state) => *state,
                            _ => None,
                        })
                        .is_some_and(|state| {
                            crate::task::is_terminal(state)
                                || matches!(state, "input-required" | "auth-required")
                        }),
                ),
                _ => None,
            })
            .unwrap_or(false);
        map.serialize_entry("final", &ends)?;
    }
    map.end()
}

pub(super) fn artifact_update<S: Serializer>(
    value: &ArtifactUpdate<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    if !v1 {
        map.serialize_entry("kind", "artifact-update")?;
    }
    for field in &value.0 {
        match field {
            ArtifactUpdateField::Task(member) => map.serialize_entry("taskId", member)?,
            ArtifactUpdateField::Context(member) => map.serialize_entry("contextId", member)?,
            ArtifactUpdateField::Append(member) => map.serialize_entry("append", member)?,
            ArtifactUpdateField::LastChunk(member) => map.serialize_entry("lastChunk", member)?,
            ArtifactUpdateField::Metadata(member) => map.serialize_entry("metadata", member)?,
            ArtifactUpdateField::Artifact(member) => {
                map.serialize_entry("artifact", &WrittenArtifact(member, v1))?
            }
        }
    }
    map.end()
}

pub(super) fn configuration<S: Serializer>(
    value: &Configuration<'_>,
    v1: bool,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    for field in &value.0 {
        match field {
            ConfigurationField::OutputModes(member) => {
                map.serialize_entry("acceptedOutputModes", member)?
            }
            ConfigurationField::HistoryLength(member) => {
                map.serialize_entry("historyLength", member)?
            }
            ConfigurationField::Blocking(member) => {
                if !v1 {
                    map.serialize_entry("blocking", member)?;
                } else if let Some(flag) = sonic_rs::JsonValueTrait::as_bool(*member) {
                    map.serialize_entry("returnImmediately", &!flag)?;
                }
            }
            ConfigurationField::Immediate(member) => {
                if v1 {
                    map.serialize_entry("returnImmediately", member)?;
                } else if let Some(flag) = sonic_rs::JsonValueTrait::as_bool(*member) {
                    map.serialize_entry("blocking", &!flag)?;
                }
            }
        }
    }
    map.end()
}

fn state_token(state: Option<&str>) -> &'static str {
    match state {
        Some("submitted") => "TASK_STATE_SUBMITTED",
        Some("working") => "TASK_STATE_WORKING",
        Some("input-required") => "TASK_STATE_INPUT_REQUIRED",
        Some("auth-required") => "TASK_STATE_AUTH_REQUIRED",
        Some("completed") => "TASK_STATE_COMPLETED",
        Some("failed") => "TASK_STATE_FAILED",
        Some("canceled") => "TASK_STATE_CANCELED",
        Some("rejected") => "TASK_STATE_REJECTED",
        _ => "TASK_STATE_UNSPECIFIED",
    }
}
