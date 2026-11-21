// SPDX-License-Identifier: Apache-2.0
//! Readers for the common Message/Part model carried by both A2A versions.

use super::{File, FileField, Message, MessageField, Part, PartField, Role};
use crate::json::Value;

fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

pub(crate) fn read_message(value: &Value) -> Message<'_> {
    let has_canonical_id = value.get("messageId").is_some();
    let has_canonical_ctx = value.get("contextId").is_some();
    let has_canonical_task = value.get("taskId").is_some();
    let has_canonical_refs = value.get("referenceTaskIds").is_some();
    Message(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "messageId" => MessageField::Id(value),
                    "message_id" if !has_canonical_id => MessageField::Id(value),
                    "contextId" => MessageField::Context(value),
                    "context_id" if !has_canonical_ctx => MessageField::Context(value),
                    "taskId" => MessageField::Task(value),
                    "task_id" if !has_canonical_task => MessageField::Task(value),
                    "metadata" => MessageField::Metadata(value),
                    "extensions" => MessageField::Extensions(value),
                    "referenceTaskIds" => MessageField::References(value),
                    "reference_task_ids" if !has_canonical_refs => MessageField::References(value),
                    "role" => MessageField::Role(match value.as_str() {
                        Some(role) if role.eq_ignore_ascii_case("user") || role == "ROLE_USER" => {
                            Role::User
                        }
                        Some(role)
                            if role.eq_ignore_ascii_case("agent") || role == "ROLE_AGENT" =>
                        {
                            Role::Agent
                        }
                        _ => match value.as_i64() {
                            Some(1) => Role::User,
                            Some(2) => Role::Agent,
                            _ => Role::Other(value),
                        },
                    }),
                    // A malformed member is omitted, never stated as an empty list.
                    "parts" if value.is_array() => MessageField::Parts(
                        value
                            .as_array()
                            .into_iter()
                            .flat_map(|parts| parts.iter())
                            .map(read_part)
                            .collect(),
                    ),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_part(value: &Value) -> Part<'_> {
    let has_canonical_media_type = value.get("mediaType").is_some();
    Part {
        tag: value.get("kind").and_then(|kind| kind.as_str()),
        fields: members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "kind" => PartField::Kind(value),
                    "text" if !value.is_null() => PartField::Text(value),
                    "file" => PartField::File(read_file(value)),
                    "data" => PartField::Data(value),
                    "raw" if !value.is_null() => PartField::Inline(value),
                    "url" if !value.is_null() => PartField::Url(value),
                    "filename" => PartField::Filename(value),
                    "mediaType" => PartField::MediaType(value),
                    "media_type" if !has_canonical_media_type => PartField::MediaType(value),
                    "metadata" => PartField::Metadata(value),
                    _ => return None,
                })
            })
            .collect(),
    }
}

fn read_file(value: &Value) -> File<'_> {
    if !value.is_object() {
        return File::Malformed(value);
    }
    File::Object(
        members(value)
            .map(|(name, value)| match name {
                // A null alternative is an absent one: it never hides the one that is stated.
                "bytes" if !value.is_null() => FileField::Bytes(value),
                "uri" if !value.is_null() => FileField::Uri(value),
                "name" => FileField::Name(value),
                "mimeType" => FileField::Mime(value),
                _ => FileField::Extension(name, value),
            })
            .collect(),
    )
}

use super::model::*;

pub(crate) fn read_task(value: &Value) -> Task<'_> {
    let has_canonical_ctx = value.get("contextId").is_some();
    Task(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "id" => TaskField::Id(value),
                    "contextId" => TaskField::Context(value),
                    "context_id" if !has_canonical_ctx => TaskField::Context(value),
                    "metadata" => TaskField::Metadata(value),
                    "status" => TaskField::Status(read_status(value)),
                    "artifacts" if value.is_array() => TaskField::Artifacts(
                        value
                            .as_array()
                            .into_iter()
                            .flat_map(|items| items.iter())
                            .map(read_artifact)
                            .collect(),
                    ),
                    "history" if value.is_array() => TaskField::History(
                        value
                            .as_array()
                            .into_iter()
                            .flat_map(|items| items.iter())
                            .map(read_message)
                            .collect(),
                    ),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_artifact(value: &Value) -> Artifact<'_> {
    let has_canonical_id = value.get("artifactId").is_some();
    Artifact(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "artifactId" => ArtifactField::Id(value),
                    "artifact_id" if !has_canonical_id => ArtifactField::Id(value),
                    "name" => ArtifactField::Name(value),
                    "description" => ArtifactField::Description(value),
                    "metadata" => ArtifactField::Metadata(value),
                    "extensions" => ArtifactField::Extensions(value),
                    "parts" if value.is_array() => ArtifactField::Parts(
                        value
                            .as_array()
                            .into_iter()
                            .flat_map(|items| items.iter())
                            .map(super::read_part)
                            .collect(),
                    ),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_status(value: &Value) -> Status<'_> {
    Status(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "state" => StatusField::State(value.as_str().and_then(crate::task::state_word)),
                    "message" if value.is_object() => StatusField::Message(read_message(value)),
                    "timestamp" => StatusField::Timestamp(value),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_status_update(value: &Value) -> StatusUpdate<'_> {
    let has_canonical_task = value.get("taskId").is_some();
    let has_canonical_ctx = value.get("contextId").is_some();
    StatusUpdate(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "taskId" => StatusUpdateField::Task(value),
                    "task_id" if !has_canonical_task => StatusUpdateField::Task(value),
                    "contextId" => StatusUpdateField::Context(value),
                    "context_id" if !has_canonical_ctx => StatusUpdateField::Context(value),
                    "metadata" => StatusUpdateField::Metadata(value),
                    "status" => StatusUpdateField::Status(read_status(value)),
                    "final" => StatusUpdateField::Final(value),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_artifact_update(value: &Value) -> ArtifactUpdate<'_> {
    let has_canonical_task = value.get("taskId").is_some();
    let has_canonical_ctx = value.get("contextId").is_some();
    let has_canonical_last = value.get("lastChunk").is_some();
    ArtifactUpdate(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "taskId" => ArtifactUpdateField::Task(value),
                    "task_id" if !has_canonical_task => ArtifactUpdateField::Task(value),
                    "contextId" => ArtifactUpdateField::Context(value),
                    "context_id" if !has_canonical_ctx => ArtifactUpdateField::Context(value),
                    "append" => ArtifactUpdateField::Append(value),
                    "lastChunk" => ArtifactUpdateField::LastChunk(value),
                    "last_chunk" if !has_canonical_last => ArtifactUpdateField::LastChunk(value),
                    "metadata" => ArtifactUpdateField::Metadata(value),
                    "artifact" => ArtifactUpdateField::Artifact(read_artifact(value)),
                    _ => return None,
                })
            })
            .collect(),
    )
}

pub(crate) fn read_configuration(
    value: Option<&Value>,
    source_v1: bool,
    include_default: bool,
) -> Configuration<'_> {
    let has_canonical_modes = value.is_some_and(|v| v.get("acceptedOutputModes").is_some());
    let has_canonical_history = value.is_some_and(|v| v.get("historyLength").is_some());
    let has_canonical_return = value.is_some_and(|v| v.get("returnImmediately").is_some());
    let mut fields = Vec::new();
    let mut has_mode = false;
    for (name, member) in value.into_iter().flat_map(members) {
        let field = match name {
            "acceptedOutputModes" => ConfigurationField::OutputModes(member),
            "accepted_output_modes" if !has_canonical_modes => {
                ConfigurationField::OutputModes(member)
            }
            "historyLength" => ConfigurationField::HistoryLength(member),
            "history_length" if !has_canonical_history => ConfigurationField::HistoryLength(member),
            "blocking" if !source_v1 => match member.as_bool() {
                Some(blocking) => ConfigurationField::Blocking(blocking),
                None => {
                    if !member.is_null() {
                        has_mode = true;
                    }
                    continue;
                }
            },
            "returnImmediately" if source_v1 => match member.as_bool() {
                Some(immediate) => ConfigurationField::Blocking(!immediate),
                None => {
                    if !member.is_null() {
                        has_mode = true;
                    }
                    continue;
                }
            },
            "return_immediately" if source_v1 && !has_canonical_return => match member.as_bool() {
                Some(immediate) => ConfigurationField::Blocking(!immediate),
                None => {
                    if !member.is_null() {
                        has_mode = true;
                    }
                    continue;
                }
            },
            _ => continue,
        };
        has_mode |= matches!(field, ConfigurationField::Blocking(_));
        fields.push(field);
    }
    if include_default && !has_mode {
        fields.push(ConfigurationField::Blocking(source_v1));
    }
    Configuration(fields)
}
