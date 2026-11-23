// SPDX-License-Identifier: Apache-2.0
//! Readers for the common Message/Part model carried by both A2A versions.

use super::{File, FileField, Message, MessageField, Part, PartField, Role};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

pub(crate) fn read_message(value: &Value) -> Message<'_> {
    Message(
        members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "messageId" => MessageField::Id(value),
                    "contextId" => MessageField::Context(value),
                    "taskId" => MessageField::Task(value),
                    "metadata" => MessageField::Metadata(value),
                    "extensions" => MessageField::Extensions(value),
                    "referenceTaskIds" => MessageField::References(value),
                    "role" => MessageField::Role(match value.as_str() {
                        Some(role) if role.eq_ignore_ascii_case("user") || role == "ROLE_USER" => {
                            Role::User
                        }
                        Some(role)
                            if role.eq_ignore_ascii_case("agent") || role == "ROLE_AGENT" =>
                        {
                            Role::Agent
                        }
                        _ => Role::Other(value),
                    }),
                    "parts" => MessageField::Parts(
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
    Part {
        tag: value.get("kind").and_then(|kind| kind.as_str()),
        fields: members(value)
            .filter_map(|(name, value)| {
                Some(match name {
                    "kind" => PartField::Kind(value),
                    "text" => PartField::Text(value),
                    "file" => PartField::File(read_file(value)),
                    "data" => PartField::Data(value),
                    "raw" => PartField::Inline(value),
                    "url" => PartField::Url(value),
                    "filename" => PartField::Filename(value),
                    "mediaType" => PartField::MediaType(value),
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
                "bytes" => FileField::Bytes(value),
                "uri" => FileField::Uri(value),
                "name" => FileField::Name(value),
                "mimeType" => FileField::Mime(value),
                _ => FileField::Extension(name, value),
            })
            .collect(),
    )
}
