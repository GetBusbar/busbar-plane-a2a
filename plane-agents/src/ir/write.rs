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

pub(crate) fn write_part(part: Part<'_>, v1: bool) -> J<'_> {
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
struct WrittenPart<'a, 'b>(&'b Part<'a>, bool);

impl Serialize for Parts<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for part in self.0 {
            seq.serialize_element(&WrittenPart(part, self.1))?;
        }
        seq.end()
    }
}

impl Serialize for WrittenPart<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        part(self.0, self.1, serializer)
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
