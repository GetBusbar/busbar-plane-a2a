// SPDX-License-Identifier: Apache-2.0
//! Borrowed output tree for the legacy mapper and IR writers.
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use sonic_rs::Value;

/// A JSON document written in a fixed member order: what every map here builds, borrowing what it keeps.
pub(crate) enum J<'a> {
    /// A value kept as the input wrote it.
    Raw(&'a Value),
    Message(super::Message<'a>, bool),
    Part(&'a super::Part<'a>, bool),
    Task(super::Task<'a>, bool),
    StatusUpdate(super::StatusUpdate<'a>, bool),
    ArtifactUpdate(super::ArtifactUpdate<'a>, bool),
    Configuration(&'a super::Configuration<'a>, bool),
    Request(super::Request<'a>, bool),
    Str(&'a str),
    Text(String),
    Num(u64),
    Obj(Vec<(&'a str, J<'a>)>),
}

impl Serialize for J<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            J::Raw(value) => value.serialize(s),
            J::Message(value, v1) => super::write::message(value, *v1, s),
            J::Part(value, v1) => super::write::part(value, *v1, s),
            J::Task(value, v1) => super::write::task(value, *v1, s),
            J::StatusUpdate(value, v1) => super::write::status_update(value, *v1, s),
            J::ArtifactUpdate(value, v1) => super::write::artifact_update(value, *v1, s),
            J::Configuration(value, v1) => super::write::configuration(value, *v1, s),
            J::Request(request, v1) => request.serialize(*v1, s),
            J::Str(text) => s.serialize_str(text),
            J::Text(text) => s.serialize_str(text),
            J::Num(n) => s.serialize_u64(*n),
            J::Obj(members) => {
                let mut map = s.serialize_map(Some(members.len()))?;
                for (name, value) in members {
                    map.serialize_entry(name, value)?;
                }
                map.end()
            }
        }
    }
}
