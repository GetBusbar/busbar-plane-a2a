// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bounds what one protobuf message expands to. An empty repeated message is two bytes on the wire and over a hundred
//! once decoded, so a body within core's size cap could still take gigabytes. The records a decoder would allocate for
//! are counted on the wire, before anything is decoded.

/// Length-delimited records (strings, bytes, submessages, map entries) one message may hold at every level together.
pub(crate) const RECORDS_MAX: usize = 150_000;

/// prost's own recursion limit.
const DEPTH_MAX: u32 = 100;

/// Which fields of an `lf.a2a.v1` or `google.protobuf` message hold submessages that can nest further records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A message none of whose submessages repeats anything.
    Flat,
    /// `SendMessageRequest`.
    SendRequest,
    /// `SendMessageConfiguration`.
    Configuration,
    /// `CancelTaskRequest`.
    CancelRequest,
    /// `SendMessageResponse`.
    SendResponse,
    /// `StreamResponse`.
    StreamResponse,
    /// `Task`.
    Task,
    /// `TaskStatus`.
    Status,
    /// `Message`.
    Message,
    /// `Part`.
    Part,
    /// `Artifact`.
    Artifact,
    /// `TaskStatusUpdateEvent`.
    StatusUpdate,
    /// `TaskArtifactUpdateEvent`.
    ArtifactUpdate,
    /// `google.protobuf.Struct`.
    Struct,
    /// An entry of `google.protobuf.Struct.fields`.
    StructEntry,
    /// `google.protobuf.Value`.
    Value,
    /// `google.protobuf.ListValue`.
    List,
}

impl Shape {
    const fn child(self, field: u64) -> Option<Shape> {
        Some(match (self, field) {
            (Shape::SendRequest, 2) => Shape::Message,
            (Shape::SendRequest, 3) => Shape::Configuration,
            (Shape::SendRequest, 4) | (Shape::CancelRequest, 3) => Shape::Struct,
            (Shape::SendResponse | Shape::StreamResponse, 1) => Shape::Task,
            (Shape::SendResponse | Shape::StreamResponse, 2) => Shape::Message,
            (Shape::StreamResponse, 3) => Shape::StatusUpdate,
            (Shape::StreamResponse, 4) => Shape::ArtifactUpdate,
            (Shape::Task, 3) => Shape::Status,
            (Shape::Task, 4) => Shape::Artifact,
            (Shape::Task, 5) => Shape::Message,
            (Shape::Task, 6) => Shape::Struct,
            (Shape::Status, 2) => Shape::Message,
            (Shape::Message, 5) => Shape::Part,
            (Shape::Message, 6) => Shape::Struct,
            (Shape::Part, 4) => Shape::Value,
            (Shape::Part, 5) => Shape::Struct,
            (Shape::Artifact, 4) => Shape::Part,
            (Shape::Artifact, 5) => Shape::Struct,
            (Shape::StatusUpdate, 3) => Shape::Status,
            (Shape::StatusUpdate, 4) => Shape::Struct,
            (Shape::ArtifactUpdate, 3) => Shape::Artifact,
            (Shape::ArtifactUpdate, 6) => Shape::Struct,
            (Shape::Struct, 1) => Shape::StructEntry,
            (Shape::StructEntry, 2) => Shape::Value,
            (Shape::Value, 5) => Shape::Struct,
            (Shape::Value, 6) => Shape::List,
            (Shape::List, 1) => Shape::Value,
            _ => return None,
        })
    }
}

/// Why a message is not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unbounded {
    Malformed,
    TooMany,
}

impl Unbounded {
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Unbounded::Malformed => "the gRPC message is not well-formed protobuf",
            Unbounded::TooMany => "the gRPC message holds more records than busbar reads",
        }
    }
}

/// Checks `message`, a `shape`, against [`RECORDS_MAX`].
pub(crate) fn check(shape: Shape, message: &[u8]) -> Result<(), Unbounded> {
    let mut left = RECORDS_MAX;
    count(shape, message, DEPTH_MAX, &mut left)
}

fn count(shape: Shape, mut rest: &[u8], depth: u32, left: &mut usize) -> Result<(), Unbounded> {
    let depth = depth.checked_sub(1).ok_or(Unbounded::Malformed)?;
    while !rest.is_empty() {
        let key = varint(&mut rest)?;
        match key & 7 {
            0 => {
                varint(&mut rest)?;
            }
            1 => {
                take(&mut rest, 8)?;
            }
            2 => {
                let len = usize::try_from(varint(&mut rest)?).map_err(|_| Unbounded::Malformed)?;
                let inner = take(&mut rest, len)?;
                *left = left.checked_sub(1).ok_or(Unbounded::TooMany)?;
                if let Some(child) = shape.child(key >> 3) {
                    count(child, inner, depth, left)?;
                }
            }
            5 => {
                take(&mut rest, 4)?;
            }
            // proto3 has no groups.
            _ => return Err(Unbounded::Malformed),
        }
    }
    Ok(())
}

fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], Unbounded> {
    let (head, tail) = rest.split_at_checked(len).ok_or(Unbounded::Malformed)?;
    *rest = tail;
    Ok(head)
}

fn varint(rest: &mut &[u8]) -> Result<u64, Unbounded> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, tail) = rest.split_first().ok_or(Unbounded::Malformed)?;
        *rest = tail;
        value |= u64::from(byte & 0x7F) << shift;
        if byte < 0x80 {
            return Ok(value);
        }
    }
    Err(Unbounded::Malformed)
}
