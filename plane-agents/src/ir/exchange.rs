// SPDX-License-Identifier: Apache-2.0
//! Content crossing the binding boundary. Writers receive the selected fields, never the source envelope.

use super::{
    read_artifact_update, read_configuration, read_message, read_status_update, read_task,
    untag_parts, wire::J, write_artifact_update, write_configuration, write_message,
    write_status_update, write_task, Artifact, ArtifactField, ArtifactUpdate, ArtifactUpdateField,
    Configuration, Message, MessageField, Op, PushConfig, RpcFail, Status, StatusField,
    StatusUpdate, StatusUpdateField, Task, TaskField,
};
use crate::json::{JsonValueTrait, Value};

pub(crate) enum TenantValue<'a> {
    Raw(&'a Value),
    Resolved(String),
}

impl TenantValue<'_> {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Raw(v) => v.as_str(),
            Self::Resolved(s) => Some(s.as_str()),
        }
    }
}

pub(crate) struct Request<'a> {
    pub(crate) op: Op,
    params: Params<'a>,
    route_tenant: Option<TenantValue<'a>>,
}

enum Params<'a> {
    Fields(Vec<Field<'a>>),
    Registration(PushConfig<'a>),
}

enum Field<'a> {
    Message(Message<'a>),
    Configuration(Configuration<'a>),
    Id(&'a Value),
    ResolvedId(String),
    HistoryLength(u64),
    Metadata(&'a Value),
    Tenant(&'a Value),
    ResolvedTenant(String),
}

/// A `historyLength` in either form ProtoJSON takes, an integer or its decimal string.
pub(super) fn history_count(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

impl<'a> Request<'a> {
    pub(crate) fn read(
        op: Op,
        params: Option<&'a Value>,
        source_v1: bool,
        target_v1: bool,
    ) -> Result<Self, RpcFail> {
        if op == Op::PushSet {
            return Ok(Self::registration(PushConfig::read(params)?));
        }
        if !matches!(
            op,
            Op::Send | Op::Stream | Op::GetTask | Op::CancelTask | Op::Subscribe
        ) {
            return Err(RpcFail::invalid_params(
                "this operation is never sent to an agent",
            ));
        }
        // Only unary sends have binding-dependent defaults for the execution mode.
        let include_default = op == Op::Send && source_v1 != target_v1;
        let snake_history =
            source_v1 && params.is_some_and(|params| params.get("historyLength").is_none());
        let mut fields: Vec<Field<'a>> = params
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|o| o.iter())
            .filter_map(|(key, v)| {
                Some(match key {
                    "message" if op.creates_task() => {
                        let mut message = read_message(v);
                        if source_v1 {
                            message.untag();
                        }
                        Field::Message(message)
                    }
                    "configuration" if op.creates_task() => Field::Configuration(
                        read_configuration(Some(v), source_v1, include_default),
                    ),
                    "metadata" if op.creates_task() || op == Op::CancelTask => Field::Metadata(v),
                    "id" if matches!(op, Op::GetTask | Op::CancelTask | Op::Subscribe) => {
                        Field::Id(v)
                    }
                    "historyLength" if op == Op::GetTask => Field::HistoryLength(history_count(v)?),
                    "history_length" if op == Op::GetTask && snake_history => {
                        Field::HistoryLength(history_count(v)?)
                    }
                    "tenant" if source_v1 => Field::Tenant(v),
                    _ => return None,
                })
            })
            .collect();
        if !source_v1
            && fields
                .iter()
                .any(|f| matches!(f, Field::Message(m) if !v03_parts_tagged(m)))
        {
            return Err(RpcFail::invalid_params(
                "an A2A 0.3 message part names its kind: text, file or data",
            ));
        }
        if include_default && !fields.iter().any(|f| matches!(f, Field::Configuration(_))) {
            fields.push(Field::Configuration(read_configuration(
                None, source_v1, true,
            )));
        }
        Ok(Self {
            op,
            params: Params::Fields(fields),
            route_tenant: None,
        })
    }

    pub(crate) fn registration(config: PushConfig<'a>) -> Self {
        Self {
            op: Op::PushSet,
            params: Params::Registration(config),
            route_tenant: None,
        }
    }

    fn fields(&self) -> &[Field<'a>] {
        match &self.params {
            Params::Fields(fields) => fields,
            Params::Registration(_) => &[],
        }
    }

    pub(crate) fn id(&self) -> Option<&str> {
        if let Params::Registration(config) = &self.params {
            return config.task_id;
        }
        self.fields().iter().find_map(|f| match f {
            Field::Id(v) => v.as_str(),
            Field::ResolvedId(id) => Some(id.as_str()),
            _ => None,
        })
    }

    pub(crate) fn resolve_id(&mut self, id: String) {
        if !matches!(self.op, Op::GetTask | Op::CancelTask | Op::Subscribe) || self.id().is_some() {
            return;
        }
        if let Params::Fields(fields) = &mut self.params {
            fields.retain(|f| !matches!(f, Field::Id(_)));
            fields.push(Field::ResolvedId(id));
        }
    }

    pub(crate) fn tenant(&self) -> Option<&'a Value> {
        match &self.route_tenant {
            Some(TenantValue::Raw(v)) => Some(*v),
            _ => self.fields().iter().find_map(|f| match f {
                Field::Tenant(v) => Some(*v),
                _ => None,
            }),
        }
    }

    pub(crate) fn resolve_tenant(&mut self, tenant: String) {
        if let Params::Fields(fields) = &mut self.params {
            fields.retain(|f| !matches!(f, Field::Tenant(_) | Field::ResolvedTenant(_)));
            fields.push(Field::ResolvedTenant(tenant));
        }
    }

    pub(crate) fn tenant_to_route(&mut self, keep: bool) {
        match &mut self.params {
            Params::Fields(fields) => {
                let mut tenant = None;
                fields.retain_mut(|f| match f {
                    Field::Tenant(v) => {
                        tenant = Some(TenantValue::Raw(v));
                        false
                    }
                    Field::ResolvedTenant(s) => {
                        tenant = Some(TenantValue::Resolved(std::mem::take(s)));
                        false
                    }
                    _ => true,
                });
                self.route_tenant = tenant.filter(|_| keep);
            }
            Params::Registration(config) => {
                let tenant = config.tenant.take();
                self.route_tenant = tenant.filter(|_| keep).map(TenantValue::Raw);
            }
        }
    }

    pub(crate) fn route_tenant(&self) -> Option<&TenantValue<'a>> {
        self.route_tenant.as_ref()
    }

    pub(crate) fn history_length(&self) -> Option<u64> {
        self.fields().iter().find_map(|f| match f {
            Field::HistoryLength(n) => Some(*n),
            _ => None,
        })
    }

    pub(crate) fn metadata(&self) -> Option<&'a Value> {
        self.fields().iter().find_map(|f| match f {
            Field::Metadata(v) => Some(*v),
            _ => None,
        })
    }

    pub(crate) fn write(self, v1: bool) -> J<'a> {
        J::Request(self, v1)
    }

    pub(super) fn serialize<S: serde::Serializer>(
        &self,
        v1: bool,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        use serde::Serialize;
        let fields = match &self.params {
            Params::Registration(config) => return config.registration(v1).serialize(serializer),
            Params::Fields(fields) => fields,
        };
        let mut map = serializer.serialize_map(None)?;
        for field in fields {
            match field {
                Field::Message(m) => {
                    map.serialize_entry("message", &super::write::WrittenMessage(m, v1))?
                }
                Field::Configuration(c) => {
                    map.serialize_entry("configuration", &write_configuration(c, v1))?
                }
                Field::Id(v) => map.serialize_entry("id", v)?,
                Field::ResolvedId(id) => map.serialize_entry("id", id)?,
                Field::HistoryLength(v) => map.serialize_entry("historyLength", v)?,
                Field::Metadata(v) => map.serialize_entry("metadata", v)?,
                Field::Tenant(v) if v1 => map.serialize_entry("tenant", v)?,
                Field::ResolvedTenant(t) if v1 => map.serialize_entry("tenant", t)?,
                Field::Tenant(_) | Field::ResolvedTenant(_) => {}
            }
        }
        map.end()
    }
}

/// Counts of content in the submitted request. A data part's own JSON is opaque.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContentFacts {
    pub(crate) messages: u64,
    pub(crate) parts: u64,
}

impl ContentFacts {
    pub(crate) fn submission(op: Op, params: Option<&Value>) -> Self {
        let Some(value) = params
            .and_then(|p| p.get("message"))
            .filter(|v| op.creates_task() && v.is_object())
        else {
            return Self::default();
        };
        let message = read_message(value);
        Self {
            messages: 1,
            parts: message
                .0
                .iter()
                .find_map(|field| match field {
                    MessageField::Parts(parts) => Some(parts.len() as u64),
                    _ => None,
                })
                .unwrap_or(0),
        }
    }
}

fn untag_status(status: &mut Status<'_>) {
    for field in &mut status.0 {
        if let StatusField::Message(message) = field {
            message.untag();
        }
    }
}

fn untag_artifact(artifact: &mut Artifact<'_>) {
    for field in &mut artifact.0 {
        if let ArtifactField::Parts(parts) = field {
            untag_parts(parts);
        }
    }
}

// The task a read or a cancel answers with stands alone.
fn under_arm<'a>(op: Op, arm: &'static str, payload: J<'a>) -> J<'a> {
    if matches!(op, Op::GetTask | Op::CancelTask) {
        payload
    } else {
        J::Obj(vec![(arm, payload)])
    }
}

pub(crate) enum Event<'a> {
    Task(Task<'a>),
    Message(Message<'a>),
    Status(StatusUpdate<'a>),
    Artifact(ArtifactUpdate<'a>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Payload {
    Task,
    Message,
    StatusUpdate,
    ArtifactUpdate,
}

pub(crate) const PAYLOAD_ARMS: [(&str, Payload); 4] = [
    ("task", Payload::Task),
    ("message", Payload::Message),
    ("statusUpdate", Payload::StatusUpdate),
    ("artifactUpdate", Payload::ArtifactUpdate),
];

// A2A 0.3.0 §6.5 requires every part to carry a `kind` discriminator (`text`, `file`, or `data`).
fn v03_parts_tagged(message: &Message<'_>) -> bool {
    message.0.iter().all(|field| match field {
        MessageField::Parts(parts) => parts
            .iter()
            .all(|part| matches!(part.tag, Some("text" | "file" | "data"))),
        _ => true,
    })
}

pub(crate) fn payload_of(value: &Value) -> (Payload, &Value) {
    for (name, payload) in PAYLOAD_ARMS {
        if let Some(inner) = value.get(name).filter(|inner| inner.is_object()) {
            return (payload, inner);
        }
    }
    let payload = match value.get("kind").as_str() {
        Some("message") => Payload::Message,
        Some("status-update") => Payload::StatusUpdate,
        Some("artifact-update") => Payload::ArtifactUpdate,
        _ => Payload::Task,
    };
    (payload, value)
}

impl<'a> Event<'a> {
    /// See [`Message::untag`]: for an answer an A2A 1.0 agent wrote.
    pub(crate) fn untag(&mut self) {
        match self {
            Self::Task(task) => {
                for field in &mut task.0 {
                    match field {
                        TaskField::Status(status) => untag_status(status),
                        TaskField::Artifacts(artifacts) => {
                            artifacts.iter_mut().for_each(untag_artifact);
                        }
                        TaskField::History(messages) => {
                            messages.iter_mut().for_each(Message::untag);
                        }
                        _ => {}
                    }
                }
            }
            Self::Message(message) => message.untag(),
            Self::Status(update) => {
                for field in &mut update.0 {
                    if let StatusUpdateField::Status(status) = field {
                        untag_status(status);
                    }
                }
            }
            Self::Artifact(update) => {
                for field in &mut update.0 {
                    if let ArtifactUpdateField::Artifact(artifact) = field {
                        untag_artifact(artifact);
                    }
                }
            }
        }
    }

    pub(crate) fn read(op: Op, value: &'a Value) -> Self {
        let (kind, inner) = payload_of(value);
        if matches!(op, Op::GetTask | Op::CancelTask) {
            return Self::Task(read_task(inner));
        }
        match kind {
            Payload::Task => Self::Task(read_task(inner)),
            Payload::Message => Self::Message(read_message(inner)),
            Payload::StatusUpdate => Self::Status(read_status_update(inner)),
            Payload::ArtifactUpdate => Self::Artifact(read_artifact_update(inner)),
        }
    }

    /// A2A 1.0 wraps every send and stream payload under its arm; A2A 0.3 tags it with `kind`.
    pub(crate) fn write(self, op: Op, v1: bool) -> J<'a> {
        let arm = self.arm();
        let payload = match self {
            Self::Task(t) => write_task(t, v1),
            Self::Message(m) => write_message(m, v1),
            Self::Status(s) => write_status_update(s, v1),
            Self::Artifact(a) => write_artifact_update(a, v1),
        };
        if v1 {
            under_arm(op, arm, payload)
        } else {
            payload
        }
    }

    const fn arm(&self) -> &'static str {
        match self {
            Self::Task(_) => "task",
            Self::Message(_) => "message",
            Self::Status(_) => "statusUpdate",
            Self::Artifact(_) => "artifactUpdate",
        }
    }
}
