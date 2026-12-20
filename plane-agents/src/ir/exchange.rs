// SPDX-License-Identifier: Apache-2.0
//! Content crossing the binding boundary. Writers receive the selected fields, never the source envelope.

use super::{
    read_artifact_update, read_configuration, read_message, read_status_update, read_task, wire::J,
    write_artifact_update, write_configuration, write_message, write_status_update, write_task,
    ArtifactUpdate, Configuration, Message, MessageField, Op, PushConfig, RpcFail, StatusUpdate,
    Task,
};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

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
    /// The tenant an HTTP+JSON route names in its path rather than its body.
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
    /// The agent's opaque task id, from the caller's task record or its resource name.
    ResolvedId(String),
    HistoryLength(&'a Value),
    Metadata(&'a Value),
    Tenant(&'a Value),
    /// The bound tenant recovered from a caller's task record when a REST v1 path omitted it.
    ResolvedTenant(String),
}

impl<'a> Request<'a> {
    /// `source_v1` is the caller's version and `target_v1` the agent's: a unary send that changes version states
    /// its execution mode explicitly, since the two versions default it differently. An A2A 0.3 message whose part
    /// names no 0.3 kind is refused InvalidParams ([`v03_parts_tagged`]).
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
        let mut fields: Vec<Field<'a>> = params
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|o| o.iter())
            .filter_map(|(key, v)| {
                Some(match key {
                    "message" if op.creates_task() => Field::Message(read_message(v)),
                    "configuration" if op.creates_task() => Field::Configuration(
                        read_configuration(Some(v), source_v1, include_default),
                    ),
                    "metadata" if op.creates_task() || op == Op::CancelTask => Field::Metadata(v),
                    "id" if matches!(op, Op::GetTask | Op::CancelTask | Op::Subscribe) => {
                        Field::Id(v)
                    }
                    "historyLength" if op == Op::GetTask => Field::HistoryLength(v),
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

    /// Name the task by `id` when the call's params carry no bare id (a resource name, or a path the caller's
    /// task record resolved). Every target binding takes a bare id.
    pub(crate) fn resolve_id(&mut self, id: String) {
        if !matches!(self.op, Op::GetTask | Op::CancelTask | Op::Subscribe) || self.id().is_some() {
            return;
        }
        if let Params::Fields(fields) = &mut self.params {
            fields.retain(|f| !matches!(f, Field::Id(_)));
            fields.push(Field::ResolvedId(id));
        }
    }

    /// The tenant named in the request's fields or route, if any.
    pub(crate) fn tenant(&self) -> Option<&'a Value> {
        match &self.route_tenant {
            Some(TenantValue::Raw(v)) => Some(*v),
            _ => self.fields().iter().find_map(|f| match f {
                Field::Tenant(v) => Some(*v),
                _ => None,
            }),
        }
    }

    /// Carry the bound tenant recovered from a caller's task record onto outbound translations.
    pub(crate) fn resolve_tenant(&mut self, tenant: String) {
        if let Params::Fields(fields) = &mut self.params {
            fields.retain(|f| !matches!(f, Field::Tenant(_) | Field::ResolvedTenant(_)));
            fields.push(Field::ResolvedTenant(tenant));
        }
    }

    /// Move the body's tenant to the route (`keep`), or drop it: an HTTP+JSON agent takes it in its path only.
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

    /// The tenant the route names, if any.
    pub(crate) fn route_tenant(&self) -> Option<&TenantValue<'a>> {
        self.route_tenant.as_ref()
    }

    pub(crate) fn history_length(&self) -> Option<u64> {
        self.fields()
            .iter()
            .find_map(|f| match f {
                Field::HistoryLength(v) => Some(*v),
                _ => None,
            })
            .and_then(Value::as_u64)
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

/// Every part of an A2A 0.3 message names its kind, `text`, `file` or `data` (A2A 0.3.0 section 6.5: `Part` is the
/// union of the three, each tagged by its `kind`). A part with no kind, or another word, is no part of the version
/// the caller spoke: it is refused, never read by whichever members it happens to carry.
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

    pub(crate) fn write(self, op: Op, v1: bool) -> J<'a> {
        let (name, payload) = match self {
            Self::Task(t) => ("task", write_task(t, v1)),
            Self::Message(m) => ("message", write_message(m, v1)),
            Self::Status(s) => ("statusUpdate", write_status_update(s, v1)),
            Self::Artifact(a) => ("artifactUpdate", write_artifact_update(a, v1)),
        };
        if v1 && !matches!(op, Op::GetTask | Op::CancelTask) {
            J::Obj(vec![(name, payload)])
        } else {
            payload
        }
    }
}
