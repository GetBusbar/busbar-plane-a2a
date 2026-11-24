// SPDX-License-Identifier: Apache-2.0
//! A webhook registration after the plane has read the config fields it accepts.
//! Neither the model nor its authentication implements Debug.
use super::RpcFail;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use sonic_rs::{JsonValueTrait, Value};

#[derive(Clone, Copy)]
pub(crate) struct Authentication<'a> {
    pub(crate) scheme: &'a str,
    pub(crate) credentials: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(crate) struct PushConfig<'a> {
    pub(crate) tenant: Option<&'a Value>,
    pub(crate) task_id: Option<&'a str>,
    pub(crate) id: Option<&'a str>,
    pub(crate) url: &'a str,
    /// The config's own `token` (A2A: "a token unique for this task or session"), which the receiver of a
    /// notification expects back in `X-A2A-Notification-Token`. Busbar's registration with an agent carries its
    /// per-task push token here; a caller's set naming one is refused by [`crate::push::set_fields`].
    pub(crate) token: Option<&'a str>,
    pub(crate) authentication: Option<Authentication<'a>>,
}
/// The longest config id taken: the key-text bound of the IF's handles (HANDLE, SIGNAL, CHANNEL keys).
const ID_MAX: usize = 128;
/// Why a caller's config `token` is refused (busbar takes none from a caller; only its own registration states one).
const TOKEN_NOT_TAKEN: &str =
    "a push notification config `token` is not taken: no header or body member of a delivery \
     would carry it; name the webhook's credential in `authentication`";
/// UnsupportedOperation (-32004).
fn unsupported(detail: &str) -> RpcFail {
    RpcFail {
        code: -32004,
        reason: "UNSUPPORTED_OPERATION",
        message: detail.to_owned(),
        http: 400,
        id: None,
    }
}

/// Where a set verb's config sits under its params (or body): flat (v1.0), or nested (v0.3, and v1.0's `config`).
const CONFIG_PATHS: [&[&str]; 4] = [
    &[],
    &["pushNotificationConfig"],
    &["config"],
    &["config", "pushNotificationConfig"],
];

/// An HTTP token (RFC 9110 `tchar`): what an authentication scheme is spelled in.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Bytes an HTTP field value can carry: no control byte but HTAB, no DEL.
fn is_field_value(text: &str) -> bool {
    text.bytes()
        .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
}

/// A config id busbar holds and repeats in paths: 1..=[`ID_MAX`] bytes of URL-unreserved characters.
fn is_config_id(text: &str) -> bool {
    (1..=ID_MAX).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

impl<'a> Authentication<'a> {
    fn read(auth: &'a Value) -> Result<Self, RpcFail> {
        let scheme = auth.get("scheme").and_then(Value::as_str).or_else(|| {
            auth.get("schemes").and_then(|s| s.get(0)).and_then(Value::as_str)
        }).filter(|s| is_token(s)).ok_or_else(|| RpcFail::invalid_params(
            "a push notification config's `authentication` must name its HTTP authentication scheme \
             (`scheme`, or `schemes[0]`)",
        ))?;
        let credentials = auth
            .get("credentials")
            .filter(|v| !v.is_null())
            .map(|value| {
                value.as_str().filter(|s| is_field_value(s)).ok_or_else(|| {
                    RpcFail::invalid_params(
                "a push notification config's `credentials` must be text an HTTP header can carry",
            )
                })
            })
            .transpose()?;
        Ok(Self {
            scheme,
            credentials,
        })
    }
}

impl<'a> PushConfig<'a> {
    pub(crate) fn read(scope: Option<&'a Value>) -> Result<Self, RpcFail> {
        let selected = scope.and_then(|scope| {
            CONFIG_PATHS.iter().find_map(|path| {
                let at = path.iter().try_fold(scope, |v, key| v.get(*key))?;
                at.get("url").and_then(|u| u.as_str()).map(|url| (at, url))
            })
        });
        let Some((config, url)) = selected else {
            return Err(RpcFail::invalid_params(
                "a push notification config must name the `url` busbar is to call",
            ));
        };
        let token = match config
            .get("token")
            .filter(|v| !v.is_null())
            .map(Value::as_str)
        {
            None | Some(Some("")) => None,
            Some(Some(token)) if is_field_value(token) => Some(token),
            _ => return Err(unsupported(TOKEN_NOT_TAKEN)),
        };
        let id = match config.get("id").filter(|v| !v.is_null()).map(Value::as_str) {
            None | Some(Some("")) => None,
            Some(Some(id)) if is_config_id(id) => Some(id),
            _ => return Err(RpcFail::invalid_params(
                "a push notification config `id` is 1 to 128 letters, digits, `-`, `.`, `_` or `~`",
            )),
        };
        let authentication = config
            .get("authentication")
            .filter(|v| !v.is_null())
            .map(Authentication::read)
            .transpose()?;
        Ok(Self {
            tenant: config
                .get("tenant")
                .or_else(|| scope.and_then(|s| s.get("tenant"))),
            task_id: scope.and_then(|s| s.get("taskId")).and_then(Value::as_str),
            id,
            url,
            token,
            authentication,
        })
    }

    /// UnsupportedOperation for a caller's set that names a `token`: busbar does not take one from a caller.
    pub(crate) fn caller_token_refused(&self) -> Option<RpcFail> {
        self.token.map(|_| unsupported(TOKEN_NOT_TAKEN))
    }
}

/// Versioned wire view. Public set/get/list answers have no authentication field.
pub(crate) struct WirePush<'a> {
    config: PushConfig<'a>,
    v1: bool,
    public: bool,
}

impl<'a> WirePush<'a> {
    pub(crate) fn of(v1: bool, task: &'a str, id: &'a str, url: &'a str) -> Self {
        Self {
            config: PushConfig {
                tenant: None,
                task_id: Some(task),
                id: Some(id),
                url,
                token: None,
                authentication: None,
            },
            v1,
            public: true,
        }
    }
}

impl<'a> PushConfig<'a> {
    pub(crate) fn registration(self, v1: bool) -> WirePush<'a> {
        WirePush {
            config: self,
            v1,
            public: false,
        }
    }
}

struct WireAuth<'a>(&'a Authentication<'a>, bool);
impl Serialize for WireAuth<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if self.1 {
            map.serialize_entry("scheme", self.0.scheme)?;
        } else {
            map.serialize_entry("schemes", &[self.0.scheme])?;
        }
        if let Some(credentials) = self.0.credentials {
            map.serialize_entry("credentials", credentials)?;
        }
        map.end()
    }
}

struct Inner<'a>(&'a WirePush<'a>);
impl Inner<'_> {
    fn fields<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        let wire = self.0;
        if let Some(id) = wire.config.id {
            map.serialize_entry("id", id)?;
        }
        if wire.v1 && wire.public {
            if let Some(task) = wire.config.task_id {
                map.serialize_entry("taskId", task)?;
            }
        }
        map.serialize_entry("url", wire.config.url)?;
        // A public answer never repeats a token; only a registration states one.
        if let (Some(token), false) = (wire.config.token, wire.public) {
            map.serialize_entry("token", token)?;
        }
        if let Some(auth) = &wire.config.authentication {
            map.serialize_entry("authentication", &WireAuth(auth, wire.v1))?;
        }
        Ok(())
    }
}
impl Serialize for Inner<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        self.fields(&mut map)?;
        map.end()
    }
}

impl Serialize for WirePush<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if self.v1 {
            if let Some(tenant) = self.config.tenant {
                map.serialize_entry("tenant", tenant)?;
            }
        }
        if !(self.v1 && self.public) {
            if let Some(task) = self.config.task_id {
                map.serialize_entry("taskId", task)?;
            }
        }
        if self.v1 {
            Inner(self).fields(&mut map)?;
        } else {
            map.serialize_entry("pushNotificationConfig", &Inner(self))?;
        }
        map.end()
    }
}
