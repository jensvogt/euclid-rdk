//! Request and response types of the EAG (Euclid API Gateway) module.
//!
//! Field names are the wire names in camelCase. Response types default every field, so a field
//! the server leaves out reads as `None`/empty instead of failing the whole response. Request
//! fields left `None` are omitted from the body, as euclid-jdk does.

use crate::MatchType;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::serde_util::{lenient_string, lenient_u64};

// ---------------------------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------------------------

/// What a route requires of a caller before the API gateway forwards a request.
///
/// A property of the route rather than of the gateway, so one application can serve a public read
/// and an operation only a euclid principal may perform behind the same listener.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RouteAuthentication {
    /// Anyone may call it.
    None,
    /// A euclid principal must authenticate.
    Euclid,
    /// HTTP basic authentication.
    Basic,
    /// Anything this client does not know, or none given.
    #[default]
    Unknown,
}

impl RouteAuthentication {
    /// The spelling on the wire: `NONE`, `EUCLID`, `BASIC`, `UNKNOWN`.
    pub fn wire_value(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Euclid => "EUCLID",
            Self::Basic => "BASIC",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Reads a wire value case-insensitively; anything unrecognized is [`Unknown`](Self::Unknown).
    pub fn from_wire_value(value: &str) -> Self {
        [Self::None, Self::Euclid, Self::Basic]
            .into_iter()
            .find(|a| a.wire_value().eq_ignore_ascii_case(value))
            .unwrap_or(Self::Unknown)
    }
}

impl Serialize for RouteAuthentication {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.wire_value())
    }
}

impl<'de> Deserialize<'de> for RouteAuthentication {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(lenient_string(d)?
            .map(|v| Self::from_wire_value(&v))
            .unwrap_or_default())
    }
}

/// What the API gateway does with a request a route matches.
///
/// The distinction is "who reads the body": a proxied request is buffered whole and handed on, an
/// upload is streamed straight through to ESM in parts and never held in memory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RouteType {
    /// Forwards it to an application or to one action of a euclid module. What a route is unless
    /// it says otherwise - also what a route stored before route types existed reads as.
    #[default]
    Proxy,
    /// Is the endpoint itself: streams the request body into an ESM bucket (see [`UploadSpec`]).
    Upload,
    /// A stored value this client does not recognize. Only ever read back, never meant to be
    /// sent - the server refuses it with 400.
    Unknown,
}

impl RouteType {
    /// The spelling on the wire: `PROXY`, `UPLOAD`, `UNKNOWN`.
    pub fn wire_value(self) -> &'static str {
        match self {
            Self::Proxy => "PROXY",
            Self::Upload => "UPLOAD",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Reads a wire value case-insensitively. Empty is [`Proxy`](Self::Proxy), as a route stored
    /// before the type existed is; anything present but unrecognized is
    /// [`Unknown`](Self::Unknown) rather than being passed off as a proxy route.
    pub fn from_wire_value(value: &str) -> Self {
        if value.is_empty() {
            return Self::Proxy;
        }
        [Self::Proxy, Self::Upload]
            .into_iter()
            .find(|t| t.wire_value().eq_ignore_ascii_case(value))
            .unwrap_or(Self::Unknown)
    }
}

impl Serialize for RouteType {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.wire_value())
    }
}

impl<'de> Deserialize<'de> for RouteType {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(lenient_string(d)?
            .map(|v| Self::from_wire_value(&v))
            .unwrap_or_default())
    }
}

/// What a listener speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Protocol {
    #[default]
    Http,
    Https,
}

impl Protocol {
    /// The spelling on the wire: `http` or `https`.
    pub fn wire_value(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// `https` (any case) is [`Https`](Self::Https); anything else is [`Http`](Self::Http).
    pub fn from_wire_value(value: &str) -> Self {
        if value.eq_ignore_ascii_case("https") {
            Self::Https
        } else {
            Self::Http
        }
    }
}

impl<'de> Deserialize<'de> for Protocol {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(lenient_string(d)?
            .map(|v| Self::from_wire_value(&v))
            .unwrap_or_default())
    }
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// Reads a list that may arrive as `null`, which is empty.
fn null_as_empty<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}

fn default_true() -> bool {
    true
}

/// A path the API gateway publishes, and what it forwards to: an application, or one action of a
/// euclid module - or, for an [upload route](RouteType::Upload), the bucket it writes into.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub ern: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Whether the route forwards ([`RouteType::Proxy`]) or stores uploads
    /// ([`RouteType::Upload`]). [`RouteType::Proxy`] when the server leaves it out, as one that
    /// predates route types does; [`RouteType::Unknown`] only for a type this client does not know.
    #[serde(default, rename = "type")]
    pub kind: RouteType,
    /// Where an upload route stores what it receives; all empty on a proxy route, which never reads
    /// it (and when the server leaves it out).
    #[serde(default)]
    pub upload: UploadSpec,
    /// The application serving this path, or empty for a module or upload route.
    #[serde(default)]
    pub application_id: Option<String>,
    /// The euclid module this route reaches instead of an application, e.g. `"eam"`.
    #[serde(default)]
    pub module_target: Option<String>,
    #[serde(default)]
    pub module_action: Option<String>,
    /// HTTP methods served; empty for all.
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub authentication: RouteAuthentication,
    /// The addresses and CIDR ranges a request may come from, as the server stores them; empty for
    /// anywhere. Checked before authentication, against the address the connection itself comes
    /// from - not an `X-Forwarded-For` header, so behind a proxy it is the proxy's.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub allowed_sources: Vec<String>,
    /// Seconds the gateway gives the backend before giving up on a request; 0 for the gateway's
    /// default.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub timeout: u64,
    /// Whether the route is in service; `true` when the server leaves it out.
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default, deserialize_with = "lenient_string")]
    pub created: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    pub modified: Option<String>,
}

impl Default for Route {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("every Route field has a default")
    }
}

impl Route {
    /// Whether the route reaches a euclid module action rather than an application.
    pub fn is_module_route(&self) -> bool {
        self.module_target.as_deref().is_some_and(|t| !t.is_empty())
    }

    /// Whether the route answers only the sources it lists, rather than anybody.
    pub fn is_restricted(&self) -> bool {
        !self.allowed_sources.is_empty()
    }

    /// Whether the route terminates requests at the gateway and writes their bodies into a
    /// bucket, rather than forwarding them anywhere.
    pub fn is_upload_route(&self) -> bool {
        self.kind == RouteType::Upload
    }
}

/// Where an upload route puts what it receives, and what it accepts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UploadSpec {
    /// ERN of the ESM bucket objects are written to.
    pub bucket: Option<String>,
    /// Prefix every key is confined to, or empty for the whole bucket.
    pub key_prefix: Option<String>,
    /// Largest body accepted, in bytes; 0 is no limit beyond the listener's.
    #[serde(deserialize_with = "lenient_u64")]
    pub max_bytes: u64,
    /// Bytes per part streamed to ESM, and the size under which a body is stored with a single
    /// put instead of a multipart upload.
    #[serde(deserialize_with = "lenient_u64")]
    pub part_size: u64,
    /// Content types accepted; empty for any.
    pub content_types: Vec<String>,
}

/// Body of `create-route` and `update-route`, and the changes of a [`CopyRouteRequest`]. Fields
/// left `None` are not sent: on create the server applies its defaults, on update and copy they
/// stay as they are. `route_id` names the route.
///
/// A proxy route names either an application or a module (with its action), never both. An
/// upload route names a `bucket` instead of either - naming a backend as well is refused - and
/// must require a credential: [`RouteAuthentication::None`] would make it a public write endpoint
/// and is refused with 400. An update is judged on the route as a whole after it is applied, so
/// turning a proxy route into an upload route has to name a bucket and clear its application or
/// module in the same request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// [`RouteType::Proxy`] (the server's default on create) or [`RouteType::Upload`].
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<RouteType>,
    /// Forward to this application...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    /// ...or to this euclid module (`eam`, ...) ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_target: Option<String>,
    /// ...and this action of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<RouteAuthentication>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Seconds the gateway gives the backend, 0..=3600; 0 for the gateway's default. Anything else
    /// is refused with 400.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Addresses (`"10.1.2.3"`) and CIDR ranges (`"10.1.0.0/16"`) allowed to use the route. Replaces
    /// the whole list on update; an empty list opens the route to everybody. An entry that is
    /// neither, or a range with host bits set (`"10.1.2.3/8"`), is refused with 400. To change part
    /// of the list, use [`Eag::add_allowed_sources`](super::Eag::add_allowed_sources) and
    /// [`Eag::remove_allowed_sources`](super::Eag::remove_allowed_sources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_sources: Option<Vec<String>>,
    /// Upload routes only: ERN - not name - of the ESM bucket to store into (404 if there is
    /// none). Required for, and only accepted on, a [`RouteType::Upload`] route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// Upload routes only: prefix every key is confined to, e.g. `"incoming/"`; empty for the
    /// whole bucket, which lets anybody who may upload at all overwrite anything in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_prefix: Option<String>,
    /// Upload routes only: largest body accepted, in bytes; 0 is no limit beyond the listener's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Upload routes only: bytes per multipart part, and the size under which a body is stored in
    /// one piece; the server defaults to 5 MiB (and falls back to it for one not positive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_size: Option<u64>,
    /// Upload routes only: content types accepted; empty for any. Replaces the list on update.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_types: Option<Vec<String>>,
}

/// Body of `copy-route`: a new route made from the existing route `route_id`, with the fields of
/// `changes` applied to the copy exactly as `update-route` would apply them.
///
/// `changes.route_id` is ignored - `route_id` names the source and `new_route_id` the copy - so a
/// [`RouteRequest`] built for an update can be reused as it is. Fields of `changes` left `None`
/// are the source's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyRouteRequest {
    /// The route to copy, in the session's namespace.
    pub route_id: String,
    /// The copy's route ID; `None` keeps the source's, which only works when `changes.namespace`
    /// moves the copy to another namespace.
    pub new_route_id: Option<String>,
    /// What the copy changes; it has to differ from the source in path, methods or namespace.
    pub changes: RouteRequest,
}

impl CopyRouteRequest {
    /// A copy of `route_id` named `new_route_id`, with nothing changed yet - set at least
    /// `changes.path`, `changes.methods` or `changes.namespace` before sending it.
    pub fn new(route_id: impl Into<String>, new_route_id: impl Into<String>) -> Self {
        Self {
            route_id: route_id.into(),
            new_route_id: Some(new_route_id.into()),
            changes: RouteRequest::default(),
        }
    }
}

/// The wire shape of a [`CopyRouteRequest`]: the changes flattened next to the two route IDs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireCopyRoute<'a> {
    route_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_route_id: Option<&'a str>,
    #[serde(flatten)]
    changes: RouteRequest,
}

impl Serialize for CopyRouteRequest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        WireCopyRoute {
            route_id: &self.route_id,
            new_route_id: self.new_route_id.as_deref(),
            // Never sent twice: the source is `route_id`, not whatever the changes carry.
            changes: RouteRequest {
                route_id: None,
                ..self.changes.clone()
            },
        }
        .serialize(s)
    }
}

/// Body of `list-routes`: the routes of the session's account and namespace whose *route ID* (not
/// path) matches `prefix` the way `match_type` says.
///
/// Every match type but `"regex"` treats the text literally, so `orders.v1` does not also match
/// `ordersXv1`. An unknown match type, or a regular expression that does not compile, is refused
/// with 400.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRoutesRequest {
    /// The text route IDs are matched against; empty returns every route. Only a prefix under the
    /// default match type.
    pub prefix: String,
    /// How `prefix` is matched; `None` is not sent and means [`MatchType::Prefix`], as every
    /// listing did before the field existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<MatchType>,
}

/// Answer to `get-route-count`: how many routes of the session's account and namespace match.
///
/// The filter is echoed back because a bare number does not say what it counted; both parts are
/// `None` when every route was counted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetRouteCountResponse {
    /// The text route IDs were matched against; `None` when none was given.
    pub prefix: Option<String>,
    /// How `prefix` was matched; `None` when no prefix was given.
    pub match_type: Option<MatchType>,
    /// The number of matching routes.
    #[serde(deserialize_with = "lenient_u64")]
    pub count: u64,
}

/// Answer to `list-allowed-sources`, `add-allowed-source` and `remove-allowed-source`: the sources
/// a route answers after the call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "WireAllowedSources")]
pub struct AllowedSourcesResponse {
    pub route_id: Option<String>,
    /// Every source allowed now, as the server stores them; empty for anywhere.
    pub allowed_sources: Vec<String>,
    pub count: u64,
    /// Whether the route is restricted at all: `false` means it is open to everybody, which an
    /// empty list alone could be mistaken for the opposite of.
    pub restricted: bool,
    /// What an add actually added - sources already listed are left out; empty otherwise.
    pub added: Vec<String>,
    /// What a removal removed; empty otherwise.
    pub removed: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct WireAllowedSources {
    route_id: Option<String>,
    #[serde(deserialize_with = "null_as_empty")]
    allowed_sources: Vec<String>,
    count: Option<u64>,
    restricted: Option<bool>,
    #[serde(deserialize_with = "null_as_empty")]
    added: Vec<String>,
    #[serde(deserialize_with = "null_as_empty")]
    removed: Vec<String>,
}

impl From<WireAllowedSources> for AllowedSourcesResponse {
    fn from(wire: WireAllowedSources) -> Self {
        Self {
            route_id: wire.route_id,
            count: wire.count.unwrap_or(wire.allowed_sources.len() as u64),
            restricted: wire.restricted.unwrap_or(!wire.allowed_sources.is_empty()),
            allowed_sources: wire.allowed_sources,
            added: wire.added,
            removed: wire.removed,
        }
    }
}

/// Body of `create-route`.
pub type CreateRouteRequest = RouteRequest;
/// Body of `update-route`.
pub type UpdateRouteRequest = RouteRequest;

// ---------------------------------------------------------------------------------------------
// Listeners
// ---------------------------------------------------------------------------------------------

/// One port the API gateway was configured to serve, and what it serves there.
///
/// This is what was *configured*: a listener whose port was taken, or whose certificate could not
/// be loaded, is still listed. [`ListListenersResponse::serving`] says whether anything is bound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listener {
    /// The namespace this listener serves; empty for the single unscoped listener.
    pub namespace: Option<String>,
    pub port: u32,
    pub protocol: Protocol,
    /// Whether the gateway's ports are bound at all - the same on every entry.
    pub serving: bool,
    /// The certificate an HTTPS listener serves: the one it named, or its namespace's
    /// conventional one. Empty for plain HTTP.
    pub certificate_name: Option<String>,
    /// What the configuration wrote, to tell "names its certificate" from "takes the default".
    pub configured_certificate: Option<String>,
    /// The certificate itself; `None` for plain HTTP or when it was not found.
    pub certificate: Option<ListenerCertificate>,
}

impl Listener {
    /// Whether the configuration names this listener's certificate explicitly.
    pub fn names_certificate(&self) -> bool {
        self.configured_certificate.as_deref().is_some_and(|c| !c.is_empty())
    }
}

/// The public facts of the certificate an HTTPS listener serves. No key material is ever sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerCertificate {
    pub ern: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub serial_number: Option<String>,
    pub fingerprint: Option<String>,
    pub subject_alt_names: Vec<String>,
    /// Whether euclid minted it itself (self-signed): callers reject it until they are given it.
    pub generated: bool,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub expired: bool,
}

/// The wire shape of a listener: the certificate's fields are flattened into it.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct WireListener {
    namespace: Option<String>,
    port: Option<serde_json::Value>,
    protocol: Protocol,
    serving: bool,
    certificate: Option<String>,
    certificate_configured: Option<String>,
    certificate_found: bool,
    certificate_ern: Option<String>,
    certificate_subject: Option<String>,
    certificate_issuer: Option<String>,
    certificate_serial_number: Option<String>,
    certificate_fingerprint: Option<String>,
    certificate_subject_alt_names: Vec<String>,
    certificate_generated: bool,
    #[serde(deserialize_with = "lenient_string")]
    certificate_not_before: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    certificate_not_after: Option<String>,
    certificate_expired: bool,
}

impl<'de> Deserialize<'de> for Listener {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = WireListener::deserialize(d)?;
        let port = match &w.port {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) as u32,
            Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        };
        let certificate = w.certificate_found.then_some(ListenerCertificate {
            ern: w.certificate_ern,
            subject: w.certificate_subject,
            issuer: w.certificate_issuer,
            serial_number: w.certificate_serial_number,
            fingerprint: w.certificate_fingerprint,
            subject_alt_names: w.certificate_subject_alt_names,
            generated: w.certificate_generated,
            not_before: w.certificate_not_before,
            not_after: w.certificate_not_after,
            expired: w.certificate_expired,
        });
        Ok(Listener {
            namespace: w.namespace,
            port,
            protocol: w.protocol,
            serving: w.serving,
            certificate_name: w.certificate,
            configured_certificate: w.certificate_configured,
            certificate,
        })
    }
}

/// Answer to `list-listeners`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListListenersResponse {
    pub listeners: Vec<Listener>,
    /// The server's total; the number of listeners when it sends none.
    pub total: u64,
    /// Whether the gateway's ports are bound at all.
    pub serving: bool,
}
