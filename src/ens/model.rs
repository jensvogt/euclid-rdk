//! Request and response types of the ENS (Euclid Notification Service) module.
//!
//! Field names are the wire names in camelCase. Response types default every field, so a field
//! the server leaves out reads as `None`/zero instead of failing the whole response.

use crate::MatchType;
use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Deserializer, Serialize};

pub use crate::eam::{Metadata, SortDirection};
use crate::serde_util::{lenient_string, lenient_string_map, lenient_u64};
pub use crate::variant::Variant;

/// The largest message a topic accepts unless configured otherwise: 1 MiB.
pub const DEFAULT_MAX_MESSAGE_LENGTH: u64 = 1024 * 1024;

/// Retention period that keeps every message published to a topic.
pub const RETENTION_FOREVER: i64 = -1;

fn default_max_message_length() -> u64 {
    DEFAULT_MAX_MESSAGE_LENGTH
}

/// Reads a signed integer that may arrive as a number or a numeric string; anything else is 0.
/// Retention periods are signed: [`RETENTION_FOREVER`] is -1.
fn lenient_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    })
}

// ---------------------------------------------------------------------------------------------
// Topics
// ---------------------------------------------------------------------------------------------

/// A topic, as listings and `get-topic` describe it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Topic {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub ern: Option<String>,
    #[serde(default)]
    pub tags: HashMap<String, serde_json::Value>,
    /// Bytes stored on the topic (message bodies only).
    #[serde(default, deserialize_with = "lenient_u64")]
    pub size: u64,
    #[serde(default, deserialize_with = "lenient_u64")]
    pub messages: u64,
    #[serde(default = "default_max_message_length", deserialize_with = "lenient_u64")]
    pub max_message_length: u64,
    /// How many messages have ever been published to the topic - a lifetime total that, unlike
    /// `messages`, does not fall on a purge or when retention removes what the topic held.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub send: u64,
    /// How many messages have ever been handed to the subscriptions again by `resend-messages`.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub resend: u64,
    #[serde(default)]
    pub status: Option<String>,
    /// Seconds a published message is kept; 0 follows the installation default,
    /// [`RETENTION_FOREVER`] keeps everything.
    #[serde(default, deserialize_with = "lenient_i64")]
    pub retention_period: i64,
    /// Whether a message is deleted once it has been handed to every subscription, instead of
    /// being kept for the retention period. `false` from a server that predates the setting.
    #[serde(default)]
    pub delete_after_delivery: bool,
    #[serde(default, deserialize_with = "lenient_string")]
    pub created: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    pub modified: Option<String>,
}

impl Default for Topic {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("every Topic field has a default")
    }
}

impl Topic {
    /// A tag's value as text.
    pub fn tag(&self, key: &str) -> Option<String> {
        self.tags.get(key).map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    }
}

/// Paging, sorting and filtering for `list-topics`.
///
/// The name filter is `prefix`, and `match_type` says how it is compared. Both are carried as the
/// server reads them rather than folded into one pattern, so a literal `"orders.v1"` means exactly
/// that for every type but `"regex"` - there is nothing to escape.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTopicsRequest {
    /// The text topic names are matched against; empty matches every topic.
    pub prefix: String,
    /// How `prefix` is matched against the names; `None` (the default) is
    /// [`MatchType::Prefix`]. A regular expression the server cannot compile is refused with
    /// HTTP 400 rather than quietly matching nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<MatchType>,
    pub page_size: u64,
    pub page_index: u64,
    pub sort_column: String,
    pub sort_direction: SortDirection,
}

impl Default for ListTopicsRequest {
    fn default() -> Self {
        Self {
            prefix: String::new(),
            match_type: None,
            page_size: 10,
            page_index: 0,
            sort_column: "name".into(),
            sort_direction: SortDirection::Asc,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListTopicsResponse {
    pub topics: Vec<Topic>,
    #[serde(deserialize_with = "lenient_u64")]
    pub total: u64,
}

/// How many topics match a filter - the answer of
/// [`Ens::get_topic_count`](super::Ens::get_topic_count).
///
/// The filter is echoed back because a bare number does not say what it counted: `prefix` and
/// `match_type` are both `None` when every topic was counted, and `match_type` is
/// [`MatchType::Prefix`] when a prefix was given without one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetTopicCountResponse {
    /// The caller's identity, when the server's answer carried it.
    pub metadata: Option<Metadata>,
    /// The text topic names were matched against; `None` when none was given.
    pub prefix: Option<String>,
    /// How `prefix` was matched; `None` when no prefix was given.
    pub match_type: Option<MatchType>,
    /// The number of matching topics.
    pub count: u64,
}

/// A topic's name and ERN, as `create-topic` and `get-topic-ern` answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TopicErn {
    pub name: Option<String>,
    pub ern: Option<String>,
}

/// Answer to `get-topic-metadata`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TopicMetadata {
    pub region: Option<String>,
    pub account_id: Option<String>,
    pub owner: Option<String>,
    pub name_space: Option<String>,
    pub name: Option<String>,
    pub ern: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub size: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub messages: u64,
    pub status: Option<String>,
    #[serde(deserialize_with = "lenient_i64")]
    pub retention_period: i64,
    /// Whether a message is deleted once it has been handed to every subscription.
    pub delete_after_delivery: bool,
    /// Messages held while the topic is stopped.
    #[serde(deserialize_with = "lenient_u64")]
    pub held: u64,
}

/// Answer to `stop-topic` / `start-topic`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TopicStatus {
    pub ern: Option<String>,
    pub status: Option<String>,
    /// Held messages delivered by a start.
    #[serde(deserialize_with = "lenient_u64")]
    pub released: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetTopicRetentionResponse {
    pub ern: Option<String>,
    #[serde(deserialize_with = "lenient_i64")]
    pub retention_period: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetTopicMaxMessageLengthResponse {
    pub ern: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub max_message_length: u64,
}

/// Answer to `set-topic-delete-after-delivery`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SetTopicDeleteAfterDeliveryResponse {
    pub ern: Option<String>,
    pub delete_after_delivery: bool,
}

/// Answer to `purge-topic`. With `async` the purge is only accepted, and `messages` says how many
/// the topic held when it was; without it the topic is already empty and `messages` is 0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PurgeTopicResponse {
    pub ern: Option<String>,
    #[serde(rename = "async")]
    pub is_async: bool,
    #[serde(deserialize_with = "lenient_u64")]
    pub messages: u64,
}

/// Answer to `resend-messages`. With `async`, `messages` is what was taken on and `resent`/`held`
/// are 0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResendMessagesResponse {
    pub ern: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub resent: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub held: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub messages: u64,
    #[serde(rename = "async")]
    pub is_async: bool,
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------

/// A message stored on a topic. Topics are never consumed from; what stays is a record of what
/// was published.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Message {
    pub ern: Option<String>,
    pub topic_ern: Option<String>,
    pub message_id: Option<String>,
    pub status: Option<String>,
    pub body: Option<String>,
    pub attributes: HashMap<String, Variant>,
    pub content_type: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    pub last_received: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    pub created: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    pub modified: Option<String>,
}

/// Body of `publish-message`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMessageRequest {
    pub ern: String,
    pub body: String,
    pub attributes: HashMap<String, Variant>,
    /// Priority of the queue messages the publish fans out to: `LOW`, `MEDIUM` or `HIGH`. It means
    /// nothing on the topic itself, which is not consumed from.
    pub priority: String,
}

impl Default for PublishMessageRequest {
    fn default() -> Self {
        Self {
            ern: String::new(),
            body: String::new(),
            attributes: HashMap::new(),
            priority: "MEDIUM".into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PublishMessageResponse {
    pub message_id: Option<String>,
}

/// Paging and sorting for `list-messages`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMessagesRequest {
    pub topic_ern: String,
    pub page_size: u64,
    pub page_index: u64,
    pub sort_column: String,
    pub sort_direction: SortDirection,
}

impl Default for ListMessagesRequest {
    fn default() -> Self {
        Self {
            topic_ern: String::new(),
            page_size: 10,
            page_index: 0,
            sort_column: "created".into(),
            sort_direction: SortDirection::Asc,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListMessagesResponse {
    pub messages: Vec<Message>,
    #[serde(deserialize_with = "lenient_u64")]
    pub total: u64,
}

/// Answer to `get-message-count`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MessageCount {
    pub ern: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub available: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub send: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub resend: u64,
}

/// Answer to `get-message-attribute` / `set-message-attribute`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MessageAttribute {
    pub message_id: Option<String>,
    pub key: Option<String>,
    pub value: Option<Variant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateMessageBodyResponse {
    pub message_id: Option<String>,
    pub topic_ern: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub size: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub previous_size: u64,
    pub content_type: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------------------------

/// Status of a subscription that is delivered to.
pub const SUBSCRIPTION_ACTIVE: &str = "ACTIVE";

/// Status of a paused subscription.
pub const SUBSCRIPTION_INACTIVE: &str = "INACTIVE";

/// What [`Ens::subscribe_with`](super::Ens::subscribe_with) subscribes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub topic_ern: String,
    /// [`PROTOCOL_SQS`](super::PROTOCOL_SQS) by default, [`PROTOCOL_ESM`](super::PROTOCOL_ESM) or
    /// [`PROTOCOL_EMAIL`](super::PROTOCOL_EMAIL), in any case.
    pub protocol: String,
    /// Where messages go: the ERN of a queue or bucket, or an email address.
    pub target: String,
    /// Message attribute names, each with the regular expression (Perl syntax, case-sensitive) its
    /// value has to match as a whole; a message missing one is not delivered. Empty for every
    /// message - and, when subscribing again, to keep the filter there is. At most 20 attributes
    /// with patterns up to 1024 bytes.
    pub filter: BTreeMap<String, String>,
}

impl Default for SubscribeRequest {
    fn default() -> Self {
        Self::new("", "")
    }
}

impl SubscribeRequest {
    /// Subscribes the queue `target` to every message of a topic.
    pub fn new(topic_ern: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            topic_ern: topic_ern.into(),
            protocol: super::PROTOCOL_SQS.into(),
            target: target.into(),
            filter: BTreeMap::new(),
        }
    }
}

/// What a topic delivers to. `kind` is the delivery protocol: `"SQS"` (an EQS queue), `"ESM"` (a
/// bucket) or `"EMAIL"` (an address, which `target_ern` then holds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Subscription {
    pub ern: Option<String>,
    pub source_ern: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub target_ern: Option<String>,
    /// [`SUBSCRIPTION_ACTIVE`] or [`SUBSCRIPTION_INACTIVE`]; `None` from a server that predates it.
    pub status: Option<String>,
    /// The attribute filter messages have to match; empty when every message is delivered.
    #[serde(deserialize_with = "lenient_string_map")]
    pub filter: BTreeMap<String, String>,
    #[serde(deserialize_with = "lenient_string")]
    pub created: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    pub modified: Option<String>,
}

/// Body of `list-emails`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListEmailsRequest {
    pub topic_ern: String,
    /// Only emails in this status - `"PENDING"`, `"SENDING"` or `"FAILED"`; `None` for all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// At most this many, 1..=1000; `None` for the server's default of 100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

/// An email a subscription has not delivered.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Email {
    pub email_id: Option<String>,
    pub message_id: Option<String>,
    pub subscription_ern: Option<String>,
    pub recipient: Option<String>,
    pub subject: Option<String>,
    /// `"PENDING"`, `"SENDING"` or `"FAILED"`.
    pub status: Option<String>,
    #[serde(deserialize_with = "lenient_u64")]
    pub attempts: u64,
    /// Why the last attempt failed; empty before the first.
    pub last_error: Option<String>,
    #[serde(deserialize_with = "lenient_string")]
    pub created: Option<String>,
    /// When it is tried next; only for a pending one.
    #[serde(deserialize_with = "lenient_string")]
    pub next_attempt_at: Option<String>,
    /// When the record is removed, if it is going to be.
    #[serde(deserialize_with = "lenient_string")]
    pub expire_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListEmailsResponse {
    pub emails: Vec<Email>,
    /// How many were returned - not how many there are beyond the limit.
    #[serde(deserialize_with = "lenient_u64")]
    pub total: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ListSubscriptionsResponse {
    pub subscriptions: Vec<Subscription>,
    #[serde(deserialize_with = "lenient_u64")]
    pub total: u64,
}
