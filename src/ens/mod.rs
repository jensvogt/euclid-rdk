//! ENS - Euclid Notification Service (pub/sub topics).
//!
//! ENS fans a published message out to everything subscribed to the topic, at publish time.
//! Where a queue message is consumed and gone, a topic is never consumed from: what stays on it
//! is a record of what was sent, kept for the topic's retention period.

pub mod model;

use std::collections::BTreeMap;

pub use model::*;
use serde_json::{json, Value};

use crate::service::ServiceClient;
use crate::{Error, MatchType, Result};

/// The delivery protocol [`Ens::subscribe`] uses: an EQS queue, named by its ERN.
pub const PROTOCOL_SQS: &str = "SQS";

/// Stores every message as an object in an ESM bucket, named by its ERN, under
/// `<topic>/<yyyy>/<mm>/<dd>/<messageId>.<json|xml|txt>`. Subscribing needs `esm:put-object` on the
/// bucket (403 otherwise).
pub const PROTOCOL_ESM: &str = "ESM";

/// Sends every message to an email address, the `subject` attribute (or else the topic's name) as
/// its subject. Refused with 400 unless the installation has email enabled and allows the address.
pub const PROTOCOL_EMAIL: &str = "EMAIL";

/// ENS operations, obtained from [`Session::ens`](crate::Session::ens).
///
/// Requests are SigV4-signed with the session's access key when it has one, otherwise
/// authenticated with the bearer token. Cloning is cheap.
#[derive(Debug, Clone)]
pub struct Ens {
    client: ServiceClient,
}

impl Ens {
    pub(crate) fn new(client: ServiceClient) -> Self {
        Self { client }
    }

    // -----------------------------------------------------------------------------------------
    // Topics
    // -----------------------------------------------------------------------------------------

    /// Creates a topic accepting messages up to 1 MiB.
    pub async fn create_topic(&self, name: &str) -> Result<TopicErn> {
        self.create_topic_with_max_length(name, DEFAULT_MAX_MESSAGE_LENGTH)
            .await
    }

    /// Creates a topic accepting messages up to `max_message_length` bytes.
    pub async fn create_topic_with_max_length(&self, name: &str, max_message_length: u64) -> Result<TopicErn> {
        let body = json!({ "name": name, "maxMessageLength": max_message_length });
        self.client.call("create-topic", &body).await
    }

    /// Lists topics, paginated. `total` counts every match under the same filter, not just this
    /// page.
    pub async fn list_topics(&self, request: &ListTopicsRequest) -> Result<ListTopicsResponse> {
        self.client.call("list-topics", request).await
    }

    /// Counts the topics whose name matches `prefix` the way `match_type` says (`None` is
    /// [`MatchType::Prefix`]); an empty `prefix` counts every topic of the session's account and
    /// namespace. The counterpart of `euclid-cli ens get-topic-count`.
    ///
    /// There is no count operation of its own: this is the `total` that `list-topics` already
    /// answers with, which the server counts under the filter independently of the page. One
    /// topic per page is asked for rather than none, since a page size of zero means "no paging"
    /// and would send every topic back. An answer without a `total` is an [`Error::Json`] rather
    /// than a count of zero; an unknown match type or a regular expression the server cannot
    /// compile is refused with HTTP 400.
    pub async fn get_topic_count(&self, prefix: &str, match_type: Option<MatchType>) -> Result<GetTopicCountResponse> {
        let request = ListTopicsRequest {
            prefix: prefix.to_owned(),
            match_type,
            page_size: 1,
            page_index: 0,
            ..Default::default()
        };
        let value = self.client.call_value("list-topics", &request).await?;
        let Some(count) = value.get("total").and_then(Value::as_u64) else {
            let message = format!("get-topic-count: the server's answer carries no total: {value}");
            return Err(Error::Json(serde::de::Error::custom(message)));
        };
        let metadata: Option<Metadata> = match value.get("metadata") {
            Some(metadata) if metadata.is_object() => Some(serde_json::from_value(metadata.clone())?),
            _ => None,
        };
        let filtered = !prefix.is_empty();
        Ok(GetTopicCountResponse {
            metadata,
            prefix: filtered.then(|| prefix.to_owned()),
            match_type: filtered.then_some(match_type.unwrap_or_default()),
            count,
        })
    }

    /// Reads one topic by name, or by ERN if `name_or_ern` starts with `ern:`.
    pub async fn get_topic(&self, name_or_ern: &str) -> Result<Topic> {
        let body = if name_or_ern.starts_with("ern:") {
            json!({ "ern": name_or_ern, "name": null })
        } else {
            json!({ "ern": null, "name": name_or_ern })
        };
        self.client.call_field("get-topic", &body, "topic").await
    }

    pub async fn get_topic_ern(&self, name: &str) -> Result<TopicErn> {
        self.client.call("get-topic-ern", &json!({ "name": name })).await
    }

    /// Whether a topic of that name exists: `false` on a 404, any other failure is an error.
    pub async fn exists_topic(&self, name: &str) -> Result<bool> {
        match self.get_topic_ern(name).await {
            Ok(_) => Ok(true),
            Err(Error::Service { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn get_topic_metadata(&self, ern: &str) -> Result<TopicMetadata> {
        self.client.call("get-topic-metadata", &json!({ "ern": ern })).await
    }

    pub async fn delete_topic(&self, ern: &str) -> Result<()> {
        self.client.call_unit("delete-topic", &json!({ "ern": ern })).await
    }

    /// Deletes every message stored on the topic, keeping the topic, and answers once they are
    /// gone.
    pub async fn purge_topic(&self, ern: &str) -> Result<()> {
        self.client
            .call_unit("purge-topic", &json!({ "ern": ern, "async": false }))
            .await
    }

    /// Purges a topic, optionally asynchronously. With `run_async` the server answers 202 as soon
    /// as it has accepted the purge, with how many messages the topic held then, and empties it in
    /// the background - for a topic too large to empty within the gateway's timeout. Nothing is
    /// resumed: a purge interrupted halfway has removed part of the topic, and asking again removes
    /// the rest.
    ///
    /// An older server answered with an empty body, and one that does still means the purge is
    /// done - so an empty or non-object answer reads as a finished, inline purge of the topic
    /// asked for rather than as an error.
    pub async fn purge_topic_with(&self, ern: &str, run_async: bool) -> Result<PurgeTopicResponse> {
        let body = json!({ "ern": ern, "async": run_async });
        let value = self.client.call_value("purge-topic", &body).await?;
        let mut answer: PurgeTopicResponse = if value.is_object() {
            serde_json::from_value(value)?
        } else {
            PurgeTopicResponse::default()
        };
        if answer.ern.is_none() {
            answer.ern = Some(ern.to_owned());
        }
        Ok(answer)
    }

    /// Purges every topic of the session's own account and region.
    pub async fn purge_all_topics(&self) -> Result<()> {
        let id = self.client.identity();
        let (region, account_id) = (id.region.clone(), id.account_id.clone());
        self.purge_all_topics_in(region.as_deref(), account_id.as_deref(), "")
            .await
    }

    /// Purges every topic of an account and region, optionally only in one namespace (empty for
    /// all).
    pub async fn purge_all_topics_in(
        &self,
        region: Option<&str>,
        account_id: Option<&str>,
        namespace: &str,
    ) -> Result<()> {
        let body = json!({ "region": region, "accountId": account_id, "nameSpace": namespace });
        self.client.call_unit("purge-all-topics", &body).await
    }

    /// Stops a topic delivering: what is published is still accepted and stored, but held
    /// instead of fanned out, until [`start_topic`](Self::start_topic).
    pub async fn stop_topic(&self, ern: &str) -> Result<TopicStatus> {
        self.client.call("stop-topic", &json!({ "ern": ern })).await
    }

    /// Starts a stopped topic, delivering what it held (oldest first) before answering;
    /// `released` says how many went out.
    pub async fn start_topic(&self, ern: &str) -> Result<TopicStatus> {
        self.client.call("start-topic", &json!({ "ern": ern })).await
    }

    /// Sets how long messages published from now on are kept, in seconds. 0 follows the
    /// installation default; [`RETENTION_FOREVER`] keeps everything; below that is refused (400).
    pub async fn set_topic_retention(&self, ern: &str, retention_period: i64) -> Result<SetTopicRetentionResponse> {
        let body = json!({ "ern": ern, "retentionPeriod": retention_period });
        self.client.call("set-topic-retention", &body).await
    }

    /// Changes the largest message the topic accepts from now on. Unlike queues, 0 is refused;
    /// use [`stop_topic`](Self::stop_topic) to take nothing for now.
    pub async fn set_topic_max_message_length(
        &self,
        ern: &str,
        max_message_length: u64,
    ) -> Result<SetTopicMaxMessageLengthResponse> {
        let body = json!({ "ern": ern, "maxMessageLength": max_message_length });
        self.client.call("set-topic-max-message-length", &body).await
    }

    /// Sets whether the topic deletes each message once it has been handed to every subscription
    /// (`true`), or keeps it for the retention period as every topic does by default (`false`).
    ///
    /// It applies to what is published from now on: messages already on the topic stay until
    /// their retention runs out (use [`purge_topic`](Self::purge_topic) to remove them). A message
    /// on a topic with no subscription is kept either way, and what a topic deletes is gone for
    /// [`resend_messages`](Self::resend_messages) too.
    pub async fn set_topic_delete_after_delivery(
        &self,
        ern: &str,
        delete_after_delivery: bool,
    ) -> Result<SetTopicDeleteAfterDeliveryResponse> {
        let body = json!({ "ern": ern, "deleteAfterDelivery": delete_after_delivery });
        self.client.call("set-topic-delete-after-delivery", &body).await
    }

    pub async fn add_topic_tag(&self, ern: &str, key: &str, value: &str) -> Result<()> {
        let body = json!({ "ern": ern, "key": key, "value": value });
        self.client.call_unit("add-topic-tag", &body).await
    }

    pub async fn set_topic_tag(&self, ern: &str, key: &str, value: &str) -> Result<()> {
        let body = json!({ "ern": ern, "key": key, "value": value });
        self.client.call_unit("set-topic-tag", &body).await
    }

    pub async fn delete_topic_tag(&self, ern: &str, key: &str) -> Result<()> {
        self.client
            .call_unit("delete-topic-tag", &json!({ "ern": ern, "key": key }))
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Messages
    // -----------------------------------------------------------------------------------------

    /// Publishes `body` with no attributes at `MEDIUM` priority.
    pub async fn publish_message(&self, ern: &str, body: &str) -> Result<PublishMessageResponse> {
        self.publish_message_with(&PublishMessageRequest {
            ern: ern.into(),
            body: body.into(),
            ..Default::default()
        })
        .await
    }

    /// Publishes with attributes and a priority for the fanned-out queue messages. A body larger
    /// than the topic accepts is refused with 400; attributes do not count towards that.
    pub async fn publish_message_with(&self, request: &PublishMessageRequest) -> Result<PublishMessageResponse> {
        self.client.call("publish-message", request).await
    }

    /// Reads what a topic has stored, without consuming anything.
    pub async fn list_messages(&self, request: &ListMessagesRequest) -> Result<ListMessagesResponse> {
        self.client.call("list-messages", request).await
    }

    pub async fn get_message(&self, message_id: &str) -> Result<Message> {
        self.client
            .call_field("get-message", &json!({ "messageId": message_id }), "message")
            .await
    }

    pub async fn get_message_count(&self, ern: &str) -> Result<MessageCount> {
        self.client.call("get-message-count", &json!({ "ern": ern })).await
    }

    pub async fn get_message_attribute(&self, message_id: &str, key: &str) -> Result<MessageAttribute> {
        let body = json!({ "messageId": message_id, "key": key });
        self.client.call("get-message-attribute", &body).await
    }

    pub async fn set_message_attribute(
        &self,
        message_id: &str,
        key: &str,
        value: &Variant,
    ) -> Result<MessageAttribute> {
        let body = json!({ "messageId": message_id, "key": key, "value": value });
        self.client.call("set-message-attribute", &body).await
    }

    pub async fn update_message_body(&self, message_id: &str, body: &str) -> Result<UpdateMessageBodyResponse> {
        let request = json!({ "messageId": message_id, "body": body });
        self.client.call("update-message-body", &request).await
    }

    /// Hands what the topic still holds to its subscribers again - a replay, so subscribers must
    /// be idempotent.
    pub async fn resend_messages(&self, ern: &str) -> Result<ResendMessagesResponse> {
        self.resend_messages_with(ern, "", false).await
    }

    /// Resends one message (`message_id`), or all of them when it is empty. With `run_async` the
    /// server answers 202 once it has counted what it will hand over; `async` cannot be combined
    /// with a `message_id`.
    pub async fn resend_messages_with(
        &self,
        ern: &str,
        message_id: &str,
        run_async: bool,
    ) -> Result<ResendMessagesResponse> {
        let body = json!({ "ern": ern, "messageId": message_id, "async": run_async });
        self.client.call("resend-messages", &body).await
    }

    // -----------------------------------------------------------------------------------------
    // Subscriptions
    // -----------------------------------------------------------------------------------------

    /// Subscribes an EQS queue (`target_ern`) to the topic, with the [`PROTOCOL_SQS`] protocol.
    pub async fn subscribe(&self, topic_ern: &str, target_ern: &str) -> Result<Subscription> {
        self.subscribe_with_protocol(topic_ern, PROTOCOL_SQS, target_ern).await
    }

    /// Subscribes a target to the topic with an explicit delivery protocol: a queue
    /// ([`PROTOCOL_SQS`]), a bucket ([`PROTOCOL_ESM`]) or an email address ([`PROTOCOL_EMAIL`]).
    pub async fn subscribe_with_protocol(
        &self,
        topic_ern: &str,
        protocol: &str,
        target_ern: &str,
    ) -> Result<Subscription> {
        self.subscribe_with(&SubscribeRequest {
            protocol: protocol.into(),
            ..SubscribeRequest::new(topic_ern, target_ern)
        })
        .await
    }

    /// Subscribes with every option, among them a filter on the messages' attributes.
    ///
    /// Subscribing the same target again keeps the subscription, its ERN and its status. It
    /// replaces the filter only when the request carries one; use
    /// [`set_subscription_filter`](Self::set_subscription_filter) to remove it.
    pub async fn subscribe_with(&self, request: &SubscribeRequest) -> Result<Subscription> {
        let mut body = json!({
            "sourceErn": request.topic_ern,
            // The server compares the type exactly.
            "type": request.protocol.to_ascii_uppercase(),
            "targetErn": request.target,
        });
        if !request.filter.is_empty() {
            body["filter"] = json!(request.filter);
        }
        self.client.call("subscribe", &body).await
    }

    /// Pauses a subscription ([`SUBSCRIPTION_INACTIVE`]) or resumes it ([`SUBSCRIPTION_ACTIVE`]).
    /// What is published while it is paused is **not** delivered later; to hold messages back
    /// instead, [`stop_topic`](Self::stop_topic).
    pub async fn set_subscription_status(&self, subscription_ern: &str, status: &str) -> Result<Subscription> {
        let body = json!({ "ern": subscription_ern, "status": status });
        self.client.call("set-subscription-status", &body).await
    }

    /// Replaces the filter of a subscription: message attribute names, each with the regular
    /// expression its value has to match. An empty filter removes it, so every message is
    /// delivered again. See [`SubscribeRequest::filter`] for how a filter is matched.
    pub async fn set_subscription_filter(
        &self,
        subscription_ern: &str,
        filter: &BTreeMap<String, String>,
    ) -> Result<Subscription> {
        let body = json!({ "ern": subscription_ern, "filter": filter });
        self.client.call("set-subscription-filter", &body).await
    }

    pub async fn unsubscribe(&self, subscription_ern: &str) -> Result<()> {
        self.client
            .call_unit("unsubscribe", &json!({ "ern": subscription_ern }))
            .await
    }

    pub async fn list_subscriptions(&self, topic_ern: &str) -> Result<ListSubscriptionsResponse> {
        self.client
            .call("list-subscriptions", &json!({ "topicErn": topic_ern }))
            .await
    }

    /// Lists the emails a topic's [`PROTOCOL_EMAIL`] subscriptions still have to send, or failed to;
    /// one that was sent is gone from here.
    pub async fn list_emails(&self, request: &ListEmailsRequest) -> Result<ListEmailsResponse> {
        self.client.call("list-emails", request).await
    }
}
