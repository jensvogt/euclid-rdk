//! ESM - Euclid Storage Manager (object storage).
//!
//! JSON operations (buckets, listings, tags, attributes, subscriptions) are SigV4-signed with the
//! session's access key when it has one. Object bytes - `put-object`, `get-object`, the parts of
//! a multipart upload or download - always travel with the bearer token, as in euclid-cli and
//! euclid-jdk: those bodies are opaque bytes the CLI never signs.

pub mod model;
mod transfer;

use std::time::Duration;

pub use model::*;
use serde_json::{json, Value};

use crate::service::ServiceClient;
use crate::{Error, Result};

/// Timeout for a request carrying object bytes, where the default 10 s is too short for a
/// multi-megabyte part on a slow link.
pub const DEFAULT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

/// ESM operations, obtained from [`Session::esm`](crate::Session::esm).
///
/// Requests are SigV4-signed with the session's access key when it has one, otherwise
/// authenticated with the bearer token. Cloning is cheap.
#[derive(Debug, Clone)]
pub struct Esm {
    client: ServiceClient,
    transfer_timeout: Duration,
}

/// Adds the match type of an action that changes many objects at once. A plain prefix match is not
/// sent, being what every server does without one; a pattern type without a text is refused here as
/// the server refuses it, since "no text" would otherwise mean the whole bucket.
fn put_bulk_match(body: &mut Value, prefix: &str, match_type: Option<MatchType>) -> Result<()> {
    let Some(match_type) = match_type.filter(|m| *m != MatchType::Prefix) else {
        return Ok(());
    };
    if prefix.is_empty() {
        return Err(Error::invalid(format!(
            "match type {} needs a non-empty text to match",
            match_type.wire_value()
        )));
    }
    body["matchType"] = json!(match_type);
    Ok(())
}

impl Esm {
    pub(crate) fn new(client: ServiceClient) -> Self {
        Self {
            client,
            transfer_timeout: DEFAULT_TRANSFER_TIMEOUT,
        }
    }

    /// Timeout for each request that carries object bytes (default
    /// [`DEFAULT_TRANSFER_TIMEOUT`]). JSON operations keep the client's default.
    pub fn with_transfer_timeout(mut self, timeout: Duration) -> Self {
        self.transfer_timeout = timeout;
        self
    }

    // -----------------------------------------------------------------------------------------
    // Buckets
    // -----------------------------------------------------------------------------------------

    /// Creates a bucket. `priority` (e.g. `"HIGH"`) is left to the server's default when `None`.
    pub async fn create_bucket(&self, name: &str, priority: Option<&str>) -> Result<CreateBucketResponse> {
        self.create_bucket_with(&CreateBucketRequest {
            name: name.into(),
            priority: priority.filter(|p| !p.is_empty()).map(str::to_owned),
            internal: false,
        })
        .await
    }

    /// Creates a bucket with every option of the request spelled out - including
    /// [`internal`](CreateBucketRequest::internal), which creates it hidden from ordinary listings
    /// from the start rather than [`set_bucket_internal`](Self::set_bucket_internal) afterwards.
    /// A priority other than `LOW`, `MEDIUM` or `HIGH` is refused with 400.
    pub async fn create_bucket_with(&self, request: &CreateBucketRequest) -> Result<CreateBucketResponse> {
        self.client.call("create-bucket", request).await
    }

    /// Deletes a bucket and everything in it. With `run_async`, the server takes the deletion on
    /// as a background job and answers at once with its id.
    pub async fn delete_bucket(&self, ern: &str, run_async: bool) -> Result<DeleteBucketResponse> {
        self.do_delete_bucket(ern, run_async, false).await
    }

    /// Deletes a bucket only if nothing is in it - what an automated caller means when it tidies
    /// up after itself, as opposed to an operator who has decided the contents go too.
    ///
    /// A bucket that still holds anything (directory markers included) is refused with HTTP 409
    /// naming how many objects remain, and nothing is deleted; an object that lands while the
    /// bucket is being deleted puts the bucket back and is answered with 409 as well. A missing
    /// bucket is a 404. The delete always runs inline, so the response is empty.
    pub async fn delete_bucket_if_empty(&self, ern: &str) -> Result<DeleteBucketResponse> {
        self.do_delete_bucket(ern, false, true).await
    }

    async fn do_delete_bucket(&self, ern: &str, run_async: bool, if_empty: bool) -> Result<DeleteBucketResponse> {
        let body = json!({ "ern": ern, "async": run_async, "ifEmpty": if_empty });
        let value = self.client.call_value("delete-bucket", &body).await?;
        // An inline delete answers 200 with no body at all.
        if value.is_null() {
            return Ok(DeleteBucketResponse::default());
        }
        Ok(serde_json::from_value(value)?)
    }

    /// Lists buckets. Beyond paging and sorting, the request can match names other than by prefix
    /// ([`match_type`](ListBucketsRequest::match_type)) and, for EAM administrators, include
    /// euclid's internal buckets ([`include_internal`](ListBucketsRequest::include_internal)). An
    /// unknown match type or a regex that does not compile is refused with 400.
    pub async fn list_buckets(&self, request: &ListBucketsRequest) -> Result<ListBucketsResponse> {
        self.client.call("list-buckets", request).await
    }

    /// Counts the buckets of the session's account and namespace whose name matches `prefix` the
    /// way `match_type` says (`None` for a plain prefix match; an empty `prefix` counts every
    /// bucket) - the counterpart of `euclid-cli esm get-bucket-count`.
    ///
    /// There is no count operation of its own: this is the `total` that `list-buckets` already
    /// answers with, which the server counts under the filter independently of the page. One
    /// bucket per page is asked for rather than none, since a page size of zero means "no paging"
    /// and would send every bucket back. An answer without a total is an error rather than read
    /// as zero.
    ///
    /// Euclid's own buckets are left out unless `include_internal` is set, and that is honoured
    /// for EAM administrators only - the same rule [`list_buckets`](Self::list_buckets) follows.
    /// An unknown match type or a regex that does not compile is refused with 400.
    pub async fn get_bucket_count(
        &self,
        prefix: &str,
        match_type: Option<MatchType>,
        include_internal: bool,
    ) -> Result<GetBucketCountResponse> {
        let request = ListBucketsRequest {
            prefix: prefix.into(),
            match_type,
            page_size: 1,
            page_index: 0,
            include_internal,
            ..Default::default()
        };
        let answer = self.client.call_value("list-buckets", &request).await?;
        let Some(count) = answer.get("total").and_then(Value::as_u64) else {
            let message = format!("get-bucket-count: the server's answer carries no total: {answer}");
            return Err(Error::Json(serde::de::Error::custom(message)));
        };
        let filtered = !prefix.is_empty();
        Ok(GetBucketCountResponse {
            prefix: filtered.then(|| prefix.to_owned()),
            match_type: filtered.then(|| match_type.unwrap_or_default()),
            include_internal,
            count,
        })
    }

    /// The ERN of the bucket called `name`.
    pub async fn get_bucket_ern(&self, name: &str) -> Result<String> {
        self.client
            .call_field::<Option<String>>("get-bucket-ern", &json!({ "name": name }), "ern")
            .await
            .map(Option::unwrap_or_default)
    }

    /// Whether a bucket called `name` exists: `false` on 404, any other failure is an error.
    pub async fn exists_bucket(&self, name: &str) -> Result<bool> {
        match self.get_bucket_ern(name).await {
            Ok(_) => Ok(true),
            Err(Error::Service { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether the object at `key` exists in `bucket` (a name or an ERN). The key is matched
    /// exactly.
    ///
    /// Three answers, not two: `true`, `false`, or an error when the question could not be
    /// answered. A bucket that is not there is the third, not `false` - "no" about a mistyped
    /// bucket name is the wrong answer, and a caller would go on to upload, or to report a file
    /// missing, on the strength of it. So the bucket is looked up first, and its 404 returned as
    /// an error. The object is then looked up by its record, without its bytes, so the cost is
    /// the same whatever its size. An object still being uploaded (409) counts as not there: it
    /// has no bytes to read yet.
    pub async fn exists_object(&self, bucket: &str, key: &str) -> Result<bool> {
        // The object is looked up by the bucket's ERN, literally: a bucket named rather than given
        // by ERN would otherwise never be found to hold anything.
        let found = self.get_bucket(bucket).await?;
        let bucket_ern = found
            .ern
            .filter(|ern| !ern.is_empty())
            .unwrap_or_else(|| bucket.to_owned());
        match self.get_object_size(&bucket_ern, key).await {
            Ok(_) => Ok(true),
            Err(Error::Service { status: 404 | 409, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads one bucket by name, or by ERN if `name_or_ern` starts with `ern:`.
    pub async fn get_bucket(&self, name_or_ern: &str) -> Result<Bucket> {
        let body = if name_or_ern.starts_with("ern:") {
            json!({ "ern": name_or_ern, "name": null })
        } else {
            json!({ "ern": null, "name": name_or_ern })
        };
        self.client.call_field("get-bucket", &body, "bucket").await
    }

    pub async fn get_bucket_size(&self, ern: &str) -> Result<GetBucketSizeResponse> {
        self.client.call("get-bucket-size", &json!({ "ern": ern })).await
    }

    /// Gives a bucket another name. Nothing is copied and no object moves: what changes is the
    /// name, and with it everything that spells it out - the bucket's ERN, every object's ERN and
    /// reference to it, every subscription watching it and, outside ESM, every application, grant
    /// and API gateway upload route naming it. The answer says how many of each were rewritten,
    /// and carries the new ERN; nothing answers to the old one afterwards.
    ///
    /// Refused if the new name is taken, if a transfer server is serving the bucket, or if an
    /// application's `euclid/` folder declares it (its next apply would create the old one again).
    pub async fn rename_bucket(&self, ern: &str, new_name: &str) -> Result<RenameBucketResponse> {
        self.client
            .call("rename-bucket", &json!({ "ern": ern, "newName": new_name }))
            .await
    }

    /// Creates a bucket configured like an existing one - its encryption key, versioning,
    /// lifecycle rules, priority, tags and internal flag - and copies every object into it.
    /// `bucket` is the source's name or ERN; the new bucket is created beside it in its namespace.
    ///
    /// The bucket exists as soon as this returns; the objects follow in the background, and the
    /// answer carries a [`job_id`](CopyBucketResponse::job_id) for
    /// [`get_copy_job`](Self::get_copy_job) or [`wait_for_copy_job`](Self::wait_for_copy_job).
    /// The copy survives an ESM restart: another instance carries on where it stopped.
    ///
    /// Objects share their file with the original through a hard link where both are on one
    /// disk. Only current objects are copied: not their earlier versions, and not objects the
    /// lifecycle rules have archived (restore those first). An object already in the new bucket is
    /// never overwritten. With `notify`, each copied object is announced to the new bucket's
    /// subscribers; off, a copy of a million objects raises no events. Refused with 409 when a
    /// bucket of the new name already exists.
    pub async fn copy_bucket(&self, bucket: &str, new_name: &str, notify: bool) -> Result<CopyBucketResponse> {
        self.client
            .call(
                "copy-bucket",
                &json!({ "ern": bucket, "newName": new_name, "notify": notify }),
            )
            .await
    }

    /// How a bucket copy started by [`copy_bucket`](Self::copy_bucket) is getting on, or how it
    /// went. A finished copy can be asked after for a week; after that, or for a copy into a
    /// bucket the caller may not see, it is a 404.
    pub async fn get_copy_job(&self, job_id: &str) -> Result<CopyJobResponse> {
        self.client.call("get-copy-job", &json!({ "jobId": job_id })).await
    }

    /// Asks after a copy job every `poll_interval` until it is no longer running, and returns how
    /// it ended - `"FINISHED"` or `"FAILED"` in [`state`](CopyJobResponse::state), with the reason
    /// in [`error`](CopyJobResponse::error). A failed copy is an answer, not an `Err`; a failed
    /// request is.
    pub async fn wait_for_copy_job(&self, job_id: &str, poll_interval: Duration) -> Result<CopyJobResponse> {
        loop {
            let job = self.get_copy_job(job_id).await?;
            if !job.is_running() {
                return Ok(job);
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Marks a bucket internal (hidden from ordinary listings) or not.
    pub async fn set_bucket_internal(&self, ern: &str, internal: bool) -> Result<SetBucketInternalResponse> {
        self.client
            .call("set-bucket-internal", &json!({ "ern": ern, "internal": internal }))
            .await
    }

    /// Turns versioning on or off and/or sets how many non-current versions are kept per key
    /// (`0` keeps every version). What is `None` is left as it is; the server refuses a call
    /// that sets neither.
    pub async fn set_bucket_versioning(
        &self,
        ern: &str,
        enabled: Option<bool>,
        max_versions: Option<u64>,
    ) -> Result<SetBucketVersioningResponse> {
        let mut body = json!({ "ern": ern });
        if let Some(enabled) = enabled {
            body["enabled"] = json!(enabled);
        }
        if let Some(max_versions) = max_versions {
            body["maxVersions"] = json!(max_versions);
        }
        self.client.call("set-bucket-versioning", &body).await
    }

    /// Limits how many non-current versions each key keeps (`0` keeps every one), leaving
    /// versioning itself on or off as it is. Once an upload adds a version beyond the limit, the
    /// oldest are deleted, file and all, so lowering it takes effect key by key on the next
    /// upload. The current object is never counted: a limit of 1 is "the object and the one
    /// before it".
    pub async fn set_bucket_max_versions(&self, ern: &str, max_versions: u64) -> Result<SetBucketVersioningResponse> {
        self.set_bucket_versioning(ern, None, Some(max_versions)).await
    }

    /// Takes a bucket out of service: its events are held rather than delivered until
    /// [`start_bucket`](Self::start_bucket).
    pub async fn stop_bucket(&self, ern: &str) -> Result<BucketStoppedResponse> {
        self.client.call("stop-bucket", &json!({ "ern": ern })).await
    }

    /// Puts a stopped bucket back into service, releasing what was held.
    pub async fn start_bucket(&self, ern: &str) -> Result<BucketStoppedResponse> {
        self.client.call("start-bucket", &json!({ "ern": ern })).await
    }

    pub async fn set_bucket_priority(&self, ern: &str, priority: &str) -> Result<SetBucketPriorityResponse> {
        self.client
            .call("set-bucket-priority", &json!({ "ern": ern, "priority": priority }))
            .await
    }

    /// Encrypts objects written to the bucket from now on, with the EKM key `key_id`, or with a
    /// key the server creates when `None`. Objects already there stay as they are.
    pub async fn enable_encryption(&self, bucket_ern: &str, key_id: Option<&str>) -> Result<EnableEncryptionResponse> {
        let body = json!({ "bucketErn": bucket_ern, "keyId": key_id.unwrap_or_default() });
        self.client.call("enable-encryption", &body).await
    }

    pub async fn disable_encryption(&self, bucket_ern: &str) -> Result<DisableEncryptionResponse> {
        self.client
            .call("disable-encryption", &json!({ "bucketErn": bucket_ern }))
            .await
    }

    /// Deletes every object in the bucket under `prefix` (empty for all), keeping the bucket.
    pub async fn purge_bucket(&self, ern: &str, prefix: &str, run_async: bool) -> Result<PurgeBucketResponse> {
        self.purge_bucket_matching(ern, prefix, None, run_async).await
    }

    /// [`purge_bucket`](Self::purge_bucket) with `prefix` matched against the keys the way
    /// `match_type` says; `None` is a plain prefix match.
    ///
    /// Any other match type needs a non-empty text: a pattern that went missing on the way must
    /// not empty the bucket, so it is an [`Error::InvalidArgument`] without sending anything. An
    /// ESM from before match types ignores the field and deletes what the text matches *as a
    /// prefix*.
    pub async fn purge_bucket_matching(
        &self,
        ern: &str,
        prefix: &str,
        match_type: Option<MatchType>,
        run_async: bool,
    ) -> Result<PurgeBucketResponse> {
        let mut body = json!({ "ern": ern, "prefix": prefix, "async": run_async });
        put_bulk_match(&mut body, prefix, match_type)?;
        let root = self.client.call_value("purge-bucket", &body).await?;
        // "count" when the purge ran inline, "objects" when it was taken on.
        let count = root
            .get("count")
            .and_then(Value::as_u64)
            .or_else(|| root.get("objects").and_then(Value::as_u64))
            .unwrap_or(0);
        Ok(PurgeBucketResponse {
            ern: root.get("ern").and_then(Value::as_str).map(str::to_owned),
            count,
            job_id: root.get("jobId").and_then(Value::as_str).map(str::to_owned),
            is_async: root.get("async").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    pub async fn add_bucket_tag(&self, bucket_ern: &str, key: &str, value: &str) -> Result<()> {
        let body = json!({ "ern": bucket_ern, "key": key, "value": value });
        self.client.call_unit("add-bucket-tag", &body).await
    }

    pub async fn set_bucket_tag(&self, bucket_ern: &str, key: &str, value: &str) -> Result<()> {
        let body = json!({ "ern": bucket_ern, "key": key, "value": value });
        self.client.call_unit("set-bucket-tag", &body).await
    }

    pub async fn delete_bucket_tag(&self, bucket_ern: &str, key: &str) -> Result<()> {
        self.client
            .call_unit("delete-bucket-tag", &json!({ "ern": bucket_ern, "key": key }))
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Lifecycle
    // -----------------------------------------------------------------------------------------

    /// Replaces the bucket's lifecycle rules with `rules`. Validated as a whole: one bad rule
    /// and none are set. Internal buckets cannot have rules.
    pub async fn set_bucket_lifecycle(&self, ern: &str, rules: &[LifecycleRule]) -> Result<BucketLifecycleResponse> {
        self.client
            .call("set-bucket-lifecycle", &json!({ "ern": ern, "rules": rules }))
            .await
    }

    pub async fn get_bucket_lifecycle(&self, ern: &str) -> Result<BucketLifecycleResponse> {
        self.client.call("get-bucket-lifecycle", &json!({ "ern": ern })).await
    }

    /// Removes the bucket's lifecycle rules. Objects already archived stay archived.
    pub async fn delete_bucket_lifecycle(&self, ern: &str) -> Result<BucketLifecycleResponse> {
        self.client
            .call("delete-bucket-lifecycle", &json!({ "ern": ern }))
            .await
    }

    /// Archives one object by hand, with or without a rule covering it. Idempotent.
    pub async fn archive_object(&self, bucket_ern: &str, key: &str) -> Result<ObjectLifecycleResponse> {
        self.client
            .call("archive-object", &json!({ "bucketErn": bucket_ern, "key": key }))
            .await
    }

    /// [`archive_object`](Self::archive_object) by the object's ERN.
    pub async fn archive_object_by_ern(&self, object_ern: &str) -> Result<ObjectLifecycleResponse> {
        self.client.call("archive-object", &json!({ "ern": object_ern })).await
    }

    /// Brings an archived object back online for `days` days (1 to 36500), or for the covering
    /// rule's `restore_days` when `None`. Idempotent.
    pub async fn restore_object(
        &self,
        bucket_ern: &str,
        key: &str,
        days: Option<u64>,
    ) -> Result<ObjectLifecycleResponse> {
        let mut body = json!({ "bucketErn": bucket_ern, "key": key });
        if let Some(days) = days {
            body["days"] = json!(days);
        }
        self.client.call("restore-object", &body).await
    }

    /// [`restore_object`](Self::restore_object) by the object's ERN.
    pub async fn restore_object_by_ern(&self, object_ern: &str, days: Option<u64>) -> Result<ObjectLifecycleResponse> {
        let mut body = json!({ "ern": object_ern });
        if let Some(days) = days {
            body["days"] = json!(days);
        }
        self.client.call("restore-object", &body).await
    }

    // -----------------------------------------------------------------------------------------
    // Objects
    // -----------------------------------------------------------------------------------------

    /// Lists objects. Beyond paging and sorting, the request can match keys other than by prefix
    /// ([`match_type`](ListObjectsRequest::match_type)), or list one level of the bucket rather
    /// than a whole subtree ([`delimiter`](ListObjectsRequest::delimiter) `"/"`), with the
    /// directories one step below in [`common_prefixes`](ListObjectsResponse::common_prefixes) -
    /// how a bucket of hundreds of thousands of objects is browsed like a file system.
    ///
    /// Refused with 400 for an unknown match type, a regex that does not compile, a delimiter
    /// other than `"/"`, a level that does not end in `"/"`, or a delimiter with any match type
    /// but [`MatchType::Prefix`]; 404 if there is no such bucket.
    pub async fn list_objects(&self, request: &ListObjectsRequest) -> Result<ListObjectsResponse> {
        self.client.call("list-objects", request).await
    }

    /// Every object under `prefix`, paging through `list-objects` 1000 at a time in key order.
    pub async fn list_all_objects(&self, bucket_ern: &str, prefix: &str) -> Result<Vec<EsmObject>> {
        self.list_all_objects_matching(bucket_ern, prefix, None).await
    }

    /// [`list_all_objects`](Self::list_all_objects) with `prefix` matched the way `match_type`
    /// says; `None` is a plain prefix match.
    pub async fn list_all_objects_matching(
        &self,
        bucket_ern: &str,
        prefix: &str,
        match_type: Option<MatchType>,
    ) -> Result<Vec<EsmObject>> {
        const PAGE: u64 = 1000;
        let mut objects = Vec::new();
        for page_index in 0.. {
            let listed = self
                .list_objects(&ListObjectsRequest {
                    bucket_ern: bucket_ern.into(),
                    prefix: prefix.into(),
                    match_type,
                    page_size: PAGE,
                    page_index,
                    sort_column: "key".into(),
                    ..Default::default()
                })
                .await?;
            let n = listed.objects.len() as u64;
            objects.extend(listed.objects);
            if n < PAGE {
                break;
            }
        }
        Ok(objects)
    }

    /// Deletes one object by its ERN, and every version of it.
    pub async fn delete_object(&self, ern: &str) -> Result<()> {
        self.client.call_unit("delete-object", &json!({ "ern": ern })).await
    }

    /// Deletes one version of an object. Deleting a non-current version leaves the key as it
    /// reads; deleting the current one hands the key to the newest version left.
    pub async fn delete_object_version(&self, ern: &str, version_id: &str) -> Result<DeleteObjectVersionResponse> {
        if version_id.is_empty() {
            return Err(Error::invalid(
                "version_id must not be empty - delete_object deletes every version",
            ));
        }
        let value = self
            .client
            .call_value("delete-object", &json!({ "ern": ern, "versionId": version_id }))
            .await?;
        // Deleting the only version there is deletes the object, which answers with no body.
        if value.is_null() {
            return Ok(DeleteObjectVersionResponse {
                ern: Some(ern.to_owned()),
                version_id: Some(version_id.to_owned()),
                current_version_id: None,
            });
        }
        Ok(serde_json::from_value(value)?)
    }

    /// Every version of the object at `key`, the current one first.
    pub async fn list_object_versions(&self, bucket_ern: &str, key: &str) -> Result<ListObjectVersionsResponse> {
        self.client
            .call("list-object-versions", &json!({ "bucketErn": bucket_ern, "key": key }))
            .await
    }

    /// Checks one page of the bucket's objects, in key order after `after_key` (empty to start),
    /// against their files on disk. `limit` (1 to 100000) is left to the server's default of
    /// 10000 when `None`. Page on with the answer's `next_key` until it comes back empty.
    ///
    /// The bytes of an object reported here are gone; what to do with it is to delete it with
    /// [`delete_object`](Self::delete_object) and have it sent again - what
    /// `euclid-cli esm verify-objects --delete` does page by page for the problems of the kinds
    /// it is given (`"empty"` and `"missing"` by default).
    pub async fn verify_objects(
        &self,
        bucket_ern: &str,
        after_key: &str,
        limit: Option<u64>,
    ) -> Result<VerifyObjectsResponse> {
        let mut body = json!({ "bucketErn": bucket_ern, "afterKey": after_key });
        if let Some(limit) = limit {
            body["limit"] = json!(limit);
        }
        self.client.call("verify-objects", &body).await
    }

    /// Deletes the objects with these keys from a bucket. A key with no object is not an error;
    /// compare [`asked`](DeleteObjectsResponse::asked) with
    /// [`objects`](DeleteObjectsResponse::objects) to tell.
    ///
    /// An empty key list deletes nothing and is answered here, without a request: to the server,
    /// a delete naming neither keys nor a prefix means the whole bucket. Deleting everything
    /// under a prefix is [`delete_objects_by_prefix`](Self::delete_objects_by_prefix).
    pub async fn delete_objects<I, S>(
        &self,
        bucket_ern: &str,
        keys: I,
        run_async: bool,
    ) -> Result<DeleteObjectsResponse>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let keys: Vec<String> = keys.into_iter().map(Into::into).collect();
        if keys.is_empty() {
            return Ok(DeleteObjectsResponse {
                ern: Some(bucket_ern.to_owned()),
                is_async: run_async,
                ..Default::default()
            });
        }
        let body = json!({ "ern": bucket_ern, "keys": keys, "async": run_async });
        self.client.call("delete-objects", &body).await
    }

    /// Deletes everything under `prefix` (empty for the whole bucket), keeping the bucket.
    ///
    /// The same removal as [`purge_bucket`](Self::purge_bucket), with one thing it cannot say:
    /// `notify` false deletes the objects without a deletion event for any of them - for an
    /// operator who knows what is listening, e.g. clearing out a staging area a downstream
    /// consumer would otherwise act on object by object. In the background (`run_async`) the
    /// server answers with how many objects it took on and the
    /// [`job_id`](DeleteObjectsResponse::job_id) doing it.
    pub async fn delete_objects_by_prefix(
        &self,
        bucket_ern: &str,
        prefix: &str,
        run_async: bool,
        notify: bool,
    ) -> Result<DeleteObjectsResponse> {
        self.delete_objects_matching(bucket_ern, prefix, None, run_async, notify)
            .await
    }

    /// [`delete_objects_by_prefix`](Self::delete_objects_by_prefix) with `prefix` matched against
    /// the keys the way `match_type` says; `None` is a plain prefix match. As with
    /// [`purge_bucket_matching`](Self::purge_bucket_matching), any other match type needs a
    /// non-empty text, and a server that knows match types echoes the one it used in
    /// [`match_type`](DeleteObjectsResponse::match_type).
    pub async fn delete_objects_matching(
        &self,
        bucket_ern: &str,
        prefix: &str,
        match_type: Option<MatchType>,
        run_async: bool,
        notify: bool,
    ) -> Result<DeleteObjectsResponse> {
        let mut body = json!({ "ern": bucket_ern, "prefix": prefix, "async": run_async });
        put_bulk_match(&mut body, prefix, match_type)?;
        // Absent means announce; only a silence that was asked for is sent.
        if !notify {
            body["notify"] = json!(false);
        }
        self.client.call("delete-objects", &body).await
    }

    /// Re-announces the objects under `prefix` (empty for all) to the bucket's subscribers, as
    /// though they had just been written.
    pub async fn touch_object(&self, bucket_ern: &str, prefix: &str, run_async: bool) -> Result<TouchObjectResponse> {
        self.touch_object_matching(bucket_ern, prefix, None, run_async).await
    }

    /// [`touch_object`](Self::touch_object) with `prefix` matched against the keys the way
    /// `match_type` says; `None` is a plain prefix match. Any other match type needs a non-empty
    /// text, as for [`purge_bucket_matching`](Self::purge_bucket_matching).
    pub async fn touch_object_matching(
        &self,
        bucket_ern: &str,
        prefix: &str,
        match_type: Option<MatchType>,
        run_async: bool,
    ) -> Result<TouchObjectResponse> {
        let mut body = json!({ "ern": bucket_ern, "prefix": prefix, "async": run_async });
        put_bulk_match(&mut body, prefix, match_type)?;
        self.client.call("touch-object", &body).await
    }

    pub async fn copy_object(
        &self,
        source_bucket_ern: &str,
        source_key: &str,
        target_bucket_ern: &str,
        target_key: &str,
    ) -> Result<EsmObject> {
        self.transfer_object(
            "copy-object",
            source_bucket_ern,
            source_key,
            target_bucket_ern,
            target_key,
        )
        .await
    }

    /// Copies an object and removes the source.
    pub async fn move_object(
        &self,
        source_bucket_ern: &str,
        source_key: &str,
        target_bucket_ern: &str,
        target_key: &str,
    ) -> Result<EsmObject> {
        self.transfer_object(
            "move-object",
            source_bucket_ern,
            source_key,
            target_bucket_ern,
            target_key,
        )
        .await
    }

    async fn transfer_object(
        &self,
        action: &str,
        source_bucket_ern: &str,
        source_key: &str,
        target_bucket_ern: &str,
        target_key: &str,
    ) -> Result<EsmObject> {
        let body = json!({
            "sourceBucketErn": source_bucket_ern,
            "sourceKey": source_key,
            "targetBucketErn": target_bucket_ern,
            "targetKey": target_key,
        });
        self.client.call(action, &body).await
    }

    /// Renames an object within its bucket.
    pub async fn rename_object(&self, bucket_ern: &str, key: &str, new_key: &str) -> Result<EsmObject> {
        let body = json!({ "bucketErn": bucket_ern, "key": key, "newKey": new_key });
        self.client.call("rename-object", &body).await
    }

    /// The bucket's stored object count: a running total kept as objects come and go and
    /// recomputed periodically by the monitoring module. One document read whatever the bucket
    /// holds, always the whole bucket, and never the directory markers. To count under a prefix,
    /// or with the markers, use [`count_objects`](Self::count_objects) - what
    /// `euclid-cli esm get-object-count` does with `--exact`, `--prefix` or
    /// `--include-directories`.
    pub async fn get_object_count(&self, bucket_ern: &str) -> Result<GetObjectCountResponse> {
        self.client
            .call("get-object-count", &json!({ "ern": bucket_ern, "prefix": "" }))
            .await
    }

    /// Counts the objects whose key starts with `prefix` (empty for the whole bucket), optionally
    /// counting the markers that stand for directories too. Exact at the moment of asking;
    /// [`source`](CountObjectsResponse::source) says whether the figure came from the bucket's
    /// running totals or from counting.
    pub async fn count_objects(
        &self,
        bucket_ern: &str,
        prefix: &str,
        include_directories: bool,
    ) -> Result<CountObjectsResponse> {
        self.count_objects_matching(bucket_ern, prefix, None, include_directories)
            .await
    }

    /// [`count_objects`](Self::count_objects) with `prefix` matched the way `match_type` says -
    /// the same as [`list_objects`](Self::list_objects); `None` is a plain prefix match and is not
    /// sent. The whole bucket is answered from its running totals; a prefix or an expression is
    /// counted, and an expression that does not start with `^` and a literal looks at every key,
    /// so it is slow on a large bucket.
    ///
    /// An ESM from before `matchType` ignores it and counts the expression as a literal prefix -
    /// a wrong number, usually 0, with nothing to say so. A server that knows the field echoes it
    /// back, so a [`MatchType::Regex`] count whose answer does not echo it is an error rather than
    /// believed.
    pub async fn count_objects_matching(
        &self,
        bucket_ern: &str,
        prefix: &str,
        match_type: Option<MatchType>,
        include_directories: bool,
    ) -> Result<CountObjectsResponse> {
        let mut body = json!({ "ern": bucket_ern, "prefix": prefix, "includeDirectories": include_directories });
        if let Some(match_type) = match_type {
            body["matchType"] = json!(match_type);
        }
        let counted: CountObjectsResponse = self.client.call("count-objects", &body).await?;
        if match_type == Some(MatchType::Regex) && counted.match_type.as_deref() != Some("regex") {
            return Err(Error::service(
                "esm",
                "count-objects",
                200,
                "this ESM does not support a regex match type for count-objects (it would count the \
                 expression as a literal prefix); it needs updating",
            ));
        }
        Ok(counted)
    }

    pub async fn get_object_size(&self, bucket_ern: &str, key: &str) -> Result<GetObjectSizeResponse> {
        self.client
            .call("get-object-size", &json!({ "bucketErn": bucket_ern, "key": key }))
            .await
    }

    pub async fn get_object_size_by_ern(&self, object_ern: &str) -> Result<GetObjectSizeResponse> {
        self.client.call("get-object-size", &json!({ "ern": object_ern })).await
    }

    // -----------------------------------------------------------------------------------------
    // Object attributes
    // -----------------------------------------------------------------------------------------

    /// Adds an attribute to an object; fails if it already has one by that name.
    pub async fn add_object_attribute(
        &self,
        ern: &str,
        name: &str,
        value: &Variant,
    ) -> Result<ObjectAttributeResponse> {
        self.object_attribute("add-object-attribute", ern, name, value).await
    }

    /// Sets an attribute on an object, replacing any value it had.
    pub async fn set_object_attribute(
        &self,
        ern: &str,
        name: &str,
        value: &Variant,
    ) -> Result<ObjectAttributeResponse> {
        self.object_attribute("set-object-attribute", ern, name, value).await
    }

    async fn object_attribute(
        &self,
        action: &str,
        ern: &str,
        name: &str,
        value: &Variant,
    ) -> Result<ObjectAttributeResponse> {
        let body = json!({ "ern": ern, "name": name, "value": value });
        self.client.call(action, &body).await
    }

    pub async fn list_object_attributes(&self, ern: &str) -> Result<ListObjectAttributesResponse> {
        self.client.call("list-object-attributes", &json!({ "ern": ern })).await
    }

    pub async fn delete_object_attribute(&self, ern: &str, name: &str) -> Result<()> {
        self.client
            .call_unit("delete-object-attribute", &json!({ "ern": ern, "name": name }))
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Subscriptions
    // -----------------------------------------------------------------------------------------

    /// Delivers the bucket's events to a target, e.g. an EQS queue. Parse what arrives with
    /// [`BucketEvent::parse`].
    pub async fn subscribe(&self, request: &SubscribeRequest) -> Result<SubscribeResponse> {
        self.client.call("subscribe", request).await
    }

    pub async fn unsubscribe(&self, subscription_ern: &str) -> Result<()> {
        self.client
            .call_unit("unsubscribe", &json!({ "ern": subscription_ern }))
            .await
    }

    pub async fn list_subscriptions(&self, bucket_ern: &str) -> Result<ListSubscriptionsResponse> {
        self.client
            .call("list-subscriptions", &json!({ "bucketErn": bucket_ern }))
            .await
    }
}
