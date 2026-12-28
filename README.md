# euclid-rdk

![Release](https://img.shields.io/github/v/release/jensvogt/euclid-rdk)
![Downloads](https://img.shields.io/crates/d/euclid-rdk?label=downloads)
![License](https://img.shields.io/github/license/jensvogt/euclid-rdk)
![Language](https://img.shields.io/github/languages/top/jensvogt/euclid-rdk)
![CI](https://img.shields.io/github/actions/workflow/status/jensvogt/euclid-rdk/ci.yml)
[![crates.io](https://img.shields.io/crates/v/euclid-rdk.svg)](https://crates.io/crates/euclid-rdk)
[![docs.rs](https://docs.rs/euclid-rdk/badge.svg)](https://docs.rs/euclid-rdk)

Rust client library for the [Euclid](https://github.com/jensvogt/euclid) APIs - the Rust
counterpart of [euclid-jdk](https://github.com/jensvogt/euclid-jdk).

Async, built on `reqwest`; use it from any Tokio runtime. Requires Rust 1.88+.

Status: **EAM** (access management), **EQS** (queues), **ENS** (pub/sub topics), **ESM** (object
storage), **EKV** (key-value tables), **ESS** (secrets), **EKM** (keys and certificates), **ETS**
(transfer servers), **EAG** (API gateway), **EAP** (application platform), **EMO** (metrics),
**EES** (events, incl. a WebSocket stream), **EAD** (audit trail), **EDS** (domain name service)
and **EMM** (module manager) are
implemented - every module euclid-jdk has.

## Installation

```toml
[dependencies]
euclid-rdk = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Usage

Log in once and reuse the cached session:

```rust
use euclid_rdk::Euclid;

#[tokio::main]
async fn main() -> euclid_rdk::Result<()> {
    let session = Euclid::for_server("https://euclid.example.com")
        .access()
        .credentials("jens", "secret")
        .login()
        .await?;

    println!("{:?} in account {:?}", session.user_id(), session.account_id());
    Ok(())
}
```

The token returned by `login()` is cached in `~/.euclid/credentials` - the same file euclid-cli and
euclid-jdk use, so a login from any of them is picked up by the others - and reused while still
valid. Later processes can skip straight to:

```rust
let session = Euclid::for_server("https://euclid.example.com").session().await?;
```

### Login options

```rust
Euclid::for_server(url)
    .access()
    .email("jens@example.com")          // instead of a username
    .password("secret")
    .namespace("prod")                  // activate a namespace after login
    .ca_cert_path("/path/to/ca.crt")    // extra CA cert, alongside the system roots
    .request_timeout(Duration::from_secs(60)) // per request; default 30 s, like euclid-cli --timeout
    .credentials_file("/tmp/creds")     // cache elsewhere ...
    .no_cache()                         // ... or not at all
    .login()
    .await?;
```

If `/usr/local/euclid/etc/euclid_cert.crt` (euclid-cli's default) or `/etc/euclid/euclid_cert.crt`
exists, it is trusted automatically;
`no_ca_cert()` opts out.

Above 60 seconds, the gateway's own limit (`euclid.gateway.http.backend-timeout-seconds`) has to be
raised as well, or a slow request gets the gateway's 504 instead of the client's timeout.

An installation that federates its logins to an OpenID Connect or SAML 2.0 identity provider is
signed into through a browser, as `euclid-cli eam login --oidc` / `--saml` do. A listener is bound on a
loopback port (`http://127.0.0.1:<port>/callback`) for the browser to come back to; the session is
cached like any other, and a still-valid cached one is reused without the browser:

```rust
let session = Eam::for_server(url)
    .browser(|url| println!("Sign in at {url}"))   // default: print and open the system browser
    .callback_timeout(Duration::from_secs(300))    // default: three minutes
    .login_with_oidc()                             // or .login_with_saml()
    .await?;
```

`oidc_authorize` / `oidc_login` and `saml_authorize` are the building blocks for a caller that runs
the browser leg itself; `login_with_saml_assertion` hands a SAML response obtained elsewhere (e.g.
from OneLogin's API) to the assertion consumer service.

### EAM operations

```rust
use euclid_rdk::eam::*;

let users = session.list_users(&ListUsersRequest { prefix: "j".into(), ..Default::default() }).await?;
let ops = session.list_user_groups(&ListUserGroupsRequest {
    prefix: "ops".into(),
    match_type: Some(MatchType::Contains),   // or EndsWith, Regex; unset matches as a prefix
    ..Default::default()
}).await?;
let user = session.get_user("bob").await?;
session.change_password("old", "new").await?;

let grant = session.grant_role(&GrantRoleRequest {
    role: "operator".into(),
    principal: "ern:euclid:eam:eu-central-1:863459426936:user/bob".into(),
    namespaces: vec!["prod".into()],
    ..Default::default()                // resources default to "*"
}).await?;
session.revoke_role(grant.grant_id.as_deref().unwrap()).await?;

let check = session.check_permission(&CheckPermissionRequest {
    user_id: "bob".into(), target: "ens".into(), action: "publish-message".into(),
    namespace: "prod".into(), ..Default::default()
}).await?;
```

A user or group can be copied under a new name - grants and group memberships (or members) come
along, access keys, federated identity and sessions do not:

```rust
let copy = session.copy_user(&CopyUserRequest {
    user_id: "jens".into(), new_user_id: "jens2".into(),
    password: "s3cret".into(), email: "jens2@example.com".into(),   // the email must be unused
}).await?;
println!("{} grants, {} groups", copy.grants, copy.groups);
let group = session.copy_user_group("editors", "editors-2027").await?;   // name or ERN
```

Also available: `register` (returns the stored user, ERN included), `delete_user`, `reset_password`,
`change_namespace`, `switch_account`, `refresh_session`, `logout`,
access keys (`create_access_key`, `list_access_keys`, `delete_access_key`), user groups, accounts,
namespaces (`get_namespace` takes a name or an ERN), roles (`create_role`, `update_role`, `get_role`, `list_roles`, `delete_role`),
`list_grants`, `list_permissions` and `describe_permissions` (the permissions plus the modules they
come from, and those that are never grantable).

Anything not wrapped yet can be called directly:

```rust
let raw: serde_json::Value = session.invoke("eam", "some-action", &serde_json::json!({})).await?;
```

### Authentication

EAM calls carry the bearer token. All other module calls are SigV4-signed with the access key the login
returned (falling back to the bearer token without one), exactly as euclid-cli and euclid-jdk sign
them; a signed request answered `401 ... expired` is re-signed and sent once more. Object bytes
(ESM uploads/downloads) always travel with the bearer token.

### EQS queues

```rust
let eqs = session.eqs();                      // or Euclid::for_server(url).eqs().await?

let ern = eqs.create_queue("orders").await?.ern.unwrap();
eqs.send_message(&ern, r#"{"orderId":"4711"}"#).await?;

let response = eqs.receive_messages(&ern, 10, 20).await?;   // up to 10, wait up to 20 s
for message in response.messages {
    println!("{:?}", message.body);
    eqs.delete_message(message.receipt_handle.as_deref().unwrap()).await?;
}
```

Attributes and priority go through `send_message_with(&SendMessageRequest { .. })` using
`Variant::string(..)`/`Variant::new(type, value)`; `send_message_batch` sends many at once and
reports refused entries in `failed`. A short poll (`wait_time` 0) checks the message count first
and trusts a zero only for 10 s (`zero_count_trust`). Also: `list_queues`, `get_queue`,
`get_queue_ern`, `exists_queue`, `get_message_count`, `list_messages` (peek without consuming),
`purge_queue`, `stop_queue`/`start_queue`, `set_queue_visibility`/`delay`/`max_message_length`,
`redrive_dlq`, tags, message attributes, `set_message_visibility` and `update_message_body`. Queue names resolve within the
session's namespace; an ERN always works.

`ListQueuesRequest::match_type` says how `prefix` is matched (`MatchType::Prefix`, the default
when unset, `EndsWith`, `Contains` or `Regex`); a bad regex is a 400. `get_queue_count(prefix,
match_type, include_internal)` answers how many queues that filter matches (the `total` of a
one-row `list-queues`), with the filter echoed back. `ListMessagesRequest` takes the same
`prefix`/`match_type` over message bodies - `MatchType::Regex` with `"DLI417"` finds the messages
mentioning DLI417 - and every message of the queue is tested, so it is slow on a large one. A service in the
middle of a chain hands the received `Message::system_attributes` on in
`SendMessageRequest::system_attributes`, so a correlation id identifies the whole chain.
`delete_queue_if_empty` refuses (409) a queue that still holds messages or has deliveries on their
way into it. `purge_queue_with(ern, true)` answers 202 at once with the messages there were when
the purge was accepted - for a backlog too large to empty within the gateway's timeout.

### ENS topics

```rust
let ens = session.ens();                      // or Euclid::for_server(url).ens().await?

let topic = ens.create_topic("orders").await?.ern.unwrap();
ens.subscribe(&topic, &queue_ern).await?;     // fan out to an EQS queue ("SQS" protocol)

let mut attributes = HashMap::new();
attributes.insert("kind".to_owned(), Variant::string("order"));
ens.publish_message_with(&PublishMessageRequest {
    ern: topic.clone(), body: r#"{"orderId":"4711"}"#.into(), attributes, priority: "HIGH".into(),
}).await?;
```

A topic is never consumed from: it fans each message out to its subscriptions at publish time and
keeps a record for its retention period (`set_topic_retention`, `RETENTION_FOREVER`). The priority
belongs to the fanned-out queue messages. `stop_topic` holds delivery without losing what arrives,
and `start_topic` releases the backlog. Also: `list_messages`/`get_message`/`get_message_count`
(read without consuming), message attributes, `update_message_body`, `resend_messages` (a replay,
so subscribers must be idempotent), tags, `set_topic_max_message_length`, `purge_topic`, and
`list_subscriptions`/`unsubscribe`.

Besides a queue, a topic delivers to an ESM bucket (`PROTOCOL_ESM`, one object per message) or an
email address (`PROTOCOL_EMAIL`), and a filter on the message attributes narrows what arrives:

```rust
ens.subscribe_with(&SubscribeRequest {
    protocol: PROTOCOL_EMAIL.into(),
    filter: BTreeMap::from([("kind".into(), "order|refund".into())]),   // whole-value regex
    ..SubscribeRequest::new(&topic, "ops@example.com")
}).await?;
```

`set_subscription_filter` replaces or (empty) removes a filter; `set_subscription_status` pauses and
resumes a subscription - what is published while it is `INACTIVE` is not delivered later.
`list_emails` shows the emails still waiting to be sent, or failed.

`ListTopicsRequest::match_type` says how `prefix` is matched (`MatchType::Prefix`, the default
when unset, `EndsWith`, `Contains` or `Regex`); the text is taken literally for all but `Regex`,
and a bad regex is a 400. `get_topic_count(prefix, match_type)` answers how many topics that
filter matches, with the filter echoed back. `purge_topic_with(ern, true)` answers 202 at once with the
messages the topic held when the purge was taken on. `Topic::send`/`resend` are lifetime totals
that, unlike `messages`, do not fall on a purge.

### ESM object storage

```rust
use euclid_rdk::esm::*;

let esm = session.esm();
let bucket = esm.create_bucket("reports", None).await?.ern.unwrap();

esm.put_object(&bucket, "hello.txt", b"hello".to_vec()).await?;
let bytes = esm.get_object(&bucket, "hello.txt", 5 * 1024 * 1024).await?;

// Large files go up and come down in parallel parts (5 MiB, 4 at a time by default);
// files smaller than one part use a single request.
esm.upload_file(&bucket, "big.iso", "/tmp/big.iso", &TransferOptions::default()).await?;
esm.download_file(&bucket, "big.iso", "/tmp/copy.iso", &TransferOptions::default()).await?;

let objects = esm.list_objects(&ListObjectsRequest { bucket_ern: bucket.clone(), ..Default::default() }).await?;

// One level of the bucket, like a directory listing: the objects directly in "in/" and the
// directories one step below it in `common_prefixes`.
let level = esm.list_objects(&ListObjectsRequest {
    bucket_ern: bucket.clone(), prefix: "in/".into(), delimiter: Some("/".into()), ..Default::default()
}).await?;

// Tidy up only if nothing is left: a bucket with objects in it is a 409, not emptied.
esm.delete_objects_by_prefix(&bucket, "tmp/", false, true).await?;   // notify = false deletes silently
esm.delete_bucket_if_empty(&bucket).await?;
```

Listings of buckets and objects match `prefix` literally from the start by default;
`match_type: Some(MatchType::EndsWith | Contains | Regex)` matches it otherwise, and
`ListBucketsRequest::include_internal` lists euclid's internal buckets too (administrators only).
`create_bucket_with(&CreateBucketRequest { internal: true, .. })` creates a bucket hidden from the
start. `delete_objects` with no keys sends nothing - to the server that would mean the whole bucket.
`purge_bucket_matching`, `delete_objects_matching` and `touch_object_matching` take a match type
too - and refuse a pattern without a text, for the same reason. `download_objects_matching`
downloads every object whose key matches, keeping the whole key as its path.
`set_bucket_versioning`/`set_bucket_max_versions` cap the non-current versions kept per key.
`get_bucket_count(prefix, match_type, include_internal)` counts buckets under the same filter;
`count_objects_matching` counts objects by prefix or regex (`get_object_count` is the cheap stored
total). `exists_object(bucket, key)` answers `false` for a missing key but an error for a missing
bucket. `copy_bucket` creates a bucket configured like another and copies its objects in the
background - follow it with `get_copy_job`/`wait_for_copy_job`.

Also available: bucket tags, priority, stop/start, encryption, rename/purge,
`copy_object`/`move_object`/`rename_object`, object attributes (`Variant`), subscriptions
(`BucketEvent::parse` for delivered events), `upload_directory`/`download_bucket`, and the raw
multipart calls (`create_upload`, `upload_part`, `complete_upload`, `abort_upload`, ...). Failed
parts are retried on 5xx/connection errors; a part that fails for good aborts the upload. Byte
transfers use a 120 s timeout (`with_transfer_timeout`), JSON calls 30 s (`request_timeout` on the login).

### EKV key-value tables

```rust
use euclid_rdk::ekv::*;
use serde_json::json;

let ekv = session.ekv();                      // or Euclid::for_server(url).ekv().await?
ekv.create_table("orders", "customer", Some("order")).await?;

ekv.put_item("orders", &json!({ "customer": "alice", "order": "2026-11-01", "amount": 10 })).await?;
let item = ekv.get_item("orders", &json!({ "customer": "alice", "order": "2026-11-01" })).await?;
println!("{:?} (created {:?})", item.get("amount"), item.created);

let recent = ekv.query_where("orders", "alice", SortOperator::Ge, "2026-11-01").await?;
let page = ekv.scan("orders", 100, 0).await?;           // page size 0 = everything
```

Items and keys are plain JSON objects, so a `json!` value or any `Serialize` struct works. The
server's `_created`/`_modified` attributes come back as `Item::created`/`Item::modified`. Key types
default to `string`; `create_table_with(&CreateTableRequest { .. })` sets `KeyType::Number` or
`KeyType::Binary`. `query_with(&QueryRequest { .. })` adds `SortOperator::Between` (with
`sort_upper`), descending order (`forward: false`) and paging; its `total` counts every match
across pages. `scan_with(&ScanRequest { .. })` orders by `pk`/`sk`/`modified` and narrows by a
`modified_from`/`modified_to` window or by `attribute_name`/`attribute_operator`/`attribute_value`
on any attribute - the scan's `total` still counts the whole table, so page until a short page.
`list_tables` matches names with `match_type: Some(MatchType::EndsWith | Contains | Regex)` as well
as by prefix. Also: `get_table`, `exists_table`, `delete_item` and `delete_table`. A missing item
is a 404 `Error::Service`.

### ESS secrets

```rust
let ess = session.ess();                      // or Euclid::for_server(url).ess().await?

ess.create_secret("db-password", "s3cr3t").await?;      // 409 if the name is taken
let secret = ess.get_secret("db-password").await?;      // the only call that decrypts
let value = secret.value.unwrap_or_default();

ess.rotate_secret("db-password", "n3w").await?;         // bumps `version`
ess.update_secret(&UpdateSecretRequest {
    name: "db-password".into(), description: Some("prod database".into()), ..Default::default()
}).await?;
```

Secrets are encrypted under the namespace's EKM key unless `create_secret_with` names another
(`key_ern`). In `update_secret` only the fields that are `Some` change; `Some("")` clears a
description, `None` leaves it alone. Listings never carry values, and `Debug` output of anything
holding a value prints `<redacted>`. Also: `list_secrets`, `exists_secret`, `delete_secret` and
`add_secret_tag`/`delete_secret_tag`. `ListSecretsRequest::match_type` says how `prefix` is matched
(`MatchType::Prefix`, the default when unset, `EndsWith`, `Contains` or `Regex`); a bad regex is
a 400.

### EKM keys and certificates

```rust
use euclid_rdk::ekm::*;

let ekm = session.ekm();                      // or Euclid::for_server(url).ekm().await?

let key = ekm.create_key_with(&CreateKeyRequest { length: 256, description: "orders".into(), ..Default::default() }).await?;
let id = key.name.unwrap();                   // the server names keys (a UUID)
let cipher = ekm.encrypt(&id, b"hello").await?;
let plain = ekm.decrypt(&id, cipher.expose()).await?;

let cert = ekm.create_certificate("internal-tls").await?;   // self-signed, 825 days, 2048 bit
```

Key material never leaves EKM: data is encrypted and decrypted by sending it there, and results
come back as `Sensitive` (`Debug` prints only the length). `encrypt`, `decrypt` and `delete_key`
take the key's id (its name); `get_key`, `revoke_key`, `set_key_description` and the tag calls take
its ERN. `delete_key` only schedules deletion: the key stays `PENDING_DELETION` for the window
(default 7 days, at least 1, see `delete_key_after`). Certificates are generated self-signed
(`create_certificate_with` for CN, SANs, validity, key size) or imported with their private key
(`import_certificate`, redacted in `Debug`); only the public PEM comes back. Also: `list_keys`,
`exists_key`, `add_key_tag`/`delete_key_tag`, `list_certificates`, `get_certificate`,
`delete_certificate`. `ListKeysRequest`/`ListCertificatesRequest` carry a `match_type`
(`MatchType::Prefix`, the default when unset, `EndsWith`, `Contains` or `Regex`); a bad regex is
a 400.

### ETS transfer servers

```rust
use euclid_rdk::ets::*;

let ets = session.ets();                      // administrator-only: others get 403
let server = ets.create_server(&CreateServerRequest {
    server_id: "inbound".into(),
    port: Some(2222),
    bucket: Some("uploads".into()),
    home_directory: Some("{user}".into()),    // every client gets its own key prefix
    user_groups: Some(vec!["partners".into()]),
    ..Default::default()                      // SFTP on 0.0.0.0
}).await?;
ets.start_server("inbound").await?;           // records intent; `state` follows shortly
```

A transfer server is an FTP or SFTP listener in front of an ESM bucket: clients log in with their
EAM credentials and every upload becomes an object. It is created stopped; `start_server` and
`stop_server` set `desired_state`, and the server's reconciler brings `state` in line.
`update_server` sends only the fields that are set. `TransferServer::user_count` is how many
people may log in (the union of `user_ids` and the groups' members). `list_servers` covers the
session's namespace; `list_servers_with(&ListServersRequest { .. })` adds a `match_type`
(a `MatchType`). Also: `get_server`, `delete_server`. An
unknown bucket is a 404, a port already in use a 409.

### EAG API gateway

```rust
use euclid_rdk::eag::*;

let eag = session.eag();                      // administrator-only: others get 403
eag.create_route("produkte", "/api/produkte", "my-app").await?;
eag.create_module_route("login", "/api/login", "eam", "login").await?;   // one origin, no CORS
eag.set_route_active("produkte", false).await?;                          // stop exposing it, keep it
eag.copy_route(&CopyRouteRequest {                                       // same route, another path
    changes: RouteRequest { path: Some("/api/v2/produkte".into()), ..Default::default() },
    ..CopyRouteRequest::new("produkte", "produkte-v2")
}).await?;
eag.rename_route("produkte", "produkte-v1").await?;                      // its ERN moves with the name

let listeners = eag.list_listeners().await?;
```

The API gateway publishes plain HTTP paths to the outside world and forwards them to an
application or to one euclid module action - or, for an upload route
(`create_upload_route(id, path, bucket_ern, auth)`, `RouteType::Upload`), streams the request body
into an ESM bucket itself. `update_route(&RouteRequest { .. })` changes only the fields given, and
the same struct with `create_route_with` sets methods, namespace, `RouteAuthentication`, `active`,
a per-route backend `timeout` and an upload route's key prefix, size limit, part size and content
types. `copy_route` creates a route from an existing one with only the named changes (it has to
differ in path, methods or namespace); `rename_route` changes only the route ID, refusing a route
an application's `euclid/` folder declares. `list_routes(prefix)` lists the session's namespace by
route ID prefix; `list_routes_with(&ListRoutesRequest { .. })` adds a `match_type` (a
`MatchType`). `list_listeners`
reports what is configured and, through `serving`, whether anything is bound. Also: `get_route`,
`get_route_count` (same filter as the listing), `delete_route`.

`RouteRequest::allowed_sources` restricts a route to addresses and CIDR ranges, checked before
authentication against the connection's own address (behind a proxy, the proxy's).
`list_allowed_sources`, `add_allowed_sources` and `remove_allowed_sources` change part of the list:
the first source added closes the route to everybody else, and removing the last one is a 409 unless
`open` is `true`.

### EAP applications

```rust
use euclid_rdk::eap::*;

let eap = session.eap();                      // administrator-only: others get 403
eap.create_application(&CreateApplicationRequest {
    application_id: Some("billing".into()), runtime: Some("java25".into()),
    bucket: Some("apps".into()), artifact: Some("billing-1.2.0.jar".into()),
    queues: Some(vec!["orders".into()]), ..Default::default()
}).await?;                                    // created stopped
eap.start_application("billing").await?;      // records intent; `state` follows
let nodes = eap.list_nodes().await?;
```

An application is an artifact in an ESM bucket that euclid runs as a pool of processes. Every
name is resolved at deployment (404 for a missing bucket, artifact or resource, 409 for a taken
id). Grants cover `buckets`, `queues`, `topics` and `secrets`; `memory_limit_mb`/`cpu_limit` cap
each instance. `create_application` applies the artifact's infrastructure declaration too and
reports it in `Application::infrastructure` - a declaration that failed does not fail the
deployment, so check its `error`. `update_application` changes only the fields that are `Some`
(including `namespace` to move the application and `user` to change its identity); setting any
of the four resource lists replaces all of them. `redeploy_application` refuses a build
byte-for-byte identical to the deployed one unless `force: Some(true)`. `list_applications_with`
takes a `match_type` (a `MatchType`) and an `application_type`. `list_job_runs` tells when a job
ran, how long it took and how it ended (`clear_job_history`, `delete_job_run`). Also: `copy_application`
(promote to another namespace), `scale_application`, `restart_application`/`rebalance_application`,
log levels, infrastructure and platform declarations (`plan_*` changes nothing), and nodes -
`drain_node`/`set_node_drained` and `assign_instance` to move a slot by hand. Environment values
print as `<redacted>` in `Debug`. `EgressLimiter` makes an application's calls to outside sites
wait for a permit from EAP, shared by all its instances - `limiter.run("api.example.com",
fetch()).await?` - timing out with an `EgressTimeout`, and falling back to local pacing if EAP
cannot be asked; permits report the `limits` they were decided under.

With the `ws` feature, `tail_logs` returns the last lines each instance wrote and `stream_logs`
follows them live:

```rust
let mut logs = eap.stream_logs(&LogsRequest::new("billing")).await?;   // 200 lines of backlog
while let Some(frame) = logs.next().await {
    if let LogFrame::Log(batch) = frame? {
        for entry in batch.entries.iter().filter(|e| e.at_least("warning")) {
            println!("{:?} {:?}", batch.instance_id, entry.message);
        }
    }
}
```

### EMO metrics

```rust
use euclid_rdk::emo::*;

let emo = session.emo();                      // ordinary principals may push their own load
emo.push_metrics("parser-dev", &[
    Metric::labelled("application-utilisation", "instance", "i-1", 42.5, MetricType::Gauge),
]).await?;
```

With the `metrics` feature, anything recorded through the [`metrics`](https://docs.rs/metrics)
macros is accumulated per step and pushed for you:

```rust
let handle = session.emo().recorder("parser-dev").step(Duration::from_secs(60)).install()?;
metrics::counter!("messages", "queue" => "orders").increment(1);   // rate per step
metrics::histogram!("request.latency").record(elapsed);             // .count/.total/.max
handle.shutdown().await?;                                           // pushes the partial step
```

Counters become `rate`s carrying the step's count, gauges keep their level, and histograms are
published as `.count`/`.total` (rates) and `.max` (gauge), which survive EMO's rollups. Time units
described as seconds are published in milliseconds. A failed scheduled push is logged (`log`) and
dropped rather than retried.

Reading the rows back and alerting on them read the whole installation and need an administrator;
the caller's own saved dashboards need only authentication:

```rust
let rows = emo.list(&MetricQuery {                 // newest first, 100 unless `limit` says otherwise
    resolution: Some(Resolution::Hour),
    from: Some("2026-11-06T00:00:00Z".into()),
    ..MetricQuery::named("system-load-per-core")
}).await?;
let mean = emo.average(&MetricQuery::named("system-load-per-core")).await?;  // sample-weighted

emo.save_dashboard("ops", &serde_json::json!({ "panels": [] })).await?;     // any JSON object
let layout = emo.get_dashboard("ops").await?.dashboard;
let names = emo.list_dashboards().await?.items;                              // names and times only
emo.delete_dashboard("ops").await?;
```

Unset query filters are left out so the server applies its defaults (every metric, `RAW`, no time
bounds). `average` honours the labels but ignores `limit`, and answers 0 both for no matching rows
and for an installation without MongoDB.

### EES events

```rust
use euclid_rdk::ees::{self, SubscribeEventsRequest, ESM_OBJECT_CREATED};

let ees = session.ees();                      // or Euclid::for_server(url).ees().await?
ees.subscribe_events_with(&SubscribeEventsRequest {
    name: "invoice-import".into(),
    event_types: vec![ESM_OBJECT_CREATED.into()],
    filter: ees::filter([("bucketName", "inbox")]),
    ..Default::default()                      // durable
}).await?;

let claimed = ees.receive_events_with("invoice-import", 10, 20, 300).await?;  // long poll <= 20 s
for event in &claimed.events {
    println!("{:?}", event.esm_object().and_then(|o| o.key));
}
let ids: Vec<_> = claimed.events.iter().filter_map(|e| e.event_id.clone()).collect();
ees.ack_events("invoice-import", &ids).await?;
```

A subscriber is a durable *name*: instances sharing it split the events between them, and
different names each get their own copy. The filter is applied where events are published, so a
subscriber only accumulates what it asked for. An event that is claimed but never acknowledged
comes back after its visibility timeout.

With the `ws` feature, `ees.event_stream()` opens the gateway's WebSocket, and `EventListener`
(`builder().ees(..).stream(..).name(..).handler(..)`) is told when something is waiting, claims
it, runs your async handler and acknowledges only what was handled; `DeliveryMode::Live` hands
pushed events straight to the handler. The stream reconnects with backoff and registers its
subscriptions again.

### EAD audit trail

```rust
use euclid_rdk::ead::*;

let ead = session.ead();                      // or Euclid::for_server(url).ead().await?
let page = ead.list_events(&ListEventsRequest {
    module: Some("esm".into()), page_size: 50, ..Default::default()
}).await?;                                    // newest first
let exact = ead.count_events(&CountEventsRequest { user_id: Some("jens".into()), ..Default::default() }).await?;
let removed = ead.purge_events(90).await?;    // entries older than 90 days
```

Every read is confined to the caller's own account. `list_events` counts its `total` only up to
100 000 - `total_exact: false` means "at least this many"; `count_events` gives the real number.
`purge_events(0)` is refused with 400 rather than empty the trail.

### EDS domain name service

```rust
use euclid_rdk::eds::*;

let eds = session.eds();                      // or Euclid::for_server(url).eds().await?
eds.create_zone(&CreateZoneRequest::new("corp.example")).await?;   // gets SOA + NS on its own
eds.put_record(&PutRecordRequest::new("corp.example", "www", "A", ["10.0.0.5", "10.0.0.6"])).await?;
eds.put_record(&PutRecordRequest { ttl: 300, ..PutRecordRequest::new("corp.example", "@", "MX", ["10 mail.corp.example"]) }).await?;
eds.update_record(&UpdateRecordRequest {                            // swap one address, keep the rest
    remove_values: vec!["10.0.0.5".into()],
    add_values: vec!["10.0.0.7".into()],
    ..UpdateRecordRequest::new("corp.example", "www", "A")
}).await?;
eds.update_zone(&UpdateZoneRequest { ttl: Some(600), ..UpdateZoneRequest::new("corp.example") }).await?;
let records = eds.list_records(&ListRecordsRequest::new("corp.example")).await?;
let answer = eds.get_answer("www.corp.example", None).await?;      // None = A; rcode NOERROR/NXDOMAIN/REFUSED
eds.delete_record("corp.example", Some("www"), "A").await?;
let removed = eds.delete_zone("corp.example").await?;               // record sets deleted with it
```

`put_record` replaces every record of one type at one name in one step; `update_record` changes
part of a set - its TTL, values removed (first, each has to be there) and values added - without
resending the rest. `update_zone` changes a zone's TTL or description, only what is set. Zone names are unique
across the installation; another account's zone answers 404, like a missing one. `get_answer`
shows what the DNS port (UDP/TCP 1053 by default) would answer, without needing a DNS client.

### EMM module manager

```rust
use euclid_rdk::emm::*;

let emm = session.emm();                      // administrator-only: others get 403
let modules = emm.list_modules().await?;      // limits, desired state and instance pools
emm.set_instances("esm", 1, 4).await?;        // or set_instances_with to change one limit only
emm.set_threads("esm", 16).await?;            // applied by cycling the instances
emm.set_log_level("esm", "debug").await?;     // "default" goes back to the configured level
emm.restart_module("esm").await?;

let document = emm.export_with(&ExportRequest {
    all: true, passphrase: Some("open sesame".into()), ..Default::default()
}).await?;                                    // sealed: the same file euclid-cli writes
emm.import_with(&ImportRequest {
    document, passphrase: Some("open sesame".into()), ..Default::default()
}).await?;
emm.create_backup(None).await?;               // runs in the background; see list_backups
```

The control actions record desired state; the manager reconciles within a few seconds, so an
answer describes the pool before the change. Only core modules can be started and stopped here
(`start_module`/`stop_module`), and `emm` cannot stop itself. `get_instances`, `get_threads` and
`get_log_level` read a module's settings back with where each comes from; `get_server_version` is the
installation's version. Exporting `ekm` requires a passphrase.
`import_with` checks the document locally first: a sealed one needs its passphrase, a plain one
must not get one. Passphrases print as `<redacted>` in `Debug`.

### Errors

Every call returns `euclid_rdk::Result<T>`. `Error::Authentication` is a rejected login,
`Error::Service { service, action, status, body }` any other non-2xx answer; `err.status()` gives
the HTTP status either way.

## Examples

```sh
EUCLID_URL=https://localhost:5566 EUCLID_USER=jens EUCLID_PASSWORD=secret cargo run --example login
EUCLID_URL=https://localhost:5566 cargo run --example eqs [-- <queue>]   # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ens                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example esm                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ekv [-- <table>]   # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ess                # read-only, never prints values
EUCLID_URL=https://localhost:5566 cargo run --example ekm                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ets [-- <id>]      # read-only
EUCLID_URL=https://localhost:5566 cargo run --example eag                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example eap                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ees                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example ead [-- <module>]  # read-only
EUCLID_URL=https://localhost:5566 cargo run --example emm                # read-only
EUCLID_URL=https://localhost:5566 cargo run --example invoke -- eqs list-queues '{"pageSize":3}'
```

All but `login` use the cached session.

## Live tests

`tests/live*.rs` run round trips against a real server: EQS send/receive/delete, ESM objects and
a 12 MiB multipart transfer, ENS publish fanned out to a subscribed queue, EKV put/get/query/scan,
an ESS secret lifecycle, EKM keys (encrypt/decrypt) and certificates, and EES events
(HTTP claim/ack and, with `--features ws`, the WebSocket stream). Each creates uniquely named `rdk-live-*` resources and deletes them again, also when a check
fails - except EKM keys, whose deletion the server only schedules (the
live test uses a 1-day window). Ignored by default:

```sh
EUCLID_LIVE_URL=https://localhost:5566 cargo test --test live --test live_ens --test live_ekv --test live_ess --test live_ekm --test live_ees --features ws -- --ignored --nocapture
```

## TLS

The default `native-tls` feature uses OpenSSL and accepts a self-signed development certificate as
the CA. The `rustls-tls` feature is available (`default-features = false, features = ["rustls-tls"]`),
but rustls rejects a self-signed leaf used as its own trust anchor.

## Releasing

Releases are cut by [release-please](https://github.com/googleapis/release-please) from
[Conventional Commits](https://www.conventionalcommits.org/) on `master`: a `feat:`/`fix:` commit
opens or updates a release PR that bumps the version in `Cargo.toml` and `CHANGELOG.md`. Merging
it tags the release, and the `publish` job uploads the crate to crates.io (needs the
`CARGO_REGISTRY_TOKEN` repository secret).
