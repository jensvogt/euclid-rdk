//! EAG - Euclid API Gateway (routes and listeners). Every action is administrator-only.
//!
//! The API gateway is a second listener, separate from the one this client talks to: it publishes
//! plain HTTP paths to the outside world and forwards them to applications or to single euclid
//! module actions. These operations manage what it publishes; every one of them decides what is
//! exposed and on what terms, so a non-admin session gets 403 from all of them.
//!
//! An [upload route](RouteType::Upload) forwards nowhere: the gateway is the endpoint, and it
//! streams the request body into a bucket in parts without ever holding it whole. It names a
//! bucket instead of an application or a module, and has to require a credential.

pub mod model;

pub use model::*;
use serde_json::{json, Value};

use crate::service::ServiceClient;
use crate::{MatchType, Result};

/// EAG operations, obtained from [`Session::eag`](crate::Session::eag).
///
/// Requests are SigV4-signed with the session's access key when it has one, otherwise
/// authenticated with the bearer token. Cloning is cheap.
#[derive(Debug, Clone)]
pub struct Eag {
    client: ServiceClient,
}

impl Eag {
    pub(crate) fn new(client: ServiceClient) -> Self {
        Self { client }
    }

    // -----------------------------------------------------------------------------------------
    // Routes
    // -----------------------------------------------------------------------------------------

    /// Publishes `path` and forwards it to the application `application_id`.
    pub async fn create_route(&self, route_id: &str, path: &str, application_id: &str) -> Result<Route> {
        self.create_route_with(&RouteRequest {
            route_id: Some(route_id.into()),
            path: Some(path.into()),
            application_id: Some(application_id.into()),
            ..Default::default()
        })
        .await
    }

    /// Publishes `path` as an upload endpoint: a request body sent there is streamed into the ESM
    /// bucket `bucket_ern` (which has to exist) under the key given by the rest of the path. An
    /// upload route has to require authentication - [`RouteAuthentication::Euclid`] or
    /// [`RouteAuthentication::Basic`]; `None` is refused with 400. Key prefix, size limit, part
    /// size and content types are left to their defaults (the whole bucket, no limit, 5 MiB,
    /// anything); use [`create_route_with`](Self::create_route_with) to set them.
    pub async fn create_upload_route(
        &self,
        route_id: &str,
        path: &str,
        bucket_ern: &str,
        authentication: RouteAuthentication,
    ) -> Result<Route> {
        self.create_route_with(&RouteRequest {
            route_id: Some(route_id.into()),
            path: Some(path.into()),
            kind: Some(RouteType::Upload),
            bucket: Some(bucket_ern.into()),
            authentication: Some(authentication),
            ..Default::default()
        })
        .await
    }

    /// Publishes `path` and forwards it to one action of a euclid module - e.g. EAM `login` for a
    /// browser front end, so it needs only one origin instead of two plus CORS.
    pub async fn create_module_route(
        &self,
        route_id: &str,
        path: &str,
        module_target: &str,
        module_action: &str,
    ) -> Result<Route> {
        self.create_route_with(&RouteRequest {
            route_id: Some(route_id.into()),
            path: Some(path.into()),
            module_target: Some(module_target.into()),
            module_action: Some(module_action.into()),
            ..Default::default()
        })
        .await
    }

    /// Creates a route with every option; `None` fields take the server's defaults.
    pub async fn create_route_with(&self, request: &CreateRouteRequest) -> Result<Route> {
        self.client.call("create-route", request).await
    }

    /// Changes a route; `None` fields stay as they are.
    pub async fn update_route(&self, request: &UpdateRouteRequest) -> Result<Route> {
        self.client.call("update-route", request).await
    }

    /// Takes a route out of service, or puts it back, changing nothing else - the way to stop
    /// exposing something in a hurry, since it comes back exactly as it was.
    pub async fn set_route_active(&self, route_id: &str, active: bool) -> Result<Route> {
        self.update_route(&RouteRequest {
            route_id: Some(route_id.into()),
            active: Some(active),
            ..Default::default()
        })
        .await
    }

    /// Creates a route from an existing one: everything the source has, with the fields of
    /// `request.changes` changed exactly as [`update_route`](Self::update_route) would change them,
    /// stored under its own route ID. The source is not touched.
    ///
    /// A copy cannot answer for the same path and methods as its source in the same namespace, so
    /// it has to differ in at least one of path, methods or namespace (409 otherwise). Copied into
    /// another namespace it keeps the source's route ID unless `new_route_id` names another; within
    /// the same namespace a `new_route_id` is needed. The result is checked as a whole, as an update
    /// is: the application has to exist in the copy's namespace (404), and an upload route still
    /// needs a bucket and authentication (400). Set `changes.active` to `Some(false)` to create
    /// the copy out of service.
    pub async fn copy_route(&self, request: &CopyRouteRequest) -> Result<Route> {
        self.client.call("copy-route", request).await
    }

    /// Gives a route another name. Its path, backend, authentication, state and namespace stay as
    /// they are, and so does what the gateway serves - the rename is a single change, so the
    /// gateway never sees the route twice or not at all. Its ERN changes with the name, so a grant
    /// naming the old ERN no longer matches it.
    ///
    /// Fails with 400 if `new_route_id` is empty or the route's current name, 404 if there is no
    /// such route, or 409 if `new_route_id` is taken or the route is declared by an application's
    /// `euclid/` folder - rename it there and apply the application instead. To move a route to
    /// another namespace, [`copy_route`](Self::copy_route) it and then
    /// [`delete_route`](Self::delete_route) the original.
    pub async fn rename_route(&self, route_id: &str, new_route_id: &str) -> Result<Route> {
        self.client
            .call(
                "rename-route",
                &json!({ "routeId": route_id, "newRouteId": new_route_id }),
            )
            .await
    }

    /// Lists the routes of this session's account and namespace whose route ID starts with
    /// `route_id_prefix` (empty for all).
    pub async fn list_routes(&self, route_id_prefix: &str) -> Result<Vec<Route>> {
        self.list_routes_with(&ListRoutesRequest {
            prefix: route_id_prefix.into(),
            match_type: None,
        })
        .await
    }

    /// Lists the routes whose route ID matches the request's search text the way it asks - as a
    /// prefix, a suffix, a substring or a regular expression: "every route ending in `-export`",
    /// say. An unknown match type or a regular expression that does not compile is refused with
    /// 400.
    pub async fn list_routes_with(&self, request: &ListRoutesRequest) -> Result<Vec<Route>> {
        self.client
            .call_field::<Option<Vec<Route>>>("list-routes", request, "routes")
            .await
            .map(Option::unwrap_or_default)
    }

    /// Counts the routes of this session's account and namespace whose route ID matches `prefix` the
    /// way `match_type` says (`None` is [`MatchType::Prefix`]); an empty `prefix` counts them all.
    /// The filter is the one [`list_routes_with`](Self::list_routes_with) takes, so the two agree.
    pub async fn get_route_count(&self, prefix: &str, match_type: Option<MatchType>) -> Result<GetRouteCountResponse> {
        let request = ListRoutesRequest {
            prefix: prefix.into(),
            match_type,
        };
        self.client.call("get-route-count", &request).await
    }

    pub async fn get_route(&self, route_id: &str) -> Result<Route> {
        self.client.call("get-route", &json!({ "routeId": route_id })).await
    }

    /// Deletes a route, which stops the gateway serving its path. To take it out of service
    /// temporarily use [`set_route_active`](Self::set_route_active) instead.
    pub async fn delete_route(&self, route_id: &str) -> Result<()> {
        self.client
            .call_unit("delete-route", &json!({ "routeId": route_id }))
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Allowed sources
    // -----------------------------------------------------------------------------------------

    /// The addresses and CIDR ranges a route answers. An empty list is a route open to everybody;
    /// [`restricted`](AllowedSourcesResponse::restricted) says so outright.
    pub async fn list_allowed_sources(&self, route_id: &str) -> Result<AllowedSourcesResponse> {
        self.client
            .call("list-allowed-sources", &json!({ "routeId": route_id }))
            .await
    }

    /// Lets further addresses (`"10.1.2.3"`) or CIDR ranges (`"10.1.0.0/16"`) use a route.
    ///
    /// The first source added to an open route **closes it to everybody else**. One already listed
    /// is not an error and is left out of [`added`](AllowedSourcesResponse::added). Naming none, or
    /// one that does not parse, is refused with 400; an unknown route is a 404.
    pub async fn add_allowed_sources(&self, route_id: &str, sources: &[&str]) -> Result<AllowedSourcesResponse> {
        self.client
            .call(
                "add-allowed-source",
                &json!({ "routeId": route_id, "sources": sources }),
            )
            .await
    }

    /// Stops addresses or CIDR ranges using a route: all of them, or none if one is not listed
    /// (404, naming it).
    ///
    /// Removing the last source would open the route to everybody, so it is refused with 409 unless
    /// `open` says that is what is wanted.
    pub async fn remove_allowed_sources(
        &self,
        route_id: &str,
        sources: &[&str],
        open: bool,
    ) -> Result<AllowedSourcesResponse> {
        let body = json!({ "routeId": route_id, "sources": sources, "open": open });
        self.client.call("remove-allowed-source", &body).await
    }

    // -----------------------------------------------------------------------------------------
    // Listeners
    // -----------------------------------------------------------------------------------------

    /// What the gateway was configured to serve, and whether it is serving it. For an HTTPS
    /// listener the certificate comes with it, including whether euclid minted it itself.
    pub async fn list_listeners(&self) -> Result<ListListenersResponse> {
        let root = self.client.call_value("list-listeners", &json!({})).await?;
        let listeners: Vec<Listener> = match root.get("listeners") {
            Some(v @ Value::Array(_)) => serde_json::from_value(v.clone())?,
            _ => Vec::new(),
        };
        Ok(ListListenersResponse {
            total: root
                .get("total")
                .and_then(Value::as_u64)
                .unwrap_or(listeners.len() as u64),
            serving: root.get("serving").and_then(Value::as_bool).unwrap_or(false),
            listeners,
        })
    }
}
