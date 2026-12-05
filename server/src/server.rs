use crate::crypto::{
    constant_time_token_eq, decode_and_validate_encrypted_blob, encode_encrypted_blob,
    validate_client_id, validate_raw_encrypted_blob, validate_request_nonce,
    verify_request_signature_bytes,
};
use crate::rate_limit::{
    rate_limit_middleware, rate_limited_response, ClientIp, IpCidr, RateLimiter,
};
use crate::storage::{ClientStatus, Storage, StorageError};
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Extension, Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

#[derive(Clone, Default)]
pub struct NonceCache {
    seen: Arc<Mutex<HashMap<(String, String), i64>>>,
}

impl NonceCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `(client_id, nonce)` has not been seen within `window_secs`,
    /// recording it atomically. Returns `false` on replay.
    pub async fn check_and_insert(
        &self,
        client_id: &str,
        nonce: &str,
        now_secs: i64,
        window_secs: i64,
    ) -> bool {
        let mut map = self.seen.lock().await;
        if map.len() > 4096 {
            map.retain(|_, ts| now_secs.saturating_sub(*ts) <= window_secs);
        }
        let key = (client_id.to_string(), nonce.to_string());
        if let Some(&prev_ts) = map.get(&key) {
            if now_secs.saturating_sub(prev_ts) <= window_secs {
                return false;
            }
        }
        map.insert(key, now_secs);
        true
    }
}

const ADMIN_HTML: &str = include_str!("admin.html");
const FAVICON_ICO: &[u8] = include_bytes!("favicon.ico");
const FAVICON_SVG: &str = include_str!("favicon.svg");
const BINARY_MIME: &str = "application/vnd.cloudcookie.v1+bin";
const BINARY_MAGIC: &[u8; 4] = b"CC01";
const BINARY_HEADER_LEN: usize = 8;
const MAX_BINARY_META_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub admin_token: Arc<String>,
    pub auto_register_pending: bool,
    pub public_mode: bool,
    pub max_body_bytes: usize,
    pub auth_window_secs: i64,
    pub enable_nonce_cache: bool,
    pub nonce_cache: NonceCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncAction {
    Get,
    Update,
    Delete,
    List,
}

impl SyncAction {
    fn as_str(self) -> &'static str {
        match self {
            SyncAction::Get => "get",
            SyncAction::Update => "update",
            SyncAction::Delete => "delete",
            SyncAction::List => "list",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotParam {
    Index(u32),
    All,
}

impl<'de> Deserialize<'de> for SlotParam {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SlotVisitor;
        impl<'de> serde::de::Visitor<'de> for SlotVisitor {
            type Value = SlotParam;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a non-negative integer slot index or \"all\"")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                u32::try_from(v)
                    .map(SlotParam::Index)
                    .map_err(|_| E::custom("slot index out of u32 range"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v == "all" {
                    Ok(SlotParam::All)
                } else {
                    Err(E::custom("string slot value must be \"all\""))
                }
            }
        }
        deserializer.deserialize_any(SlotVisitor)
    }
}

#[derive(Debug, Deserialize)]
pub struct SyncRequest {
    pub client_id: String,
    #[serde(default)]
    pub action: Option<SyncAction>,
    #[serde(default)]
    pub slot: Option<SlotParam>,
    #[serde(default)]
    pub expected_version: Option<u64>,
    #[serde(default)]
    pub if_none_match_version: Option<u64>,
    #[serde(default)]
    pub timestamp: Option<i64>,
    #[serde(default)]
    pub nonce: Option<String>,
    pub signature: String,
    #[serde(default)]
    pub encrypted: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminListQuery {
    pub status: Option<ClientStatus>,
}

#[derive(Debug, Deserialize)]
pub struct AdminPreauthRequest {
    pub client_id: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminApproveRequest {
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminUpdateClientRequest {
    #[serde(default)]
    pub label: Option<String>,
}

pub fn build_router(state: AppState, rate_limit_per_min: u32) -> Router {
    build_router_with_trusted_proxies(state, rate_limit_per_min, Vec::new())
}

pub fn build_router_with_trusted_proxies(
    state: AppState,
    rate_limit_per_min: u32,
    trusted_proxies: Vec<IpCidr>,
) -> Router {
    let limiter = RateLimiter::new(rate_limit_per_min, trusted_proxies);
    let max_body = state.max_body_bytes;

    let admin_routes = Router::new()
        .route("/clients", get(admin_list_clients).post(admin_preauth_client))
        .route("/clients/{client_id}/approve", post(admin_approve_client))
        .route("/clients/{client_id}/revoke", post(admin_revoke_client))
        .route(
            "/clients/{client_id}",
            patch(admin_update_client).delete(admin_delete_client),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), admin_auth_middleware));

    Router::new()
        .route("/", get(handle_root_help).post(handle_sync))
        .route("/health", get(handle_health))
        .route("/admin.html", get(handle_admin_html))
        .route("/favicon.ico", get(handle_favicon_ico))
        .route("/favicon.svg", get(handle_favicon_svg))
        .nest("/admin", admin_routes)
        .with_state(state)
        .layer(middleware::from_fn_with_state(limiter, rate_limit_middleware))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
}

async fn handle_root_help(State(state): State<AppState>) -> impl IntoResponse {
    let mode = if state.public_mode {
        "PUBLIC (new client_ids are automatically approved)"
    } else if state.auto_register_pending {
        "APPROVAL (new client_ids are registered as pending admin approval)"
    } else {
        "PRIVATE (new client_id registration disabled; only existing/pre-authorized client_ids allowed)"
    };

    let body = format!(
        "CloudCookie Server v{version}\n\
         \n\
         Mode: {mode}\n\
         \n\
         Endpoints:\n\
           GET  /                                 This plain-text help\n\
           POST /                                 Client sync endpoint (actions: get, update, delete, list)\n\
           GET  /health                           Server health check (JSON)\n\
           GET  /admin.html                       Admin web console\n\
           GET  /admin/clients                    List clients (Bearer token required)\n\
           POST /admin/clients                    Pre-authorize client (Bearer token required)\n\
           POST /admin/clients/{{client_id}}/approve  Approve client (Bearer token required)\n\
           POST /admin/clients/{{client_id}}/revoke   Revoke client (Bearer token required)\n\
           PATCH /admin/clients/{{client_id}}         Update client label (Bearer token required)\n\
           DELETE /admin/clients/{{client_id}}        Delete client (Bearer token required)\n\
         \n\
         Sync Request (POST /):\n\
           JSON body with client_id (64-char hex Ed25519 pubkey), action, slot,\n\
           timestamp, nonce (32-char hex), signature, and for update:\n\
           expected_version and encrypted payload.\n\n\
           For more info, see https://github.com/sagan/CloudCookie .\n",
        version = env!("CARGO_PKG_VERSION"),
        mode = mode,
    );

    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
}

async fn handle_admin_html() -> impl IntoResponse {
    Html(ADMIN_HTML)
}

async fn handle_favicon_ico() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_ICO,
    )
}

async fn handle_favicon_svg() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
}

fn error_response(status: StatusCode, error: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "ok": false,
            "error": error,
            "message": message.into(),
        })),
    )
        .into_response()
}

async fn handle_health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "timestamp": Utc::now().to_rfc3339(),
    }))
}

async fn charge_ip_limit(limiter: Option<&RateLimiter>, client_ip: Option<ClientIp>) -> Option<Response> {
    if let (Some(limiter), Some(ClientIp(ip))) = (limiter, client_ip) {
        if let Err(retry_after) = limiter.check_ip(ip).await {
            return Some(rate_limited_response(retry_after));
        }
    }
    None
}

enum SyncPayload {
    Base64(String),
    Raw(Vec<u8>),
}

impl SyncPayload {
    fn as_sig_bytes(&self) -> &[u8] {
        match self {
            SyncPayload::Base64(s) => s.as_bytes(),
            SyncPayload::Raw(b) => b.as_slice(),
        }
    }
}

struct ParsedSyncRequest {
    req: SyncRequest,
    payload: Option<SyncPayload>,
}

fn content_type_is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let mime = s.split(';').next().unwrap_or("").trim();
            mime.eq_ignore_ascii_case("application/json") || mime.ends_with("+json")
        })
        .unwrap_or(false)
}

fn content_type_is_binary(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let mime = s.split(';').next().unwrap_or("").trim();
            mime.eq_ignore_ascii_case(BINARY_MIME)
        })
        .unwrap_or(false)
}

fn accept_header_supports_binary(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(',').any(|item| {
                let mut parts = item.split(';');
                let mime = parts.next().unwrap_or("").trim();
                if !mime.eq_ignore_ascii_case(BINARY_MIME) {
                    return false;
                }
                for param in parts {
                    let param = param.trim();
                    if let Some(q_val) = param.strip_prefix("q=") {
                        if let Ok(q) = q_val.trim().parse::<f32>() {
                            return q > 0.0;
                        }
                    }
                }
                true
            })
        })
        .unwrap_or(false)
}

fn parse_binary_sync_request(body: &[u8]) -> Result<ParsedSyncRequest, Response> {
    if body.len() < BINARY_HEADER_LEN || &body[..4] != BINARY_MAGIC {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_binary_frame",
            "Binary frame must start with magic 'CC01' and 4-byte meta_len",
        ));
    }
    let meta_len = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
    if meta_len == 0 || meta_len > MAX_BINARY_META_BYTES {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_binary_frame",
            "Binary frame meta_len is out of allowed range",
        ));
    }
    let meta_end = BINARY_HEADER_LEN + meta_len;
    if meta_end > body.len() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_binary_frame",
            "Binary frame truncated before end of JSON metadata",
        ));
    }
    let mut req: SyncRequest = serde_json::from_slice(&body[BINARY_HEADER_LEN..meta_end]).map_err(|e| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_binary_frame",
            format!("Invalid JSON metadata in binary frame: {e}"),
        )
    })?;
    if req.encrypted.is_some() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_binary_frame",
            "Binary frame JSON metadata must not contain encrypted field",
        ));
    }
    let raw_encrypted = &body[meta_end..];
    let payload = if raw_encrypted.is_empty() {
        None
    } else {
        Some(SyncPayload::Raw(raw_encrypted.to_vec()))
    };
    req.encrypted = None;
    Ok(ParsedSyncRequest { req, payload })
}

fn build_binary_frame_response(meta: serde_json::Value, encrypted: &[u8]) -> Response {
    let meta_bytes = serde_json::to_vec(&meta).expect("serialize binary response metadata");
    let meta_len = u32::try_from(meta_bytes.len()).expect("metadata fits in u32");
    let mut buf = Vec::with_capacity(BINARY_HEADER_LEN + meta_bytes.len() + encrypted.len());
    buf.extend_from_slice(BINARY_MAGIC);
    buf.extend_from_slice(&meta_len.to_be_bytes());
    buf.extend_from_slice(&meta_bytes);
    buf.extend_from_slice(encrypted);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, BINARY_MIME)],
        buf,
    )
        .into_response()
}

async fn handle_sync(
    State(state): State<AppState>,
    limiter: Option<Extension<RateLimiter>>,
    client_ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let limiter = limiter.map(|Extension(l)| l);
    let client_ip = client_ip.map(|Extension(ip)| ip);
    let accepts_binary = accept_header_supports_binary(&headers);

    let parsed = if content_type_is_binary(&headers) {
        parse_binary_sync_request(&body)
    } else if content_type_is_json(&headers) {
        serde_json::from_slice::<SyncRequest>(&body)
            .map(|mut req| {
                let payload = req.encrypted.take().map(SyncPayload::Base64);
                ParsedSyncRequest { req, payload }
            })
            .map_err(|e| {
                error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    format!("Invalid JSON request body: {e}"),
                )
            })
    } else {
        Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({
                "ok": false,
                "error": "unsupported_media_type",
                "message": "Content-Type must be application/json or application/vnd.cloudcookie.v1+bin",
            })),
        )
            .into_response())
    };

    let mut res = match parsed {
        Ok(parsed_req) => {
            handle_sync_inner(state, parsed_req, accepts_binary, limiter.as_ref(), client_ip).await
        }
        Err(err_res) => {
            if let Some(limit_res) = charge_ip_limit(limiter.as_ref(), client_ip).await {
                limit_res
            } else {
                err_res
            }
        }
    };
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res.headers_mut()
        .insert(header::VARY, header::HeaderValue::from_static("Accept"));
    res
}

fn verify_sync_request<'a>(
    state: &AppState,
    parsed: &'a ParsedSyncRequest,
) -> Result<(SyncAction, Option<u64>, i64, &'a str), Response> {
    let req = &parsed.req;
    if !validate_client_id(&req.client_id) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex Ed25519 public key",
        ));
    }

    let action = match (req.action, parsed.payload.as_ref()) {
        (Some(a), _) => a,
        (None, Some(_)) => SyncAction::Update,
        (None, None) => SyncAction::Get,
    };

    let slot_or_all = match (action, req.slot) {
        (SyncAction::Delete, Some(SlotParam::Index(s))) => s.to_string(),
        (SyncAction::Delete, Some(SlotParam::All)) => "all".to_string(),
        (SyncAction::Delete, None) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "missing_slot",
                "slot field is required for delete action (use a 0-based index or \"all\")",
            ));
        }
        (SyncAction::List, _) => "-".to_string(),
        (SyncAction::Get | SyncAction::Update, Some(SlotParam::All)) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_slot",
                "slot \"all\" is only valid for delete action",
            ));
        }
        (SyncAction::Get | SyncAction::Update, Some(SlotParam::Index(s))) => s.to_string(),
        (SyncAction::Get | SyncAction::Update, None) => "0".to_string(),
    };

    let Some(timestamp) = req.timestamp else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "missing_timestamp",
            "timestamp field is required",
        ));
    };
    let Some(ref nonce) = req.nonce else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "missing_nonce",
            "nonce field is required",
        ));
    };
    if !validate_request_nonce(nonce) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_nonce",
            "nonce must be a 32-character lowercase hex string",
        ));
    }
    let now_secs = Utc::now().timestamp();
    if (now_secs - timestamp).abs() > state.auth_window_secs {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "timestamp_expired",
                "server_time": now_secs,
                "message": "Request timestamp is outside the allowed authorization window",
            })),
        )
            .into_response());
    }

    let expected_version = match action {
        SyncAction::Update => {
            let Some(ver) = req.expected_version else {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "missing_expected_version",
                    "expected_version field is required for update action",
                ));
            };
            if parsed.payload.is_none() {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "missing_encrypted",
                    "encrypted field is required for update action",
                ));
            }
            Some(ver)
        }
        SyncAction::Get | SyncAction::Delete | SyncAction::List => {
            if parsed.payload.is_some() {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "unexpected_encrypted",
                    "encrypted field must not be provided for get/delete/list action",
                ));
            }
            None
        }
    };

    // Verify stateless Ed25519 signature over canonical request fields
    let sig_payload_bytes = parsed
        .payload
        .as_ref()
        .map_or(&[][..], SyncPayload::as_sig_bytes);
    if verify_request_signature_bytes(
        &req.client_id,
        action.as_str(),
        &slot_or_all,
        expected_version,
        timestamp,
        nonce,
        sig_payload_bytes,
        &req.signature,
    )
    .is_err()
    {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "Invalid Ed25519 request signature",
        ));
    }

    Ok((action, expected_version, now_secs, nonce.as_str()))
}

async fn handle_sync_inner(
    state: AppState,
    parsed: ParsedSyncRequest,
    accepts_binary: bool,
    limiter: Option<&RateLimiter>,
    client_ip: Option<ClientIp>,
) -> Response {
    let (action, expected_version, now_secs, nonce) = match verify_sync_request(&state, &parsed) {
        Ok(verified) => verified,
        Err(err_res) => {
            if let Some(limit_res) = charge_ip_limit(limiter, client_ip).await {
                return limit_res;
            }
            return err_res;
        }
    };
    let req = &parsed.req;

    if let Some(limiter) = limiter {
        if let Err(retry_after) = limiter.check_client(&req.client_id).await {
            return rate_limited_response(retry_after);
        }
    }

    // Optional in-memory nonce replay cache (disabled by default)
    if state.enable_nonce_cache
        && !state
            .nonce_cache
            .check_and_insert(&req.client_id, nonce, now_secs, state.auth_window_secs)
            .await
    {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "nonce_replayed",
            "Request nonce has already been used",
        );
    }

    // Check admin authorization for this client_id
    let status = match state
        .storage
        .check_or_register_client(&req.client_id, state.auto_register_pending, state.public_mode)
        .await
    {
        Ok(s) => s,
        Err(StorageError::PendingQueueFull) => {
            return error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "pending_queue_full",
                "Pending client registration queue is full",
            );
        }
        Err(e) => {
            tracing::error!("storage error checking client: {e}");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            );
        }
    };

    match status {
        Some(ClientStatus::Approved) => {}
        Some(ClientStatus::Pending) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "client_pending_approval",
                    "status": "pending",
                    "message": "Client ID is pending admin approval",
                })),
            )
                .into_response();
        }
        Some(ClientStatus::Revoked) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "client_revoked",
                    "status": "revoked",
                    "message": "Client ID has been revoked",
                })),
            )
                .into_response();
        }
        None => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "client_unauthorized",
                    "status": "unauthorized",
                    "message": "Client ID is not authorized",
                })),
            )
                .into_response();
        }
    }

    match action {
        SyncAction::Update => {
            let slot = match req.slot {
                Some(SlotParam::Index(s)) => s,
                None => 0,
                Some(SlotParam::All) => unreachable!("checked above"),
            };
            let exp_ver = expected_version.expect("checked above");
            let raw_encrypted = match parsed.payload.expect("checked above") {
                SyncPayload::Base64(encoded) => {
                    match decode_and_validate_encrypted_blob(&encoded, state.max_body_bytes) {
                        Ok(raw) => raw,
                        Err(e) => {
                            return error_response(
                                StatusCode::BAD_REQUEST,
                                "invalid_encrypted_payload",
                                format!("Invalid encrypted payload: {e}"),
                            );
                        }
                    }
                }
                SyncPayload::Raw(raw) => {
                    if let Err(e) = validate_raw_encrypted_blob(&raw, state.max_body_bytes) {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            "invalid_encrypted_payload",
                            format!("Invalid encrypted payload: {e}"),
                        );
                    }
                    raw
                }
            };
            match state
                .storage
                .put_blob(&req.client_id, slot, exp_ver, raw_encrypted)
                .await
            {
                Ok(blob) => (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "action": "update",
                        "slot": blob.slot,
                        "updated_at": blob.updated_at.to_rfc3339(),
                        "version": blob.version,
                    })),
                )
                    .into_response(),
                Err(StorageError::SlotOutOfRange) => error_response(
                    StatusCode::BAD_REQUEST,
                    "slot_out_of_range",
                    "Requested slot index exceeds maximum allowed",
                ),
                Err(StorageError::VersionConflict { current_version }) => (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "ok": false,
                        "error": "version_conflict",
                        "current_version": current_version,
                        "message": format!("expected_version {exp_ver} does not match current version {current_version}"),
                    })),
                )
                    .into_response(),
                Err(StorageError::MaxSlotsExceeded { max_slots }) => error_response(
                    StatusCode::FORBIDDEN,
                    "max_slots_exceeded",
                    format!("Per-client slot limit ({max_slots}) exceeded"),
                ),
                Err(StorageError::StorageQuotaExceeded { max_bytes }) => error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "storage_quota_exceeded",
                    format!("Per-client storage quota ({max_bytes} bytes) exceeded"),
                ),
                Err(e) => {
                    tracing::error!("storage error putting blob: {e}");
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "Internal server error",
                    )
                }
            }
        }
        SyncAction::Get => {
            let slot = match req.slot {
                Some(SlotParam::Index(s)) => s,
                None => 0,
                Some(SlotParam::All) => unreachable!("checked above"),
            };
            match state.storage.get_blob(&req.client_id, slot).await {
                Ok(Some(blob)) => {
                    if req.if_none_match_version == Some(blob.version) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "action": "get",
                                "client_id": req.client_id,
                                "slot": blob.slot,
                                "not_modified": true,
                                "updated_at": blob.updated_at.to_rfc3339(),
                                "version": blob.version,
                            })),
                        )
                            .into_response()
                    } else if accepts_binary {
                        build_binary_frame_response(
                            json!({
                                "ok": true,
                                "action": "get",
                                "client_id": req.client_id,
                                "slot": blob.slot,
                                "updated_at": blob.updated_at.to_rfc3339(),
                                "version": blob.version,
                            }),
                            &blob.encrypted,
                        )
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "action": "get",
                                "client_id": req.client_id,
                                "slot": blob.slot,
                                "encrypted": encode_encrypted_blob(&blob.encrypted),
                                "updated_at": blob.updated_at.to_rfc3339(),
                                "version": blob.version,
                            })),
                        )
                            .into_response()
                    }
                }
                Ok(None) => error_response(
                    StatusCode::NOT_FOUND,
                    "no_data",
                    "No encrypted data stored for this client slot",
                ),
                Err(StorageError::SlotOutOfRange) => error_response(
                    StatusCode::BAD_REQUEST,
                    "slot_out_of_range",
                    "Requested slot index exceeds maximum allowed",
                ),
                Err(e) => {
                    tracing::error!("storage error getting blob: {e}");
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "Internal server error",
                    )
                }
            }
        }
        SyncAction::Delete => match req.slot {
            Some(SlotParam::Index(slot)) => match state.storage.delete_slot(&req.client_id, slot).await {
                Ok(true) => (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "action": "delete",
                        "slot": slot,
                    })),
                )
                    .into_response(),
                Ok(false) => error_response(
                    StatusCode::NOT_FOUND,
                    "no_data",
                    "No encrypted data stored for this client slot",
                ),
                Err(StorageError::SlotOutOfRange) => error_response(
                    StatusCode::BAD_REQUEST,
                    "slot_out_of_range",
                    "Requested slot index exceeds maximum allowed",
                ),
                Err(e) => {
                    tracing::error!("storage error deleting slot: {e}");
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "Internal server error",
                    )
                }
            },
            Some(SlotParam::All) => match state.storage.delete_client(&req.client_id).await {
                Ok(true) => (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "action": "delete",
                        "client_id": req.client_id,
                        "deleted_all": true,
                    })),
                )
                    .into_response(),
                Ok(false) => error_response(
                    StatusCode::NOT_FOUND,
                    "client_not_found",
                    "Client ID not found",
                ),
                Err(e) => {
                    tracing::error!("storage error deleting client: {e}");
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "Internal server error",
                    )
                }
            },
            None => unreachable!("checked above"),
        },
        SyncAction::List => match state.storage.list_client_slots(&req.client_id).await {
            Ok(slots) => {
                let list: Vec<_> = slots
                    .into_iter()
                    .map(|(slot, meta)| {
                        json!({
                            "slot": slot,
                            "version": meta.version,
                            "updated_at": meta.updated_at.to_rfc3339(),
                            "size_bytes": meta.size_bytes,
                        })
                    })
                    .collect();
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "action": "list",
                        "client_id": req.client_id,
                        "slots": list,
                    })),
                )
                    .into_response()
            }
            Err(e) => {
                tracing::error!("storage error listing client slots: {e}");
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal server error",
                )
            }
        },
    }
}

async fn admin_auth_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let Some(token) = auth_header.and_then(|h| h.strip_prefix("Bearer ")) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing or invalid Authorization Bearer header",
        );
    };

    if !constant_time_token_eq(token, &state.admin_token) {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid admin token",
        );
    }

    next.run(req).await
}

async fn admin_list_clients(
    State(state): State<AppState>,
    Query(query): Query<AdminListQuery>,
) -> impl IntoResponse {
    let clients = state.storage.list_clients(query.status).await;
    Json(json!({
        "ok": true,
        "clients": clients,
    }))
}

async fn admin_preauth_client(
    State(state): State<AppState>,
    Json(body): Json<AdminPreauthRequest>,
) -> Response {
    match state
        .storage
        .preauthorize_client(&body.client_id, body.label)
        .await
    {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "client": record,
            })),
        )
            .into_response(),
        Err(StorageError::InvalidClientId) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex string",
        ),
        Err(e) => {
            tracing::error!("admin preauth error: {e}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            )
        }
    }
}

async fn admin_approve_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    body: Option<Json<AdminApproveRequest>>,
) -> Response {
    let label = body.and_then(|b| b.0.label);
    match state.storage.approve_client(&client_id, label).await {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "client": record,
            })),
        )
            .into_response(),
        Err(StorageError::InvalidClientId) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex string",
        ),
        Err(StorageError::ClientNotFound) => error_response(
            StatusCode::NOT_FOUND,
            "client_not_found",
            "Client ID not found",
        ),
        Err(e) => {
            tracing::error!("admin approve error: {e}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            )
        }
    }
}

async fn admin_revoke_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Response {
    match state.storage.revoke_client(&client_id).await {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "client": record,
            })),
        )
            .into_response(),
        Err(StorageError::InvalidClientId) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex string",
        ),
        Err(StorageError::ClientNotFound) => error_response(
            StatusCode::NOT_FOUND,
            "client_not_found",
            "Client ID not found",
        ),
        Err(e) => {
            tracing::error!("admin revoke error: {e}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            )
        }
    }
}

async fn admin_update_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Json(body): Json<AdminUpdateClientRequest>,
) -> Response {
    match state.storage.update_client_label(&client_id, body.label).await {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "client": record,
            })),
        )
            .into_response(),
        Err(StorageError::InvalidClientId) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex string",
        ),
        Err(StorageError::ClientNotFound) => error_response(
            StatusCode::NOT_FOUND,
            "client_not_found",
            "Client ID not found",
        ),
        Err(e) => {
            tracing::error!("admin update client error: {e}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            )
        }
    }
}

async fn admin_delete_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Response {
    match state.storage.delete_client(&client_id).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "deleted": client_id,
            })),
        )
            .into_response(),
        Ok(false) => error_response(
            StatusCode::NOT_FOUND,
            "client_not_found",
            "Client ID not found",
        ),
        Err(StorageError::InvalidClientId) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client_id must be a 64-character lowercase hex string",
        ),
        Err(e) => {
            tracing::error!("admin delete error: {e}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            )
        }
    }
}
