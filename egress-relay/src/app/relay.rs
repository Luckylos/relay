use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;

use crate::protocol::auth::{AuthError, AuthGate, RelayAuthRequest};
use crate::protocol::signing::{
    base64url_decode, canonicalize_headers, sha256_base64url, RelaySigningInput,
};

/// Default cap on requests in flight.
///
/// Nothing else bounds this. Each in-flight request holds a task, a connection
/// slot, and its fully buffered *request* body, and the egress deadlines are
/// deliberately generous for SSE turns -- so a burst of slow upstreams grows
/// until the process runs out of memory or file descriptors. That failure is an
/// unattributable crash; refusing at the door is a documented `503 relay_busy`
/// the Worker already knows how to map.
///
/// Responses are not part of that footprint: they are streamed chunk by chunk
/// and `max_response_bytes` is enforced by a running counter, never buffered.
/// So the memory ceiling is `max_concurrency * max_body_bytes`, which at the
/// defaults is 640 MiB of worst-case request bodies -- only reachable if every
/// concurrent caller simultaneously sends a 10 MiB body, two orders of
/// magnitude above a real Codex or Claude turn. Lower this cap alongside
/// `max_body_bytes`, not on its own, or the two stop describing the same budget.
pub const DEFAULT_MAX_CONCURRENCY: usize = 64;

/// Default ceiling on an accepted request body.
///
/// Enforced before authentication: computing an HMAC over an oversized body is
/// work an unauthenticated caller could otherwise force the relay to do.
pub const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
// Decoded canonical bytes, before base64url expansion on the wire.
const MAX_CANONICAL_HEADERS_BYTES: usize = 64 * 1024;

/// Envelope namespace this build emits and prefers on the way in.
const CONTROL_PREFIX: &str = "x-egress-relay-";

/// The namespace this relay used before it served more than the Codex ingress.
///
/// Still read, because the two ingresses deploy independently: a relay carrying
/// this build runs for a while in front of a Worker that has not been
/// redeployed, and dropping the old names would take that Worker's traffic down
/// at the moment the relay restarted. It is removed once both ingresses are
/// confirmed on the new namespace, which is a separate change.
const LEGACY_CONTROL_PREFIX: &str = "x-codex-relay-";

/// Which envelope namespace one request is speaking.
///
/// Carried explicitly rather than re-derived per field, so a request cannot mix
/// the two namespaces and so the reply is attributed in the same namespace the
/// caller understands -- a Worker reading only the old names treats a reply with
/// only the new ones as unattributed and fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlGeneration {
    Legacy,
    Current,
}

impl ControlGeneration {
    fn names(self) -> &'static ControlNames {
        match self {
            Self::Legacy => &LEGACY_NAMES,
            Self::Current => &CURRENT_NAMES,
        }
    }
}

/// Envelope field names for one namespace.
///
/// Spelled out per generation instead of concatenated from a prefix because
/// these reach `HeaderName::from_static`, which is infallible only for names
/// known at compile time -- building them at runtime would trade a compile-time
/// guarantee for a panic path on the request hot path.
struct ControlNames {
    version: &'static str,
    key_id: &'static str,
    timestamp: &'static str,
    nonce: &'static str,
    method: &'static str,
    target: &'static str,
    body_sha256: &'static str,
    headers: &'static str,
    signature: &'static str,
}

const CURRENT_NAMES: ControlNames = ControlNames {
    version: "x-egress-relay-version",
    key_id: "x-egress-relay-key-id",
    timestamp: "x-egress-relay-timestamp",
    nonce: "x-egress-relay-nonce",
    method: "x-egress-relay-method",
    target: "x-egress-relay-target",
    body_sha256: "x-egress-relay-body-sha256",
    headers: "x-egress-relay-headers",
    signature: "x-egress-relay-signature",
};

const LEGACY_NAMES: ControlNames = ControlNames {
    version: "x-codex-relay-version",
    key_id: "x-codex-relay-key-id",
    timestamp: "x-codex-relay-timestamp",
    nonce: "x-codex-relay-nonce",
    method: "x-codex-relay-method",
    target: "x-codex-relay-target",
    body_sha256: "x-codex-relay-body-sha256",
    headers: "x-codex-relay-headers",
    signature: "x-codex-relay-signature",
};

/// Decide which namespace a request is using, before any field is read.
///
/// Both namespaces present is refused rather than resolved: picking one would
/// let a caller present two different envelopes and have the relay choose, and
/// the fields are what the signature covers.
///
/// No control header at all resolves to `Legacy`. The field reads that follow
/// then fail, and the rejection carries names *both* generations of ingress can
/// read -- the conservative default while the old namespace is still supported.
fn detect_generation(headers: &HeaderMap) -> Result<ControlGeneration, Rejection> {
    let mut current = false;
    let mut legacy = false;
    for name in headers.keys() {
        let name = name.as_str();
        if name.starts_with(CONTROL_PREFIX) {
            current = true;
        } else if name.starts_with(LEGACY_CONTROL_PREFIX) {
            legacy = true;
        }
    }
    match (current, legacy) {
        (true, true) => Err(reject(StatusCode::BAD_REQUEST, "relay_duplicate_control")),
        (true, false) => Ok(ControlGeneration::Current),
        (false, true) | (false, false) => Ok(ControlGeneration::Legacy),
    }
}

/// Headers that must never appear in a canonical header block.
///
/// Two distinct reasons, kept in one list because the enforcement point is the
/// same:
///
/// * hop-by-hop and framing headers belong to the Worker->relay and
///   relay->upstream connections individually; reinjecting a caller-supplied
///   value would corrupt framing or leak proxy credentials.
/// * platform source-revealing headers describe the *original* client. The
///   relay exists so upstream sees only the VPS, so these must be refused even
///   when correctly signed -- the caller holding a signing key is not
///   authorization to attribute traffic to an arbitrary origin IP. The Worker
///   strips them on its side, but the relay is independently deployable and
///   cannot delegate this invariant to its caller.
///
/// Kept sorted so the two relay control namespaces (handled by prefix in
/// `decode_header_block`) are the only pattern rules and everything else here is
/// an exact match.
const FORBIDDEN_HEADERS: &[&str] = &[
    "cdn-loop",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-ipcountry",
    "cf-ray",
    "cf-visitor",
    "cf-worker",
    "connection",
    "content-length",
    "forwarded",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "true-client-ip",
    "upgrade",
    "x-client-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    InvalidTarget,
    InvalidHeader,
    Timeout,
    Upstream,
    Unavailable,
}

pub struct ForwardRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<[String; 2]>,
    pub body: Bytes,
}

/// Upstream response body, still on the wire.
///
/// The relay must not buffer this: SSE turns from the Responses API stay open
/// for minutes, so a `Bytes` here would hold every event until the turn ended
/// and would let one caller pin an unbounded amount of relay memory.
pub type ForwardStream = BoxStream<'static, Result<Bytes, std::io::Error>>;

pub struct ForwardResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ForwardStream,
}

impl ForwardResponse {
    /// Build a response whose body is already in memory. Only for callers that
    /// genuinely have complete bytes (tests, synthesized bodies).
    pub fn from_bytes(status: StatusCode, headers: HeaderMap, body: Bytes) -> Self {
        Self {
            status,
            headers,
            body: Box::pin(futures_util::stream::once(async move { Ok(body) })),
        }
    }
}

pub trait Forwarder: Send + Sync + 'static {
    fn forward(
        &self,
        request: ForwardRequest,
    ) -> BoxFuture<'static, Result<ForwardResponse, ForwardError>>;
}

/// Response control headers (spec section 8).
///
/// These carry error *attribution* out of band: the status code alone is
/// ambiguous, because the relay's own 401/409/413 are indistinguishable from an
/// upstream that rejected the request, and a real upstream 502 is
/// indistinguishable from a relay that could not reach it. Without attribution
/// the Worker must guess, and guessing wrong either leaks the relay's auth
/// verdict to the client or masks a genuine upstream failure.
/// Attribution field names, one triple per namespace.
///
/// Both are written on every reply. The alternative -- answering only in the
/// namespace the request arrived in -- fails on the response path the moment a
/// caller sends no control headers at all: the request is rejected before any
/// generation could be inferred, and an ingress reading the other namespace sees
/// an unattributed reply and fails closed to `502 relay_unavailable`, hiding the
/// real reason. Emitting both keeps attribution readable by either ingress
/// during the window where they deploy independently, at the cost of three
/// duplicate response headers that never reach a client (both ingresses strip
/// the whole namespace by prefix).
const RESULT_HEADERS: [&str; 2] = ["x-egress-relay-result", "x-codex-relay-result"];
const ERROR_HEADERS: [&str; 2] = ["x-egress-relay-error", "x-codex-relay-error"];
const REQUEST_ID_HEADERS: [&str; 2] = ["x-egress-relay-request-id", "x-codex-relay-request-id"];
const RESULT_UPSTREAM: &str = "upstream";
const RESULT_ERROR: &str = "error";

/// Correlation id for one relay response.
///
/// Opaque and non-sequential: it exists to join a Worker log line to a relay log
/// line, so it must not double as a request counter that reveals traffic volume.
/// Reuses the `uuid` v4 CSPRNG already vendored for identity synthesis rather
/// than adding a second source of randomness.
fn new_request_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Stamp attribution onto an outgoing response.
///
/// Applied at the two -- and only two -- points where this relay produces a
/// response, so attribution cannot be forgotten on a new error branch: every
/// relay-side failure funnels through `Rejection`, and every forwarded reply
/// through `ForwardResponse`.
fn stamp_control_headers(response: &mut Response, result: &str, error_type: Option<&str>) {
    let headers = response.headers_mut();

    // Remove first, unconditionally, in *both* namespaces. An upstream that sets
    // `x-egress-relay-result: upstream` (or the legacy name) on its own reply
    // would otherwise forge attribution and convince the Worker to pass a
    // relay-shaped error through verbatim. The relay is the only party entitled
    // to speak in either namespace, so a name still read by any live ingress
    // must still be scrubbed here.
    for name in RESULT_HEADERS
        .iter()
        .chain(ERROR_HEADERS.iter())
        .chain(REQUEST_ID_HEADERS.iter())
    {
        headers.remove(*name);
    }

    let result = HeaderValue::from_static(if result == RESULT_UPSTREAM {
        RESULT_UPSTREAM
    } else {
        RESULT_ERROR
    });
    for name in RESULT_HEADERS {
        headers.insert(HeaderName::from_static(name), result.clone());
    }

    if let Some(error_type) = error_type {
        // Machine codes are internal `&'static str` constants, never caller input.
        if let Ok(value) = HeaderValue::from_str(error_type) {
            for name in ERROR_HEADERS {
                headers.insert(HeaderName::from_static(name), value.clone());
            }
        }
    }

    // One id per response, not one per namespace: the two names carry the same
    // value so a Worker log line joins to the same relay log line whichever
    // name it read.
    if let Ok(value) = HeaderValue::from_str(&new_request_id()) {
        for name in REQUEST_ID_HEADERS {
            headers.insert(HeaderName::from_static(name), value.clone());
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Rejection {
    status: StatusCode,
    error_type: &'static str,
}

#[derive(Clone)]
pub struct RelayState {
    auth: Arc<Mutex<AuthGate>>,
    forwarder: Arc<dyn Forwarder>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    max_body_bytes: usize,
    /// Admission control. A permit is held for the whole request, including the
    /// streamed response body, so the cap reflects concurrent *upstream* work
    /// rather than just header parsing.
    ///
    /// That second clause is not free: returning from the handler does not end
    /// the request, so the permit has to be moved into the response body by
    /// [`hold_permit_until_body_ends`]. Binding it to a handler-local instead
    /// silently reduces this to a cap on header parsing.
    admission: Arc<Semaphore>,
}

impl RelayState {
    pub fn new(auth: AuthGate, forwarder: Arc<dyn Forwarder>) -> Self {
        Self {
            auth: Arc::new(Mutex::new(auth)),
            forwarder,
            now: Arc::new(current_unix_seconds),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            admission: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENCY)),
        }
    }

    /// Override the in-flight request cap.
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.admission = Arc::new(Semaphore::new(max_concurrency));
        self
    }

    /// Override the request-body ceiling.
    ///
    /// Separated from the constructors so the deployment contract can be
    /// tightened or loosened without a rebuild.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    pub fn with_clock(
        auth: AuthGate,
        forwarder: Arc<dyn Forwarder>,
        now: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            auth: Arc::new(Mutex::new(auth)),
            forwarder,
            now,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            admission: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENCY)),
        }
    }
}

pub fn build_app(state: RelayState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/forward", post(forward))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    axum::Json(serde_json::json!({ "status": "ok" }))
}

async fn forward(State(state): State<RelayState>, request: Request) -> Response {
    // Refuse rather than queue: an unbounded wait here would just move the
    // exhaustion from memory to latency, and the caller's own deadline would
    // expire without ever learning the relay was saturated.
    let Ok(permit) = state.admission.clone().try_acquire_owned() else {
        return reject(StatusCode::SERVICE_UNAVAILABLE, "relay_busy").into_response();
    };

    let (parts, body) = request.into_parts();
    let max_body_bytes = state.max_body_bytes;
    let body = match to_bytes(body, max_body_bytes.saturating_add(1)).await {
        Ok(body) if body.len() <= max_body_bytes => body,
        Ok(_) | Err(_) => {
            return reject(StatusCode::PAYLOAD_TOO_LARGE, "relay_body_too_large").into_response()
        }
    };

    let parsed = match ParsedRequest::from_headers(&parts.headers, body) {
        Ok(parsed) => parsed,
        Err(rejection) => return rejection.into_response(),
    };

    let auth_result = {
        let mut auth = match state.auth.lock() {
            Ok(auth) => auth,
            Err(_) => {
                return reject(StatusCode::INTERNAL_SERVER_ERROR, "relay_internal_error")
                    .into_response()
            }
        };
        auth.authenticate((state.now)(), parsed.auth_request())
    };

    if let Err(error) = auth_result {
        return auth_rejection(error).into_response();
    }

    let forward_request = parsed.into_forward_request();
    let result = state.forwarder.forward(forward_request).await;
    match result {
        // The permit has to travel with the body. Everything below this line
        // drops it at handler exit, which is correct: those are complete
        // responses with no body still on the wire.
        Ok(response) => {
            let ForwardResponse {
                status,
                headers,
                body,
            } = response;
            ForwardResponse {
                status,
                headers,
                body: hold_permit_until_body_ends(body, permit),
            }
            .into_response()
        }
        Err(ForwardError::InvalidTarget) => {
            reject(StatusCode::BAD_REQUEST, "relay_invalid_target").into_response()
        }
        Err(ForwardError::InvalidHeader) => {
            reject(StatusCode::BAD_REQUEST, "relay_invalid_header").into_response()
        }
        Err(ForwardError::Timeout) => {
            reject(StatusCode::GATEWAY_TIMEOUT, "relay_upstream_timeout").into_response()
        }
        Err(ForwardError::Upstream) => {
            reject(StatusCode::BAD_GATEWAY, "relay_upstream_error").into_response()
        }
        Err(ForwardError::Unavailable) => {
            reject(StatusCode::BAD_GATEWAY, "relay_forward_unavailable").into_response()
        }
    }
}

/// Tie an admission permit to the lifetime of a streaming response body.
///
/// Returning from the handler is not the end of the request: axum hands back the
/// status line and headers while an SSE turn keeps streaming for minutes, and
/// hyper polls the body afterwards. A permit dropped at handler exit therefore
/// caps *header parsing* rather than concurrent upstream work -- so streaming
/// turns, the workload the cap exists for, would face no admission control at
/// all.
///
/// The permit lives in the stream's state, so it is released both when the body
/// completes and when the client disconnects and the body is dropped mid-flight.
/// Neither path may leak it: a leaked permit wedges the relay shut for good.
fn hold_permit_until_body_ends(body: ForwardStream, permit: OwnedSemaphorePermit) -> ForwardStream {
    Box::pin(futures_util::stream::unfold(
        (body, permit),
        |(mut body, permit)| async move {
            let chunk = body.next().await?;
            Some((chunk, (body, permit)))
        },
    ))
}

fn auth_rejection(error: AuthError) -> Rejection {
    match error {
        AuthError::Protocol(_) => reject(StatusCode::BAD_REQUEST, "relay_protocol_error"),
        AuthError::Replay => reject(StatusCode::CONFLICT, "relay_replay"),
        AuthError::TimestampOutsideWindow | AuthError::UnknownKey | AuthError::InvalidSignature => {
            reject(StatusCode::UNAUTHORIZED, "relay_auth_error")
        }
    }
}

fn reject(status: StatusCode, error_type: &'static str) -> Rejection {
    Rejection { status, error_type }
}

struct ParsedRequest {
    version: u8,
    key_id: String,
    timestamp: i64,
    nonce: String,
    method: String,
    target: String,
    headers: Vec<[String; 2]>,
    body: Bytes,
    signature: String,
}

impl ParsedRequest {
    fn from_headers(headers: &HeaderMap, body: Bytes) -> Result<Self, Rejection> {
        // Resolve the namespace once, then read every field from that generation
        // only. Reading each field with a per-field fallback would let a caller
        // assemble one envelope out of both namespaces.
        let names = detect_generation(headers)?.names();

        let version = single_header(headers, names.version)?
            .parse::<u8>()
            .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
        let key_id = single_header(headers, names.key_id)?.to_owned();
        let timestamp = single_header(headers, names.timestamp)?
            .parse::<i64>()
            .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
        let nonce = single_header(headers, names.nonce)?.to_owned();
        let method = single_header(headers, names.method)?.to_owned();
        let target = decode_utf8_header(headers, names.target)?;
        let body_sha256 = single_header(headers, names.body_sha256)?;
        if body_sha256 != sha256_base64url(&body) {
            return Err(reject(
                StatusCode::BAD_REQUEST,
                "relay_body_digest_mismatch",
            ));
        }
        let header_block = decode_header_block(headers, names.headers)?;
        let signature = single_header(headers, names.signature)?.to_owned();

        Ok(Self {
            version,
            key_id,
            timestamp,
            nonce,
            method,
            target,
            headers: header_block,
            body,
            signature,
        })
    }

    fn auth_request(&self) -> RelayAuthRequest<'_> {
        RelayAuthRequest {
            signing: RelaySigningInput {
                version: self.version,
                key_id: &self.key_id,
                timestamp: self.timestamp,
                nonce: &self.nonce,
                method: &self.method,
                target: &self.target,
                headers: &self.headers,
                body: &self.body,
            },
            signature: &self.signature,
        }
    }

    fn into_forward_request(self) -> ForwardRequest {
        ForwardRequest {
            method: self.method,
            target: self.target,
            headers: self.headers,
            body: self.body,
        }
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, Rejection> {
    let name = HeaderName::from_static(name);
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
    if values.next().is_some() {
        return Err(reject(StatusCode::BAD_REQUEST, "relay_duplicate_control"));
    }
    value
        .to_str()
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))
}

fn decode_utf8_header(headers: &HeaderMap, name: &'static str) -> Result<String, Rejection> {
    let encoded = single_header(headers, name)?;
    let decoded = base64url_decode(encoded)
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
    String::from_utf8(decoded).map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))
}

fn decode_header_block(
    headers: &HeaderMap,
    block_name: &'static str,
) -> Result<Vec<[String; 2]>, Rejection> {
    let encoded = single_header(headers, block_name)?;
    let decoded = base64url_decode(encoded)
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
    if decoded.len() > MAX_CANONICAL_HEADERS_BYTES {
        return Err(reject(StatusCode::BAD_REQUEST, "relay_headers_too_large"));
    }
    let block = String::from_utf8(decoded)
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
    if !block.is_empty() && !block.ends_with('\n') {
        return Err(reject(StatusCode::BAD_REQUEST, "relay_protocol_error"));
    }
    if block.is_empty() {
        return Ok(Vec::new());
    }

    let mut parsed = Vec::new();
    for line in block.strip_suffix('\n').unwrap_or(&block).split('\n') {
        if line.is_empty() {
            return Err(reject(StatusCode::BAD_REQUEST, "relay_protocol_error"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
        // Both namespaces are refused, not just the one this request speaks. A
        // signed block naming `x-codex-relay-result` would otherwise reach an
        // upstream -- or, worse, be replayed onto a response path that an
        // un-redeployed ingress still reads as attribution. Any name a live
        // ingress can read is a name the relay must keep out of forwarded
        // traffic.
        if FORBIDDEN_HEADERS.contains(&name)
            || name.starts_with(CONTROL_PREFIX)
            || name.starts_with(LEGACY_CONTROL_PREFIX)
        {
            return Err(reject(StatusCode::BAD_REQUEST, "relay_forbidden_header"));
        }
        parsed.push([name.to_owned(), value.to_owned()]);
    }

    let canonical = canonicalize_headers(&parsed)
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "relay_protocol_error"))?;
    if canonical != block {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "relay_noncanonical_headers",
        ));
    }
    Ok(parsed)
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

impl IntoResponse for ForwardResponse {
    fn into_response(self) -> Response {
        let mut response = Response::new(Body::from_stream(self.body));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        // Marked `upstream` even for an upstream 4xx/5xx: the status belongs to
        // the upstream and the Worker must return it verbatim rather than
        // rewriting it into a relay error.
        stamp_control_headers(&mut response, RESULT_UPSTREAM, None);
        response
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": {
                "type": self.error_type,
                "message": "relay request rejected"
            }
        });
        let mut response = axum::Json(body).into_response();
        *response.status_mut() = self.status;
        stamp_control_headers(&mut response, RESULT_ERROR, Some(self.error_type));
        response
    }
}
