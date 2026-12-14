//! Login, sessions and roles.
//!
//! - Passwords: argon2id (PHC string in `users.password_hash`).
//! - Sessions: a random 256-bit token in an HttpOnly, SameSite=Strict cookie;
//!   the database keeps only its SHA-256. A session ends after
//!   [`IDLE_SECS`] without use or [`MAX_SECS`] after login.
//! - Lockout: [`MAX_FAILURES`] failed logins for one account (or
//!   [`MAX_IP_FAILURES`] from one address) within [`FAIL_WINDOW`] lock
//!   further attempts for [`LOCK_FOR`].
//! - Roles: viewer < analyst < admin. Handlers call [`need`].
//!
//! Agent endpoints (ingest, heartbeat) are not behind login; agents get
//! mTLS instead.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::Json;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use vigil_common::Timestamp;
use vigil_store::{AuditEntry, AuditRow, NewSession, NewUser, Role, Store, User, UserUpdate};

use crate::state::AppState;
use crate::view::{ApiError, ApiResult, unavailable};

pub const COOKIE: &str = "vigil_session";
pub const IDLE_SECS: u64 = 12 * 3600;
pub const MAX_SECS: u64 = 7 * 86400;
pub const MAX_FAILURES: u32 = 5;
pub const MAX_IP_FAILURES: u32 = 20;
pub const FAIL_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const LOCK_FOR: Duration = Duration::from_secs(5 * 60);
pub const MIN_PASSWORD_LEN: usize = 10;
/// Last-seen is written at most this often per session.
const TOUCH_EVERY_SECS: i64 = 60;

/// The logged-in account, put on the request by [`require_auth`].
#[derive(Clone)]
pub struct CurrentUser {
    pub user: User,
    token_hash: Vec<u8>,
}

/// 403 unless the user has at least `role`.
pub fn need(user: &User, role: Role) -> Result<(), ApiError> {
    if user.role >= role { Ok(()) } else { Err((StatusCode::FORBIDDEN, "권한이 없습니다".into())) }
}

// ---------- hashing ----------

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random source");
    b
}

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()).map_err(|e| anyhow::anyhow!("salt: {e}"))?;
    Ok(Argon2::default().hash_password(pw.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("argon2: {e}"))?.to_string())
}

fn verify_password(pw: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// Hashing takes tens of milliseconds of CPU: keep it off the async workers.
async fn hash_blocking(pw: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || hash_password(&pw))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn verify_blocking(pw: String, phc: String) -> bool {
    tokio::task::spawn_blocking(move || verify_password(&pw, &phc)).await.unwrap_or(false)
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

// ---------- lockout ----------

#[derive(Default, Clone)]
pub struct Lockout(Arc<Mutex<HashMap<String, Failures>>>);

struct Failures {
    count: u32,
    since: Instant,
    locked_until: Option<Instant>,
}

impl Lockout {
    /// Remaining lock time for any of `keys`.
    fn locked(&self, keys: &[String]) -> Option<Duration> {
        let map = self.0.lock().unwrap();
        let now = Instant::now();
        keys.iter().filter_map(|k| map.get(k)?.locked_until).filter(|t| *t > now).map(|t| t - now).max()
    }

    fn fail(&self, key: String, limit: u32) {
        let mut map = self.0.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, f| now.duration_since(f.since) < FAIL_WINDOW || f.locked_until.is_some_and(|t| t > now));
        let f = map.entry(key).or_insert(Failures { count: 0, since: now, locked_until: None });
        if now.duration_since(f.since) >= FAIL_WINDOW {
            *f = Failures { count: 0, since: now, locked_until: None };
        }
        f.count += 1;
        if f.count >= limit {
            f.locked_until = Some(now + LOCK_FOR);
        }
    }

    fn clear(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

// ---------- cookies ----------

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(&format!("{COOKIE}=")).map(str::to_owned))
}

/// `VIGIL_COOKIE_SECURE=1` adds `Secure` (needs HTTPS). Off in plain-HTTP dev.
fn secure_flag() -> &'static str {
    if std::env::var("VIGIL_COOKIE_SECURE").is_ok_and(|v| v == "1") { "; Secure" } else { "" }
}

fn set_cookie(token: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{}", secure_flag()))
        .expect("cookie is ASCII")
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "로그인이 필요합니다").into_response()
}

// ---------- middleware ----------

/// Rejects requests without a live session with 401 and attaches
/// [`CurrentUser`] otherwise.
pub async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(token) = cookie_token(req.headers()) else { return unauthorized() };
    let hash = token_hash(&token);
    let (user, last_seen) = match state.store.session_user(&hash).await {
        Ok(Some(found)) => found,
        Ok(None) => return unauthorized(),
        Err(e) => return unavailable(e).into_response(),
    };
    let idle = Timestamp::now().duration_since(last_seen).as_secs();
    if idle > IDLE_SECS as i64 {
        let _ = state.store.delete_session(&hash).await;
        return unauthorized();
    }
    if idle > TOUCH_EVERY_SECS {
        let _ = state.store.touch_session(&hash).await;
    }
    req.extensions_mut().insert(CurrentUser { user, token_hash: hash });
    next.run(req).await
}

// ---------- handlers ----------

#[derive(Deserialize)]
pub struct LoginRequest {
    login: String,
    password: String,
}

#[derive(Serialize)]
pub struct Me {
    user: User,
    idle_timeout_secs: u64,
}

fn client(addr: SocketAddr, headers: &HeaderMap) -> (String, String) {
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(200).collect();
    (addr.ip().to_string(), ua)
}

async fn audit(store: &Store, login: &str, user_id: Option<i64>, actor: &str, kind: &str, ip: &str, detail: &str) {
    let e = AuditEntry { login, user_id, actor, kind, ip, detail };
    if let Err(err) = store.audit(&e).await {
        warn!(error = %err, kind, "auth audit write failed");
    }
}

pub fn normalize_login(s: &str) -> String {
    s.trim().to_lowercase()
}

/// `POST /api/v1/auth/login`
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let (ip, ua) = client(addr, &headers);
    let login = normalize_login(&req.login);
    let keys = [format!("login:{login}"), format!("ip:{ip}")];
    if let Some(wait) = state.lockout.locked(&keys) {
        audit(&state.store, &login, None, &login, "login_locked", &ip, "").await;
        let mins = wait.as_secs().div_ceil(60);
        return (StatusCode::TOO_MANY_REQUESTS, format!("로그인 실패가 많습니다. {mins}분 뒤에 다시 시도하세요")).into_response();
    }

    let found = match state.store.user_for_login(&login).await {
        Ok(f) => f,
        Err(e) => return unavailable(e).into_response(),
    };
    // Verify even for unknown logins so timing does not reveal which exist.
    let phc = found.as_ref().map(|(_, h)| h.clone()).unwrap_or_else(|| DUMMY_HASH.clone());
    let ok = verify_blocking(req.password, phc).await;
    let user = match found {
        Some((u, _)) if ok && u.active => u,
        found => {
            state.lockout.fail(keys[0].clone(), MAX_FAILURES);
            state.lockout.fail(keys[1].clone(), MAX_IP_FAILURES);
            let why = match &found {
                None => "unknown login",
                Some((u, _)) if !u.active => "inactive account",
                _ => "wrong password",
            };
            audit(&state.store, &login, found.as_ref().map(|(u, _)| u.id), &login, "login_failed", &ip, why).await;
            return (StatusCode::UNAUTHORIZED, "아이디 또는 비밀번호가 맞지 않습니다").into_response();
        }
    };
    state.lockout.clear(&keys[0]);

    let token = URL_SAFE_NO_PAD.encode(random::<32>());
    let hash = token_hash(&token);
    let expires_at = Timestamp::now() + Duration::from_secs(MAX_SECS);
    let s = NewSession { token_hash: &hash, user_id: user.id, expires_at, ip: &ip, user_agent: &ua };
    if let Err(e) = state.store.create_session(&s).await {
        return unavailable(e).into_response();
    }
    let _ = state.store.mark_login(user.id).await;
    audit(&state.store, &login, Some(user.id), &login, "login_ok", &ip, &ua).await;
    info!(login = %user.login, %ip, "login");

    let mut resp = Json(Me { user, idle_timeout_secs: IDLE_SECS }).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, set_cookie(&token, MAX_SECS));
    resp
}

/// Hash of a random password, used to spend the same time on unknown logins.
static DUMMY_HASH: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hash_password(&URL_SAFE_NO_PAD.encode(random::<16>())).expect("argon2"));

/// `POST /api/v1/auth/logout`
pub async fn logout(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(me): Extension<CurrentUser>,
) -> Response {
    let _ = state.store.delete_session(&me.token_hash).await;
    audit(&state.store, &me.user.login, Some(me.user.id), &me.user.login, "logout", &addr.ip().to_string(), "").await;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(header::SET_COOKIE, set_cookie("", 0));
    resp
}

/// `GET /api/v1/auth/me`
pub async fn me(Extension(me): Extension<CurrentUser>) -> Json<Me> {
    Json(Me { user: me.user, idle_timeout_secs: IDLE_SECS })
}

#[derive(Deserialize)]
pub struct PasswordChange {
    current: String,
    new: String,
}

fn check_password(pw: &str) -> Result<(), ApiError> {
    if pw.chars().count() < MIN_PASSWORD_LEN {
        return Err((StatusCode::BAD_REQUEST, format!("비밀번호는 {MIN_PASSWORD_LEN}자 이상이어야 합니다")));
    }
    Ok(())
}

/// `POST /api/v1/auth/password`: change your own password. Other sessions
/// of the account are logged out.
pub async fn change_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(me): Extension<CurrentUser>,
    Json(req): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    check_password(&req.new)?;
    let phc = state.store.password_hash(me.user.id).await.map_err(unavailable)?.unwrap_or_default();
    if !verify_blocking(req.current, phc).await {
        return Err((StatusCode::BAD_REQUEST, "현재 비밀번호가 맞지 않습니다".into()));
    }
    let hash = hash_blocking(req.new).await?;
    let upd = UserUpdate { password_hash: Some(&hash), ..Default::default() };
    state.store.update_user(me.user.id, &upd).await.map_err(unavailable)?;
    state.store.delete_user_sessions(me.user.id, Some(&me.token_hash)).await.map_err(unavailable)?;
    let ip = addr.ip().to_string();
    audit(&state.store, &me.user.login, Some(me.user.id), &me.user.login, "password_changed", &ip, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/users`: everyone logged in may list accounts (to pick an owner).
pub async fn list_users(State(state): State<AppState>) -> ApiResult<Vec<User>> {
    Ok(Json(state.store.users().await.map_err(unavailable)?))
}

#[derive(Deserialize)]
pub struct CreateUser {
    login: String,
    display_name: Option<String>,
    role: Role,
    password: String,
}

fn check_login(login: &str) -> Result<(), ApiError> {
    let ok = (2..=32).contains(&login.len())
        && login.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
    if ok { Ok(()) } else { Err((StatusCode::BAD_REQUEST, "아이디는 영문 소문자·숫자·._- 2~32자입니다".into())) }
}

/// `POST /api/v1/users` (admin)
pub async fn create_user(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(me): Extension<CurrentUser>,
    Json(req): Json<CreateUser>,
) -> ApiResult<User> {
    need(&me.user, Role::Admin)?;
    let login = normalize_login(&req.login);
    check_login(&login)?;
    check_password(&req.password)?;
    let display = req.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&login).to_owned();
    let hash = hash_blocking(req.password).await?;
    let user = state
        .store
        .create_user(&NewUser { login: &login, display_name: &display, password_hash: &hash, role: req.role })
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::CONFLICT, format!("`{login}`은(는) 이미 있는 아이디입니다")))?;
    let ip = addr.ip().to_string();
    audit(&state.store, &login, Some(user.id), &me.user.login, "user_created", &ip, user.role.as_str()).await;
    Ok(Json(user))
}

#[derive(Deserialize)]
pub struct PatchUser {
    display_name: Option<String>,
    role: Option<Role>,
    active: Option<bool>,
    /// Admin reset: sets a new password and logs the account out.
    password: Option<String>,
}

/// `PATCH /api/v1/users/{id}` (admin). An admin cannot demote or deactivate
/// themselves, so the last admin cannot lock everyone out by accident.
pub async fn patch_user(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(req): Json<PatchUser>,
) -> ApiResult<User> {
    need(&me.user, Role::Admin)?;
    let target = state.store.user(id).await.map_err(unavailable)?.ok_or((StatusCode::NOT_FOUND, "없는 계정입니다".into()))?;
    if id == me.user.id && (req.role.is_some_and(|r| r != Role::Admin) || req.active == Some(false)) {
        return Err((StatusCode::BAD_REQUEST, "자기 계정의 관리자 권한이나 활성 상태는 바꿀 수 없습니다".into()));
    }
    let hash = match req.password {
        Some(pw) => {
            check_password(&pw)?;
            Some(hash_blocking(pw).await?)
        }
        None => None,
    };
    let display = req.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let upd = UserUpdate { display_name: display, role: req.role, active: req.active, password_hash: hash.as_deref() };
    let user = state.store.update_user(id, &upd).await.map_err(unavailable)?.ok_or((StatusCode::NOT_FOUND, "없는 계정입니다".into()))?;

    let mut changes = Vec::new();
    if req.role.is_some_and(|r| r != target.role) {
        changes.push(format!("role {} -> {}", target.role.as_str(), user.role.as_str()));
    }
    if req.active.is_some_and(|a| a != target.active) {
        changes.push(if user.active { "activated".into() } else { "deactivated".into() });
    }
    if display.is_some_and(|d| d != target.display_name) {
        changes.push("display name".into());
    }
    if hash.is_some() || req.active == Some(false) {
        state.store.delete_user_sessions(id, None).await.map_err(unavailable)?;
    }
    let ip = addr.ip().to_string();
    if hash.is_some() {
        audit(&state.store, &user.login, Some(id), &me.user.login, "password_reset", &ip, "").await;
    }
    if !changes.is_empty() {
        audit(&state.store, &user.login, Some(id), &me.user.login, "user_updated", &ip, &changes.join(", ")).await;
    }
    Ok(Json(user))
}

/// `GET /api/v1/auth/audit` (admin): newest 200 auth events.
pub async fn audit_log(State(state): State<AppState>, Extension(me): Extension<CurrentUser>) -> ApiResult<Vec<AuditRow>> {
    need(&me.user, Role::Admin)?;
    Ok(Json(state.store.audit_log(200).await.map_err(unavailable)?))
}

/// First start: with no accounts, creates an admin from `VIGIL_ADMIN_USER`
/// (default `admin`) and `VIGIL_ADMIN_PASSWORD`. Does nothing once any
/// account exists, so the variables can stay in `.env`.
pub async fn bootstrap(store: &Store) -> anyhow::Result<()> {
    if store.user_count().await? > 0 {
        return Ok(());
    }
    let Ok(pw) = std::env::var("VIGIL_ADMIN_PASSWORD") else {
        warn!("no accounts yet: set VIGIL_ADMIN_PASSWORD (and optionally VIGIL_ADMIN_USER) to create the first admin");
        return Ok(());
    };
    if pw.chars().count() < MIN_PASSWORD_LEN {
        anyhow::bail!("VIGIL_ADMIN_PASSWORD must be at least {MIN_PASSWORD_LEN} characters");
    }
    let login = normalize_login(&std::env::var("VIGIL_ADMIN_USER").unwrap_or_else(|_| "admin".into()));
    check_login(&login).map_err(|(_, m)| anyhow::anyhow!("VIGIL_ADMIN_USER: {m}"))?;
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await??;
    store.create_user(&NewUser { login: &login, display_name: &login, password_hash: &hash, role: Role::Admin }).await?;
    audit(store, &login, None, "system", "bootstrap", "-", "first admin from VIGIL_ADMIN_PASSWORD").await;
    info!(%login, "created first admin account");
    Ok(())
}

/// Deletes expired sessions once an hour.
pub fn spawn_session_pruner(store: Store) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match store.prune_sessions(IDLE_SECS).await {
                Ok(n) if n > 0 => info!(n, "pruned expired sessions"),
                Ok(_) => {}
                Err(e) => warn!(error = %e, "session prune failed"),
            }
        }
    });
}
