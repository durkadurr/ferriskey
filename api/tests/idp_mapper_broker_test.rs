use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Form, Json, Router,
    extract::State,
    routing::{get, post},
};
use axum_test::{TestResponse, TestServer};
use chrono::{Duration, Utc};
use ferriskey_api::{
    application::http::server::{app_state::AppState, http_server::router},
    args::Args,
};
use ferriskey_core::{
    application::create_service_with_secrets,
    domain::common::{
        DatabaseConfig, FerriskeyConfig, PasswordHashingCost, entities::StartupConfig,
        ports::CoreService,
    },
};
use ferriskey_security::jwt::algorithm::SigningAlgorithm;
use ferriskey_security::jwt::entities::JwtKeyPair;
use serde_json::{Value, json};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

const CALLBACK: &str = "http://localhost/callback";
const KID: &str = "fake-idp-key";
const IDP_CLIENT_ID: &str = "fake-idp-client";

struct FakeIdp {
    issuer: String,
    encoding: jsonwebtoken::EncodingKey,
    jwks: Value,
    tokens: Mutex<HashMap<String, String>>,
    userinfo: Mutex<HashMap<String, Value>>,
}

impl FakeIdp {
    fn sign(&self, claims: &Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(KID.to_string());
        jsonwebtoken::encode(&header, claims, &self.encoding).expect("sign id_token")
    }

    fn offer(&self, subject: &str, extra: Value, userinfo_extra: Value) -> String {
        let mut claims = json!({
            "sub": subject,
            "iss": self.issuer,
            "aud": IDP_CLIENT_ID,
            "exp": (Utc::now() + Duration::minutes(5)).timestamp(),
            "iat": Utc::now().timestamp(),
        });
        for (name, value) in extra.as_object().expect("claims object") {
            claims[name] = value.clone();
        }
        let code = format!("code-{}", Uuid::new_v4().simple());
        let mut userinfo = json!({"sub": subject});
        for (name, value) in userinfo_extra.as_object().expect("userinfo object") {
            userinfo[name] = value.clone();
        }
        self.userinfo
            .lock()
            .expect("userinfo table")
            .insert(code.clone(), userinfo);
        self.tokens
            .lock()
            .expect("token table")
            .insert(code.clone(), self.sign(&claims));
        code
    }
}

async fn token_endpoint(
    State(idp): State<Arc<FakeIdp>>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let code = form
        .get("code")
        .ok_or(axum::http::StatusCode::BAD_REQUEST)?;
    let id_token = idp
        .tokens
        .lock()
        .expect("token table")
        .get(code)
        .cloned()
        .ok_or(axum::http::StatusCode::BAD_REQUEST)?;
    Ok(Json(json!({
        "access_token": code,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    })))
}

async fn userinfo_endpoint(
    State(idp): State<Arc<FakeIdp>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    idp.userinfo
        .lock()
        .expect("userinfo table")
        .get(token)
        .cloned()
        .map(Json)
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)
}

async fn jwks_endpoint(State(idp): State<Arc<FakeIdp>>) -> Json<Value> {
    Json(idp.jwks.clone())
}

struct Harness {
    router: Router,
    pool: PgPool,
    realm: String,
    realm_id: Uuid,
    idp: Arc<FakeIdp>,
    base: String,
}

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static HARNESS: OnceLock<Harness> = OnceLock::new();

fn rt() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build shared runtime")
    })
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn harness() -> &'static Harness {
    HARNESS.get_or_init(|| rt().block_on(boot()))
}

async fn boot() -> Harness {
    let (private_pem, public_pem) =
        JwtKeyPair::generate(SigningAlgorithm::Rs256).expect("generate rsa key");
    let key_pair = JwtKeyPair::from_pem(
        SigningAlgorithm::Rs256,
        &private_pem,
        &public_pem,
        None,
        Uuid::nil(),
        Uuid::nil(),
    )
    .expect("idp key pair");
    let public = serde_json::to_value(key_pair.to_jwk_key().expect("idp jwk"))
        .expect("serialize the idp jwk");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake idp");
    let address = listener.local_addr().expect("fake idp address");
    let base = format!("http://{address}");
    let idp = Arc::new(FakeIdp {
        issuer: base.clone(),
        encoding: jsonwebtoken::EncodingKey::from_rsa_pem(private_pem.as_bytes())
            .expect("encoding key"),
        jwks: json!({"keys": [{
            "kty": "RSA", "use": "sig", "kid": KID, "alg": "RS256",
            "n": public["n"], "e": public["e"],
        }]}),
        tokens: Mutex::new(HashMap::new()),
        userinfo: Mutex::new(HashMap::new()),
    });
    let idp_router = Router::new()
        .route("/token", post(token_endpoint))
        .route("/jwks", get(jwks_endpoint))
        .route("/userinfo", get(userinfo_endpoint))
        .with_state(Arc::clone(&idp));
    tokio::spawn(async move {
        let _ = axum::serve(listener, idp_router).await;
    });

    let host = env_or("DATABASE_HOST", "localhost");
    let port: u16 = env_or("DATABASE_PORT", "5432").parse().expect("port");
    let name = env_or("DATABASE_NAME", "ferriskey");
    let user = env_or("DATABASE_USER", "ferriskey");
    let password = env_or("DATABASE_PASSWORD", "ferriskey");
    let schema = format!("idpmap_{}", Uuid::new_v4().simple());
    let url = format!("postgres://{user}:{password}@{host}:{port}/{name}");

    PgPool::connect(&url)
        .await
        .expect("connect admin pool")
        .execute(sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE SCHEMA IF NOT EXISTS \"{schema}\""
        ))))
        .await
        .expect("create schema");
    let pool = PgPool::connect(&format!(
        "{url}?options=-c search_path={}",
        urlencoding::encode(&schema)
    ))
    .await
    .expect("connect schema pool");
    sqlx::migrate!("../core/migrations")
        .run(&pool)
        .await
        .expect("run migrations");

    let service = create_service_with_secrets(
        FerriskeyConfig {
            webhook_allow_private_endpoints: true,
            client_metadata_allow_private_endpoints: false,
            revocation_allow_private_endpoints: false,
            config_cache_ttl_seconds: 0,
            password_hashing: PasswordHashingCost::default(),
            refresh_token_format: Default::default(),
            refresh_token_commit: Default::default(),
            webapp_url: "http://localhost:5555".to_string(),
            database: DatabaseConfig {
                host,
                port,
                username: user,
                password,
                name,
                schema,
                max_connections: 50,
                min_connections: 2,
                statement_timeout: None,
            },
        },
        "",
    )
    .await
    .expect("create service");

    let realm = format!("idpmap-{}", Uuid::new_v4().simple());
    service
        .initialize_application(StartupConfig {
            webapp_url: "http://localhost:5555".to_string(),
            master_realm_name: realm.clone(),
            admin_username: "admin".to_string(),
            admin_password: "admin".to_string(),
            admin_email: "admin@test.local".to_string(),
            default_client_id: "ferriskey-admin".to_string(),
        })
        .await
        .expect("initialize application");

    let (realm_id,): (Uuid,) = sqlx::query_as("SELECT id FROM realms WHERE name = $1")
        .bind(&realm)
        .fetch_one(&pool)
        .await
        .expect("realm id");

    let state = AppState::new(Arc::new(Args::default()), service);
    Harness {
        router: router(state).expect("build router"),
        pool,
        realm,
        realm_id,
        idp,
        base,
    }
}

impl Harness {
    fn server(&self) -> TestServer {
        TestServer::new(self.router.clone()).expect("create test server")
    }

    fn path(&self, suffix: &str) -> String {
        format!("/realms/{}{suffix}", self.realm)
    }

    async fn admin_token(&self, server: &TestServer) -> String {
        let response = server
            .post(&self.path("/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "admin"),
                ("password", "admin"),
                ("scope", "openid"),
            ])
            .await;
        response.json::<Value>()["access_token"]
            .as_str()
            .expect("admin access_token")
            .to_string()
    }

    async fn provider(&self, server: &TestServer) -> (String, Uuid) {
        let token = self.admin_token(server).await;
        let alias = format!("idp-{}", Uuid::new_v4().simple());
        let response = server
            .post(&self.path("/identity-providers"))
            .authorization_bearer(&token)
            .json(&json!({
                "alias": alias,
                "provider_id": "oidc",
                "enabled": true,
                "display_name": "Fake upstream",
                "store_token": false,
                "add_read_token_role_on_create": false,
                "trust_email": false,
                "link_only": false,
                "config": {
                    "client_id": IDP_CLIENT_ID,
                    "client_secret": "fake-idp-secret",
                    "authorization_url": format!("{}/authorize", self.base),
                    "token_url": format!("{}/token", self.base),
                    "jwks_url": format!("{}/jwks", self.base),
                    "userinfo_url": format!("{}/userinfo", self.base),
                    "issuer": self.base,
                    "scopes": ["openid"],
                    "use_pkce": false,
                },
            }))
            .await;
        assert_eq!(
            response.status_code(),
            201,
            "create identity provider: {}",
            response.text()
        );
        let (id,): (Uuid,) =
            sqlx::query_as("SELECT id FROM identity_providers WHERE realm_id = $1 AND alias = $2")
                .bind(self.realm_id)
                .bind(&alias)
                .fetch_one(&self.pool)
                .await
                .expect("provider id");
        (alias, id)
    }

    async fn public_client(&self) -> String {
        let id = Uuid::new_v4();
        let client_id = format!("public-{}", Uuid::new_v4().simple());
        let now = Utc::now().naive_utc();
        sqlx::query(
            r#"INSERT INTO clients
               (id, realm_id, name, client_id, secret, enabled, protocol, public_client,
                service_account_enabled, direct_access_grants_enabled, client_type,
                require_pkce, created_at, updated_at)
               VALUES ($1,$2,$3,$3,NULL,true,'openid-connect',true,false,false,'public',false,$4,$4)"#,
        )
        .bind(id)
        .bind(self.realm_id)
        .bind(&client_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .expect("insert client");
        sqlx::query(
            "INSERT INTO redirect_uris (id, client_id, value, enabled) VALUES ($1,$2,$3,true)",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(CALLBACK)
        .execute(&self.pool)
        .await
        .expect("insert redirect uri");
        client_id
    }

    async fn role(&self) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO roles (id, name, realm_id) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(format!("role-{}", id.simple()))
            .bind(self.realm_id)
            .execute(&self.pool)
            .await
            .expect("insert role");
        id
    }

    async fn mapper(
        &self,
        provider_id: Uuid,
        name: &str,
        mapper_type: &str,
        sync_mode: &str,
        config: Value,
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO identity_provider_mappers \
             (id, identity_provider_id, realm_id, name, mapper_type, sync_mode, config) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(provider_id)
        .bind(self.realm_id)
        .bind(name)
        .bind(mapper_type)
        .bind(sync_mode)
        .bind(config)
        .execute(&self.pool)
        .await
        .expect("insert mapper");
        id
    }

    async fn login(
        &self,
        server: &TestServer,
        alias: &str,
        client_id: &str,
        subject: &str,
        claims: Value,
    ) -> TestResponse {
        self.login_with_userinfo(server, alias, client_id, subject, claims, json!({}))
            .await
    }

    async fn login_with_userinfo(
        &self,
        server: &TestServer,
        alias: &str,
        client_id: &str,
        subject: &str,
        claims: Value,
        userinfo: Value,
    ) -> TestResponse {
        let callback = self
            .attempt_login(server, alias, client_id, subject, claims, userinfo)
            .await;
        assert_eq!(
            callback.status_code(),
            302,
            "broker callback: {}",
            callback.text()
        );
        assert!(
            callback
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .is_some_and(
                    |location| location.starts_with(CALLBACK) && location.contains("code=")
                ),
            "the login did not end with an authorization code"
        );
        callback
    }

    async fn attempt_login(
        &self,
        server: &TestServer,
        alias: &str,
        client_id: &str,
        subject: &str,
        claims: Value,
        userinfo: Value,
    ) -> TestResponse {
        let started = server
            .get(&self.path(&format!("/broker/{alias}/login")))
            .add_query_param("client_id", client_id)
            .add_query_param("redirect_uri", CALLBACK)
            .add_query_param("state", "app-state")
            .await;
        assert_eq!(
            started.status_code(),
            302,
            "broker login: {}",
            started.text()
        );
        let location = started
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .expect("Location header")
            .to_string();
        let broker_state = location
            .split_once('?')
            .map(|(_, query)| query)
            .and_then(|query| {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("state="))
            })
            .map(|state| {
                urlencoding::decode(state)
                    .expect("state is utf-8")
                    .into_owned()
            })
            .expect("broker state in Location");

        let code = self.idp.offer(subject, claims, userinfo);
        server
            .get(&self.path(&format!("/broker/{alias}/endpoint")))
            .add_query_param("code", &code)
            .add_query_param("state", &broker_state)
            .add_cookie(started.cookie("FERRISKEY_BROKER"))
            .await
    }

    async fn set_hosted_domain(&self, server: &TestServer, alias: &str, domain: Value) {
        let token = self.admin_token(server).await;
        let response = server
            .put(&self.path(&format!("/identity-providers/{alias}")))
            .authorization_bearer(&token)
            .json(&json!({ "hosted_domain": domain }))
            .await;
        assert!(
            response.status_code().is_success(),
            "set hosted domain: {}",
            response.text()
        );
    }

    async fn users_with_email(&self, email: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE realm_id = $1 AND email = $2")
            .bind(self.realm_id)
            .bind(email)
            .fetch_one(&self.pool)
            .await
            .expect("count users")
    }

    async fn user_of(&self, provider_id: Uuid, subject: &str) -> Uuid {
        sqlx::query_scalar(
            "SELECT user_id FROM identity_provider_links \
             WHERE identity_provider_id = $1 AND identity_provider_user_id = $2",
        )
        .bind(provider_id)
        .bind(subject)
        .fetch_one(&self.pool)
        .await
        .expect("linked user")
    }

    async fn holds_role(&self, user_id: Uuid, role_id: Uuid) -> bool {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_role WHERE user_id = $1 AND role_id = $2",
        )
        .bind(user_id)
        .bind(role_id)
        .fetch_one(&self.pool)
        .await
        .expect("count roles");
        count > 0
    }

    async fn attribute(&self, user_id: Uuid, key: &str) -> Option<String> {
        sqlx::query_scalar("SELECT value FROM user_attributes WHERE user_id = $1 AND key = $2")
            .bind(user_id)
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .expect("read attribute")
    }

    async fn events(&self, provider_id: Uuid, event_type: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_events WHERE realm_id = $1 AND event_type = $2 \
             AND details->>'identity_provider_id' = $3",
        )
        .bind(self.realm_id)
        .bind(event_type)
        .bind(provider_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("count events")
    }
}

fn admin_role_config(role_id: Uuid) -> Value {
    json!({
        "conditions": [{"claim": "groups", "match": "contains", "value": "data-admins"}],
        "role_id": role_id,
    })
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_first_brokered_login_grants_the_role_of_a_matching_claim() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        let role = h.role().await;
        h.mapper(
            provider_id,
            "admins",
            "claim-to-role",
            "import",
            admin_role_config(role),
        )
        .await;

        h.login(
            &server,
            &alias,
            &client,
            "sub-1",
            json!({"groups": ["a", "data-admins"]}),
        )
        .await;

        let user = h.user_of(provider_id, "sub-1").await;
        assert!(h.holds_role(user, role).await);
        assert_eq!(
            h.events(provider_id, "identity_provider_mapper_applied")
                .await,
            1
        );
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn an_import_mapper_does_not_run_again_on_a_returning_login() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        let role = h.role().await;
        h.mapper(
            provider_id,
            "admins",
            "claim-to-role",
            "import",
            admin_role_config(role),
        )
        .await;

        h.login(&server, &alias, &client, "sub-2", json!({"groups": ["a"]}))
            .await;
        h.login(
            &server,
            &alias,
            &client,
            "sub-2",
            json!({"groups": ["data-admins"]}),
        )
        .await;

        let user = h.user_of(provider_id, "sub-2").await;
        assert!(!h.holds_role(user, role).await);
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_force_mapper_revokes_its_own_grant_when_the_claim_goes_away() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        let role = h.role().await;
        h.mapper(
            provider_id,
            "admins",
            "claim-to-role",
            "force",
            admin_role_config(role),
        )
        .await;

        h.login(
            &server,
            &alias,
            &client,
            "sub-3",
            json!({"groups": ["data-admins"]}),
        )
        .await;
        let user = h.user_of(provider_id, "sub-3").await;
        assert!(h.holds_role(user, role).await);

        h.login(&server, &alias, &client, "sub-3", json!({"groups": ["a"]}))
            .await;

        assert!(!h.holds_role(user, role).await);
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_claim_to_attribute_mapper_writes_the_user_attribute() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        h.mapper(
            provider_id,
            "department",
            "claim-to-attribute",
            "import",
            json!({"claim": "department", "attribute": "department"}),
        )
        .await;

        h.login(
            &server,
            &alias,
            &client,
            "sub-4",
            json!({"department": "finance"}),
        )
        .await;

        let user = h.user_of(provider_id, "sub-4").await;
        assert_eq!(
            h.attribute(user, "department").await.as_deref(),
            Some("finance")
        );
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_mapper_whose_role_was_deleted_does_not_block_the_login() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        let missing_role = Uuid::new_v4();
        h.mapper(
            provider_id,
            "admins",
            "claim-to-role",
            "import",
            admin_role_config(missing_role),
        )
        .await;

        h.login(
            &server,
            &alias,
            &client,
            "sub-5",
            json!({"groups": ["data-admins"]}),
        )
        .await;

        let user = h.user_of(provider_id, "sub-5").await;
        assert!(!h.holds_role(user, missing_role).await);
        assert_eq!(
            h.events(provider_id, "identity_provider_mapper_failed")
                .await,
            1
        );
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_claim_present_only_in_userinfo_drives_a_claim_to_role_mapper() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, provider_id) = h.provider(&server).await;
        let client = h.public_client().await;
        let role = h.role().await;
        h.mapper(
            provider_id,
            "admins",
            "claim-to-role",
            "import",
            admin_role_config(role),
        )
        .await;

        h.login_with_userinfo(
            &server,
            &alias,
            &client,
            "sub-6",
            json!({"email": "u6@example.com", "email_verified": true}),
            json!({"groups": ["a", "data-admins"]}),
        )
        .await;

        let user = h.user_of(provider_id, "sub-6").await;
        assert!(h.holds_role(user, role).await);
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn an_account_outside_the_hosted_domain_is_refused_and_leaves_no_user() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, _) = h.provider(&server).await;
        let client = h.public_client().await;
        h.set_hosted_domain(&server, &alias, json!("Example.com"))
            .await;

        for (subject, hd) in [
            ("hd-other", json!({"hd": "other.com"})),
            ("hd-missing", json!({})),
        ] {
            let email = format!("{subject}@example.com");
            let mut claims = hd;
            claims["email"] = json!(email);
            claims["email_verified"] = json!(true);

            let refused = h
                .attempt_login(&server, &alias, &client, subject, claims, json!({}))
                .await;

            assert_eq!(refused.status_code(), 403, "{subject}: {}", refused.text());
            assert!(refused.maybe_header("set-cookie").is_none());
            assert_eq!(h.users_with_email(&email).await, 0);
        }

        h.login(
            &server,
            &alias,
            &client,
            "hd-member",
            json!({"hd": "example.com"}),
        )
        .await;
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn an_already_linked_account_is_refused_once_a_hosted_domain_is_set() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let (alias, _) = h.provider(&server).await;
        let client = h.public_client().await;
        h.login(&server, &alias, &client, "hd-linked", json!({}))
            .await;

        h.set_hosted_domain(&server, &alias, json!("example.com"))
            .await;
        let refused = h
            .attempt_login(&server, &alias, &client, "hd-linked", json!({}), json!({}))
            .await;
        assert_eq!(refused.status_code(), 403, "{}", refused.text());

        h.set_hosted_domain(&server, &alias, Value::Null).await;
        h.login(&server, &alias, &client, "hd-linked", json!({}))
            .await;
    });
}

struct Federated {
    alias: String,
    provider_id: Uuid,
    user_id: Uuid,
    token: String,
}

impl Harness {
    /// Signs `subject` in to the console through a new provider.
    async fn federated_user(&self, server: &TestServer, subject: &str) -> Federated {
        const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        let (alias, provider_id) = self.provider(server).await;
        let redirect_uri = format!(
            "http://localhost:5555/realms/{}/authentication/callback",
            self.realm
        );
        let started = server
            .get(&self.path(&format!("/broker/{alias}/login")))
            .add_query_param("client_id", "ferriskey-admin")
            .add_query_param("redirect_uri", &redirect_uri)
            .add_query_param("scope", "openid")
            .add_query_param("code_challenge", CHALLENGE)
            .add_query_param("code_challenge_method", "S256")
            .await;
        assert_eq!(started.status_code(), 302, "{}", started.text());
        let state = query_of(&location_of(&started), "state");
        let code = self.idp.offer(subject, json!({}), json!({}));
        let callback = self.callback(server, &alias, &started, &code, &state).await;
        let exchanged = server
            .post(&self.path("/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", "ferriskey-admin"),
                ("code", &query_of(&location_of(&callback), "code")),
                ("redirect_uri", &redirect_uri),
                ("code_verifier", VERIFIER),
            ])
            .await;
        assert_eq!(exchanged.status_code(), 200, "{}", exchanged.text());

        Federated {
            user_id: self.user_of(provider_id, subject).await,
            token: exchanged.json::<Value>()["access_token"]
                .as_str()
                .expect("access_token")
                .to_string(),
            alias,
            provider_id,
        }
    }

    async fn callback(
        &self,
        server: &TestServer,
        alias: &str,
        started: &TestResponse,
        code: &str,
        state: &str,
    ) -> TestResponse {
        server
            .get(&self.path(&format!("/broker/{alias}/endpoint")))
            .add_query_param("code", code)
            .add_query_param("state", state)
            .add_cookie(started.cookie("FERRISKEY_BROKER"))
            .await
    }

    async fn start_reauthentication(&self, server: &TestServer, user: &Federated) -> TestResponse {
        server
            .post(&self.path(&format!("/broker/{}/reauthenticate", user.alias)))
            .authorization_bearer(&user.token)
            .await
    }

    /// Runs a re-authentication in which the provider signs in `subject` with
    /// `claims`, and returns the fragment the console is sent back with.
    async fn reauthenticate(
        &self,
        server: &TestServer,
        user: &Federated,
        subject: &str,
        mut claims: Value,
    ) -> String {
        let started = self.start_reauthentication(server, user).await;
        assert_eq!(started.status_code(), 200, "{}", started.text());
        let url = authorization_url_of(&started);
        claims["nonce"] = json!(query_of(&url, "nonce"));
        let code = self.idp.offer(subject, claims, json!({}));
        let returned = self
            .callback(
                server,
                &user.alias,
                &started,
                &code,
                &query_of(&url, "state"),
            )
            .await;
        assert_eq!(returned.status_code(), 302, "{}", returned.text());
        assert!(
            returned.maybe_cookie("FERRISKEY_SSO").is_none(),
            "a re-authentication must not open a login"
        );

        let location = location_of(&returned);
        let (page, fragment) = location.split_once('#').expect("fragment");
        assert_eq!(
            page,
            format!(
                "http://localhost:5555/realms/{}/account/security",
                self.realm
            )
        );
        fragment.to_string()
    }

    async fn start_otp(&self, server: &TestServer, token: &str, elevation: &str) -> TestResponse {
        server
            .post(&self.path("/users/me/mfa/otp"))
            .authorization_bearer(token)
            .json(&json!({ "elevation_id": elevation }))
            .await
    }

    async fn elevations(&self, user_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM account_elevations WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .expect("count elevations")
    }

    async fn reauthentication_providers(&self, server: &TestServer, token: &str) -> Value {
        let listed = server
            .get(&self.path("/broker/reauthentication-providers"))
            .authorization_bearer(token)
            .await;
        assert_eq!(listed.status_code(), 200, "{}", listed.text());
        listed.json()
    }
}

fn location_of(response: &TestResponse) -> String {
    response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .expect("Location header")
        .to_string()
}

fn authorization_url_of(started: &TestResponse) -> String {
    started.json::<Value>()["authorization_url"]
        .as_str()
        .expect("authorization_url")
        .to_string()
}

fn query_of(url: &str, name: &str) -> String {
    url.split_once('?')
        .and_then(|(_, query)| {
            query.split('&').find_map(|pair| {
                pair.split_once('=')
                    .filter(|(key, _)| *key == name)
                    .map(|(_, value)| value)
            })
        })
        .map(|value| urlencoding::decode(value).expect("utf-8").into_owned())
        .unwrap_or_else(|| panic!("no {name} in {url}"))
}

fn fresh() -> Value {
    json!({ "auth_time": Utc::now().timestamp() })
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_fresh_provider_sign_in_lets_a_federated_account_set_up_an_authenticator_and_a_passkey() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let user = h.federated_user(&server, "reauth-ok").await;
        assert_eq!(
            h.reauthentication_providers(&server, &user.token).await,
            json!([{ "alias": user.alias, "display_name": "Fake upstream" }])
        );

        let started = h.start_reauthentication(&server, &user).await;
        let url = authorization_url_of(&started);
        assert_eq!(query_of(&url, "prompt"), "login");
        assert_eq!(query_of(&url, "max_age"), "0");

        let fragment = h.reauthenticate(&server, &user, "reauth-ok", fresh()).await;
        let elevation = query_of(&format!("?{fragment}"), "elevation_id");

        let otp = h.start_otp(&server, &user.token, &elevation).await;
        assert_eq!(otp.status_code(), 200, "{}", otp.text());
        let passkey = server
            .post(&h.path("/users/me/passkeys/options"))
            .authorization_bearer(&user.token)
            .json(&json!({ "elevation_id": elevation }))
            .await;
        assert_eq!(passkey.status_code(), 200, "{}", passkey.text());
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_provider_that_does_not_prove_a_fresh_sign_in_mints_no_elevation() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let user = h.federated_user(&server, "reauth-stale").await;
        let an_hour_ago = (Utc::now() - Duration::hours(1)).timestamp();

        for claims in [json!({}), json!({ "auth_time": an_hour_ago })] {
            let fragment = h
                .reauthenticate(&server, &user, "reauth-stale", claims)
                .await;
            assert_eq!(fragment, "reauth_error=idp_sign_in_not_fresh");
        }
        assert_eq!(h.elevations(user.user_id).await, 0);
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn signing_in_as_someone_else_mints_no_elevation_and_creates_no_account() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let user = h.federated_user(&server, "reauth-owner").await;

        let fragment = h
            .reauthenticate(&server, &user, "reauth-stranger", fresh())
            .await;

        assert_eq!(fragment, "reauth_error=idp_account_mismatch");
        assert_eq!(h.elevations(user.user_id).await, 0);
        let links: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM identity_provider_links WHERE identity_provider_id = $1",
        )
        .bind(user.provider_id)
        .fetch_one(&h.pool)
        .await
        .expect("count links");
        assert_eq!(links, 1, "the stranger must not be linked or registered");
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_reauthentication_is_bound_to_its_browser_and_answered_once() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let user = h.federated_user(&server, "reauth-bound").await;
        let started = h.start_reauthentication(&server, &user).await;
        let url = authorization_url_of(&started);
        let state = query_of(&url, "state");
        let mut claims = fresh();
        claims["nonce"] = json!(query_of(&url, "nonce"));
        let code = h.idp.offer("reauth-bound", claims, json!({}));

        let elsewhere = h
            .server()
            .get(&h.path(&format!("/broker/{}/endpoint", user.alias)))
            .add_query_param("code", &code)
            .add_query_param("state", &state)
            .await;
        assert_eq!(elsewhere.status_code(), 400, "{}", elsewhere.text());
        assert_eq!(h.elevations(user.user_id).await, 0);

        let first = h
            .callback(&server, &user.alias, &started, &code, &state)
            .await;
        assert!(location_of(&first).contains("#elevation_id="));
        let replayed = h
            .callback(&server, &user.alias, &started, &code, &state)
            .await;
        assert_eq!(replayed.status_code(), 400, "{}", replayed.text());
        assert_eq!(h.elevations(user.user_id).await, 1);
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn an_account_with_a_local_password_cannot_reauthenticate_at_a_provider() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let user = h.federated_user(&server, "reauth-password").await;
        sqlx::query(
            "INSERT INTO credentials (id, credential_type, user_id, secret_data, credential_data, \
             created_at, updated_at, temporary) \
             SELECT $1, credential_type, $2, secret_data, credential_data, now(), now(), false \
             FROM credentials WHERE credential_type = 'password' LIMIT 1",
        )
        .bind(Uuid::new_v4())
        .bind(user.user_id)
        .execute(&h.pool)
        .await
        .expect("give the account a password");

        assert_eq!(
            h.reauthentication_providers(&server, &user.token).await,
            json!([])
        );
        let refused = h.start_reauthentication(&server, &user).await;
        assert_eq!(refused.status_code(), 403, "{}", refused.text());
    });
}

#[test]
#[ignore = "requires PostgreSQL — run with: cargo test -p ferriskey-api --test idp_mapper_broker_test -- --ignored"]
fn a_provider_the_account_is_not_linked_to_cannot_reauthenticate_it() {
    let h = harness();
    rt().block_on(async {
        let server = h.server();
        let mut user = h.federated_user(&server, "reauth-unlinked").await;
        user.alias = h.provider(&server).await.0;

        let refused = h.start_reauthentication(&server, &user).await;
        assert_eq!(refused.status_code(), 404, "{}", refused.text());
    });
}
