use axum::{
    Extension, Json,
    extract::{Path, State},
    http::header::SET_COOKIE,
    response::IntoResponse,
};
use ferriskey_api_core::{
    api_entities::api_error::{ApiError, ApiErrorBody, ApiErrorResponse},
    app_state::AppState,
    caller_session::CallerSession,
    decoded_token::OptionalToken,
    url::{RequestOrigin, WebappUrl},
};
use ferriskey_core::domain::abyss::identity_provider::broker::{
    BrokerService, ReauthenticationInput,
};
use ferriskey_core::domain::authentication::value_objects::Identity;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::browser_binding;

#[derive(Debug, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ReauthenticationResponse {
    pub authorization_url: String,
}

#[utoipa::path(
    post,
    path = "/broker/{alias}/reauthenticate",
    tag = "broker",
    summary = "Re-authenticate at a linked identity provider",
    description = "For an account without a local password. Returns the URL that asks the provider for a fresh sign-in, and binds the attempt to this browser with a cookie. The provider's callback then sends the browser to the account security page, with `elevation_id` and `expires_at` in the URL fragment, or `reauth_error` when the proof was refused. The provider must return `auth_time` in its ID token.",
    params(
        ("realm_name" = String, Path, description = "Realm name"),
        ("alias" = String, Path, description = "Identity provider alias"),
    ),
    responses(
        (status = 200, description = "Re-authentication started", body = ReauthenticationResponse),
        (status = 401, description = "The account is locked, or the token carries no session", body = ApiErrorResponse),
        (status = 403, description = "The provider is disabled, or the account has a local password to prove itself with", body = ApiErrorResponse),
        (status = 404, description = "No such provider, or the account is not linked to it", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
)]
pub async fn broker_reauthenticate(
    Path((realm_name, alias)): Path<(String, String)>,
    State(state): State<AppState>,
    RequestOrigin(base_url): RequestOrigin,
    WebappUrl(webapp_base_url): WebappUrl,
    Extension(identity): Extension<Identity>,
    CallerSession(session_id): CallerSession,
    OptionalToken(token): OptionalToken,
) -> Result<impl IntoResponse, ApiError> {
    let client_id = token
        .map(|token| token.claims.azp)
        .ok_or_else(|| ApiError::Unauthorized(ApiErrorBody::from("Missing access token")))?;
    let is_secure = base_url.starts_with("https://");
    let root_path = &state.args.server.root_path;

    let started = state
        .service
        .initiate_reauthentication(
            identity,
            ReauthenticationInput {
                realm_name: realm_name.clone(),
                alias,
                session_id,
                client_id,
                base_url: format!("{base_url}{root_path}"),
                webapp_base_url,
            },
        )
        .await?;

    let binding =
        browser_binding::set(started.broker_session_id, root_path, &realm_name, is_secure)?;

    Ok((
        [(SET_COOKIE, binding)],
        Json(ReauthenticationResponse {
            authorization_url: started.authorization_url,
        }),
    ))
}
