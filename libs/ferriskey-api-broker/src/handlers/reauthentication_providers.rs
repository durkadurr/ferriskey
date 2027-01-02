use axum::{
    Extension,
    extract::{Path, State},
};
use ferriskey_api_core::{
    api_entities::{
        api_error::{ApiError, ApiErrorResponse},
        response::Response,
    },
    app_state::AppState,
};
use ferriskey_core::domain::abyss::identity_provider::broker::{
    BrokerService, ReauthenticationProvider,
};
use ferriskey_core::domain::authentication::value_objects::Identity;

#[utoipa::path(
    get,
    path = "/broker/reauthentication-providers",
    tag = "broker",
    summary = "List the identity providers the caller can re-authenticate with",
    description = "The enabled OIDC providers linked to the caller's account. Empty when the account has a local password, which is then the proof to use.",
    params(
        ("realm_name" = String, Path, description = "Realm name"),
    ),
    responses(
        (status = 200, description = "Providers listed", body = Vec<ReauthenticationProvider>),
        (status = 401, description = "The account is locked or disabled", body = ApiErrorResponse),
        (status = 403, description = "The caller is not a regular user", body = ApiErrorResponse),
        (status = 404, description = "No such realm", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
)]
pub async fn broker_reauthentication_providers(
    Path(realm_name): Path<String>,
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
) -> Result<Response<Vec<ReauthenticationProvider>>, ApiError> {
    Ok(Response::OK(
        state
            .service
            .list_reauthentication_providers(identity, realm_name)
            .await?,
    ))
}
