use axum::{
    Router, middleware,
    routing::{get, post},
};
use utoipa::OpenApi;

use ferriskey_api_core::app_state::AppState;
use ferriskey_api_core::auth::auth;

use super::handlers::callback::__path_broker_callback;
use super::handlers::login::__path_broker_login;
use super::handlers::reauthenticate::__path_broker_reauthenticate;
use super::handlers::reauthentication_providers::__path_broker_reauthentication_providers;
use super::handlers::{
    broker_callback, broker_login, broker_reauthenticate, broker_reauthentication_providers,
};

#[derive(OpenApi)]
#[openapi(paths(
    broker_login,
    broker_callback,
    broker_reauthenticate,
    broker_reauthentication_providers,
))]
pub struct BrokerApiDoc;

pub fn broker_routes(state: AppState, root_path: &str) -> Router<AppState> {
    Router::new()
        .route(
            &format!("{root_path}/realms/{{realm_name}}/broker/{{alias}}/reauthenticate"),
            post(broker_reauthenticate),
        )
        .route(
            &format!("{root_path}/realms/{{realm_name}}/broker/reauthentication-providers"),
            get(broker_reauthentication_providers),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), auth))
        .route(
            &format!("{root_path}/realms/{{realm_name}}/broker/{{alias}}/login"),
            get(broker_login),
        )
        .route(
            &format!("{root_path}/realms/{{realm_name}}/broker/{{alias}}/endpoint"),
            get(broker_callback),
        )
        .with_state(state)
}
