use std::collections::HashSet;

use ferriskey_aegis::{
    entities::ScopeType,
    ports::{ClientScopeMappingRepository, ClientScopeRepository, ProtocolMapperRepository},
};
use ferriskey_migrate::ports::{Migration, MigrationFuture};
use uuid::Uuid;

use crate::domain::{client::ports::ClientRepository, realm::ports::RealmRepository};

use super::context::MigrationContext;

const CONSOLE_CLIENT_ID: &str = "security-admin-console";

/// Assign the default scopes of each realm to its `security-admin-console` client.
///
/// Without the `profile` and `email` scopes, the tokens of the console do not name the user.
///
/// Idempotent: a scope the client already has, as default or optional, is left as it is.
pub struct AssignConsoleDefaultScopes;

impl<R, C, CS, PM, CSM> Migration<MigrationContext<R, C, CS, PM, CSM>>
    for AssignConsoleDefaultScopes
where
    R: RealmRepository + 'static,
    C: ClientRepository + 'static,
    CS: ClientScopeRepository + 'static,
    PM: ProtocolMapperRepository + 'static,
    CSM: ClientScopeMappingRepository + 'static,
{
    fn version(&self) -> u64 {
        3
    }

    fn name(&self) -> &str {
        "v0_14_0_assign_console_default_scopes"
    }

    fn up<'a>(&'a self, ctx: &'a MigrationContext<R, C, CS, PM, CSM>) -> MigrationFuture<'a> {
        Box::pin(async move {
            for realm in ctx.realm_repository.fetch_realm().await? {
                let clients = ctx.client_repository.get_by_realm_id(realm.id).await?;
                let Some(console) = clients.iter().find(|c| c.client_id == CONSOLE_CLIENT_ID) else {
                    continue;
                };

                let assigned: HashSet<Uuid> = ctx
                    .scope_mapping_repository
                    .get_client_scopes(console.id)
                    .await?
                    .iter()
                    .map(|m| m.scope_id)
                    .collect();

                let scopes = ctx
                    .client_scope_repository
                    .find_by_realm_id(realm.id)
                    .await?;

                for scope in scopes.iter().filter(|s| {
                    s.default_scope_type == ScopeType::Default && !assigned.contains(&s.id)
                }) {
                    ctx.scope_mapping_repository
                        .assign_scope_to_client(console.id, scope.id, true, false)
                        .await?;
                    tracing::info!(
                        realm.name = %realm.name,
                        scope = %scope.name,
                        "assigned default scope to the console client"
                    );
                }
            }

            Ok(())
        })
    }
}
