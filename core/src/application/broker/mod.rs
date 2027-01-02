use crate::{
    ApplicationService,
    domain::{
        abyss::identity_provider::broker::{
            self, BrokerCallbackInput, BrokerCallbackOutput, BrokerLoginOutput, BrokerService,
            BrokeredUserInfo, OAuthProviderConfig, OAuthTokenResponse, ReauthenticationInput,
            ReauthenticationProvider,
        },
        authentication::value_objects::Identity,
        common::entities::app_errors::CoreError,
    },
};

impl BrokerService for ApplicationService {
    async fn extract_user_info(
        &self,
        config: &OAuthProviderConfig,
        token_response: &OAuthTokenResponse,
        expected_nonce: Option<&str>,
    ) -> Result<BrokeredUserInfo, CoreError> {
        self.broker_service
            .extract_user_info(config, token_response, expected_nonce)
            .await
    }

    async fn handle_callback(
        &self,
        input: BrokerCallbackInput,
    ) -> Result<BrokerCallbackOutput, CoreError> {
        self.broker_service.handle_callback(input).await
    }

    async fn initiate_login(
        &self,
        input: broker::BrokerLoginInput,
    ) -> Result<BrokerLoginOutput, CoreError> {
        self.broker_service.initiate_login(input).await
    }

    async fn list_reauthentication_providers(
        &self,
        identity: Identity,
        realm_name: String,
    ) -> Result<Vec<ReauthenticationProvider>, CoreError> {
        self.broker_service
            .list_reauthentication_providers(identity, realm_name)
            .await
    }

    async fn initiate_reauthentication(
        &self,
        identity: Identity,
        input: ReauthenticationInput,
    ) -> Result<BrokerLoginOutput, CoreError> {
        self.broker_service
            .initiate_reauthentication(identity, input)
            .await
    }
}
