-- A broker session that carries these columns re-authenticates a signed-in user
-- at their identity provider. Its callback mints an account elevation for that
-- user and session, and never opens a login.
ALTER TABLE broker_auth_sessions
  ADD COLUMN reauth_user_id UUID REFERENCES users (id) ON DELETE CASCADE,
  ADD COLUMN reauth_session_id UUID,
  ADD CONSTRAINT broker_auth_sessions_reauth_complete
    CHECK ((reauth_user_id IS NULL) = (reauth_session_id IS NULL));

CREATE INDEX idx_broker_auth_sessions_reauth_user_id
  ON broker_auth_sessions (reauth_user_id)
  WHERE reauth_user_id IS NOT NULL;
