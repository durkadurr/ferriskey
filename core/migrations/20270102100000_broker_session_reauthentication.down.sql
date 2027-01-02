DELETE FROM broker_auth_sessions WHERE reauth_user_id IS NOT NULL;

ALTER TABLE broker_auth_sessions
  DROP COLUMN IF EXISTS reauth_session_id,
  DROP COLUMN IF EXISTS reauth_user_id;
