export type ReauthenticationReturn =
  | { elevationId: string; expiresAt: number }
  | { refusal: string }

/** Reads what the identity provider round trip left in the URL fragment. */
export function readReauthenticationReturn(hash: string): ReauthenticationReturn | undefined {
  const params = new URLSearchParams(hash.replace(/^#/, ''))

  const refusal = params.get('reauth_error')
  if (refusal) return { refusal }

  const elevationId = params.get('elevation_id')
  const expiresAt = Date.parse(params.get('expires_at') ?? '')
  if (!elevationId || Number.isNaN(expiresAt)) return undefined

  return { elevationId, expiresAt }
}
