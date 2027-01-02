import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { readReauthenticationReturn } from './reauthentication-return.ts'

describe('readReauthenticationReturn', () => {
  it('reads a granted elevation', () => {
    assert.deepEqual(
      readReauthenticationReturn(
        '#elevation_id=0190-a&expires_at=2027-01-02T10%3A05%3A00%2B00%3A00'
      ),
      { elevationId: '0190-a', expiresAt: Date.UTC(2027, 0, 2, 10, 5) }
    )
  })

  it('reads a refusal', () => {
    assert.deepEqual(readReauthenticationReturn('#reauth_error=idp_sign_in_not_fresh'), {
      refusal: 'idp_sign_in_not_fresh',
    })
  })

  it('ignores a fragment that carries neither', () => {
    for (const hash of ['', '#', '#passkeys', '#elevation_id=a', '#elevation_id=a&expires_at=x']) {
      assert.equal(readReauthenticationReturn(hash), undefined, hash)
    }
  })
})
