import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { navSections } from '../components/shell/iam/nav.ts'
import { canOpen, isRestricted, type Permission } from './page-access.ts'

const open = (path: string, ...held: Permission[]) => canOpen(`/realms/acme/${path}`, new Set(held))

describe('canOpen', () => {
  it('opens every page to a realm administrator', () => {
    for (const path of ['clients/create', 'portal/themes', 'console/branding/layouts']) {
      assert.equal(open(path, 'manage_realm'), true, path)
    }
  })

  it('opens only the account to a user without permissions', () => {
    assert.equal(open('account/security'), true)
    for (const section of navSections) {
      for (const { to } of section.items) assert.equal(open(to), false, to)
    }
  })

  it('opens a page and its details to a viewer, without the creation form', () => {
    assert.equal(open('clients', 'view_clients'), true)
    assert.equal(open('clients/42/settings', 'view_clients'), true)
    assert.equal(open('clients/create', 'view_clients'), false)
    assert.equal(open('clients/create', 'manage_clients'), true)
    assert.equal(open('users', 'view_clients'), false)
  })

  it('requires the rules of both the page and the tab', () => {
    assert.equal(open('users/42/role-mapping', 'view_users'), false)
    assert.equal(open('users/42/role-mapping', 'view_roles'), false)
    assert.equal(open('users/42/role-mapping', 'view_users', 'view_roles'), true)
  })

  it('keeps pages reserved to realm administrators from realm viewers', () => {
    assert.equal(open('realm-settings/general', 'view_realm'), true)
    assert.equal(open('realm-settings/password-policy', 'view_realm'), false)
    assert.equal(open('portal/themes', 'view_realm'), false)
    assert.equal(open('console/authentication/password-policy', 'view_realm'), false)
  })

  it('applies the admin rules to the matching console sections', () => {
    assert.equal(open('console/user-management/identities/create', 'view_users'), false)
    assert.equal(open('console/user-management/identities/create', 'manage_users'), true)
    assert.equal(open('console/applications/42/api-access', 'view_clients'), false)
    assert.equal(open('console/activity/live', 'view_events'), true)
  })

  it('matches whole segments and ignores the realm name', () => {
    assert.equal(isRestricted('/realms/users/account'), false)
    assert.equal(isRestricted('/realms/acme/users-archive'), false)
  })
})
