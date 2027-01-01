import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { navSections } from '../components/shell/iam/nav.ts'
import { canEdit, canOpen, isRestricted, type Permission } from './page-access.ts'

const open = (path: string, ...held: Permission[]) => canOpen(`/realms/acme/${path}`, new Set(held))
const edit = (path: string, ...held: Permission[]) => canEdit(`/realms/acme/${path}`, new Set(held))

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

describe('canEdit', () => {
  it('refuses a viewer and accepts a manager', () => {
    assert.equal(edit('clients/42/settings', 'view_clients'), false)
    assert.equal(edit('clients/42/settings', 'manage_clients'), true)
    assert.equal(edit('console/applications/42/settings', 'view_clients'), false)
    assert.equal(edit('realm-settings/general', 'view_realm'), false)
    assert.equal(edit('realm-settings/general', 'manage_realm'), true)
  })

  it('follows the resource of the tab rather than that of the page', () => {
    assert.equal(edit('clients/42/scopes', 'manage_clients'), false)
    assert.equal(edit('clients/42/scopes', 'view_clients', 'manage_client_scopes'), true)
    assert.equal(edit('console/applications/42/api-access', 'manage_client_scopes'), true)
    assert.equal(edit('realm-settings/maintenance', 'view_realm', 'manage_clients'), true)
  })

  it('lets a user who may only delete users delete them, not change them', () => {
    assert.equal(edit('users/42/delete', 'view_users', 'delete_users'), true)
    assert.equal(edit('users/42/overview', 'view_users', 'delete_users'), false)
  })

  it('leaves the account of the user editable', () => {
    assert.equal(edit('account'), true)
  })
})
