import type { Schemas } from '@/api/api.client'

export type Permission = Schemas.Permissions

const VIEW_USERS: Permission[] = ['manage_users', 'view_users']
const VIEW_ROLES: Permission[] = ['manage_roles', 'manage_users', 'view_roles']
const VIEW_CLIENTS: Permission[] = ['manage_clients', 'view_clients']
const VIEW_CLIENT_SCOPES: Permission[] = ['manage_client_scopes', 'view_client_scopes']
const VIEW_ORGANIZATIONS: Permission[] = ['manage_organizations', 'view_organizations']
const VIEW_REALM: Permission[] = ['view_realm']
const VIEW_EMAIL_TEMPLATES: Permission[] = ['manage_email_templates', 'view_email_templates']
const VIEW_WEBHOOKS: Permission[] = ['manage_webhooks', 'view_webhooks']
const VIEW_IDENTITY_PROVIDERS: Permission[] = [
  'manage_identity_providers',
  'view_identity_providers',
]
const VIEW_EVENTS: Permission[] = ['manage_events', 'view_events']
const REALM_ADMIN_ONLY: Permission[] = []

/**
 * The permissions that open each page, by path under `/realms/:realm`. They
 * mirror the `can_*` policies of the API behind the page.
 *
 * A rule covers its path and everything below it, and `*` stands for one
 * segment. Every rule that covers a path must pass, each with any one of its
 * permissions. `manage_realm` passes them all. A path without a rule is open.
 */
const PAGE_RULES: Record<string, readonly Permission[]> = {
  overview: [...VIEW_USERS, ...VIEW_ROLES, ...VIEW_CLIENTS, ...VIEW_REALM, ...VIEW_EVENTS],

  clients: VIEW_CLIENTS,
  'clients/create': ['manage_clients'],
  'clients/*/scopes': VIEW_CLIENT_SCOPES,

  users: VIEW_USERS,
  'users/create': ['manage_users'],
  'users/*/role-mapping': VIEW_ROLES,
  'users/*/organizations': VIEW_ORGANIZATIONS,

  roles: VIEW_ROLES,
  'roles/create': ['manage_roles'],

  'client-scopes': VIEW_CLIENT_SCOPES,
  'client-scopes/create': ['manage_client_scopes'],
  'client-scopes/*/mappers/new': ['manage_client_scopes'],

  organizations: VIEW_ORGANIZATIONS,
  'organizations/create': ['manage_organizations'],

  'realm-settings': VIEW_REALM,
  'realm-settings/password-policy': REALM_ADMIN_ONLY,
  'realm-settings/maintenance': VIEW_CLIENTS,

  portal: REALM_ADMIN_ONLY,

  'email-templates': VIEW_EMAIL_TEMPLATES,
  'email-templates/create': ['manage_email_templates'],
  'email-templates/*/builder': ['manage_email_templates'],
  'email-templates/smtp': VIEW_REALM,

  webhooks: VIEW_WEBHOOKS,
  'webhooks/create': ['manage_webhooks'],

  'identity-providers': VIEW_IDENTITY_PROVIDERS,
  'identity-providers/create': ['manage_identity_providers'],

  'user-federation': VIEW_REALM,
  'user-federation/create': REALM_ADMIN_ONLY,

  authentication: VIEW_REALM,
  seawatch: VIEW_EVENTS,
  compass: VIEW_EVENTS,

  'console/activity': VIEW_EVENTS,
  'console/applications/*/api-access': VIEW_CLIENT_SCOPES,
  'console/authentication/sign-in-methods': VIEW_REALM,
}

/**
 * The permissions that allow changing what a page shows, mirroring the API in
 * the same way. Only the most specific rule that covers a path applies, since
 * a tab may belong to another resource than its page. `users/:id/delete` is
 * not a page: deleting a user has a permission of its own.
 */
const EDIT_RULES: Record<string, readonly Permission[]> = {
  clients: ['manage_clients'],
  'clients/*/roles': ['manage_roles'],
  'clients/*/scopes': ['manage_client_scopes'],
  'clients/*/api-access': ['manage_client_scopes'],
  users: ['manage_users'],
  'users/*/delete': ['manage_users', 'delete_users'],
  'users/*/organizations': ['manage_organizations'],
  roles: ['manage_roles'],
  'client-scopes': ['manage_client_scopes'],
  organizations: ['manage_organizations'],
  'realm-settings': REALM_ADMIN_ONLY,
  'realm-settings/maintenance': ['manage_clients'],
  portal: REALM_ADMIN_ONLY,
  'email-templates': ['manage_email_templates'],
  'email-templates/smtp': REALM_ADMIN_ONLY,
  webhooks: ['manage_webhooks'],
  'identity-providers': ['manage_identity_providers'],
  'user-federation': REALM_ADMIN_ONLY,
  'console/authentication/sign-in-methods': REALM_ADMIN_ONLY,
}

/** Console sections that show the same resource as an admin page, and so share its rules. */
const CONSOLE_ALIASES: Record<string, string> = {
  'console/user-management/identities': 'users',
  'console/user-management/organizations': 'organizations',
  'console/user-management/roles': 'roles',
  'console/applications': 'clients',
  'console/authentication/identity-providers': 'identity-providers',
  'console/authentication/password-policy': 'realm-settings/password-policy',
  'console/branding/email-templates': 'email-templates',
  'console/branding/themes': 'portal',
  'console/branding/layouts': 'portal',
}

const segmentsOf = (path: string) => path.split('/').filter(Boolean)

const compile = (rules: Record<string, readonly Permission[]>) =>
  Object.entries(rules).map(
    ([pattern, permissions]) => [segmentsOf(pattern), permissions] as const
  )

const pageRules = compile(PAGE_RULES)
const editRules = compile(EDIT_RULES)

const aliases = Object.entries(CONSOLE_ALIASES).map(
  ([from, to]) => [segmentsOf(from), segmentsOf(to)] as const
)

const covers = (pattern: readonly string[], path: readonly string[]) =>
  pattern.length <= path.length && pattern.every((part, i) => part === '*' || part === path[i])

function rulesFor(rules: typeof pageRules, pathname: string) {
  const path = segmentsOf(pathname.replace(/^\/realms\/[^/]+/, ''))
  const alias = aliases.find(([from]) => covers(from, path))
  const paths = alias ? [path, [...alias[1], ...path.slice(alias[0].length)]] : [path]

  return rules.filter(([pattern]) => paths.some((candidate) => covers(pattern, candidate)))
}

export const isRestricted = (pathname: string) => rulesFor(pageRules, pathname).length > 0

export function canOpen(pathname: string, held: ReadonlySet<Permission>): boolean {
  return (
    held.has('manage_realm') ||
    rulesFor(pageRules, pathname).every(([, permissions]) => permissions.some((p) => held.has(p)))
  )
}

export function canEdit(pathname: string, held: ReadonlySet<Permission>): boolean {
  if (held.has('manage_realm')) return true

  const [rule] = rulesFor(editRules, pathname).sort(([a], [b]) => b.length - a.length)
  return !rule || rule[1].some((p) => held.has(p))
}
