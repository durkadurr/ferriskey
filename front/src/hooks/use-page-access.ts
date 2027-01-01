import { useCallback, useMemo } from 'react'
import { useParams } from 'react-router'
import { useGetUserPermissions } from '@/api/permission.api'
import { consoleSections, subItemUrl } from '@/components/shell/ciam/nav-config'
import { navSections } from '@/components/shell/iam/nav'
import { canEdit as mayEdit, canOpen } from '@/lib/page-access'
import { ACCOUNT_URL, REALM_URL, type RouterParams } from '@/routes/router'
import { authStore } from '@/store/auth.store'
import userStore from '@/store/user.store'

const MASTER_REALM = 'master'

/** What the signed-in user may open and change in the browsed realm. Nothing restricted is allowed until it is known. */
export function usePageAccess() {
  const { realm_name: realm = 'master' } = useParams<RouterParams>()
  const userId = userStore((state) => state.user?.id)
  const { data, isPending, isError } = useGetUserPermissions({ realm, userId })

  const held = useMemo(() => new Set(data?.data), [data])
  const can = useCallback((pathname: string) => canOpen(pathname, held), [held])

  const canEdit = useCallback((pathname: string) => mayEdit(pathname, held), [held])

  return { can, canEdit, isPending, isError }
}

/**
 * Whether the signed-in user may create realms. That takes `manage_realm` on
 * master, whatever realm is browsed, and only a master session can hold it.
 */
export function useCanCreateRealm() {
  const userId = userStore((state) => state.user?.id)
  const isMasterSession = authStore((state) => state.sessionRealm === MASTER_REALM)
  const { data } = useGetUserPermissions({
    realm: isMasterSession ? MASTER_REALM : undefined,
    userId,
  })

  return data?.data.includes('manage_realm') ?? false
}

/** The first page of each panel the user may open, in navigation order. */
export function useLandingPages() {
  const { realm_name: realm = 'master' } = useParams<RouterParams>()
  const { can } = usePageAccess()

  const adminPages = navSections
    .flatMap((section) => section.items)
    .filter((item) => !item.disabled)
    .map((item) => `${REALM_URL(realm)}/${item.to}`)
  const consolePages = consoleSections
    .flatMap((section) => section.subItems)
    .map((item) => subItemUrl(realm, item))

  return {
    admin: adminPages.find(can) ?? ACCOUNT_URL(realm),
    console: consolePages.find(can),
  }
}
