import { useQuery } from '@tanstack/react-query'
import type { BaseQuery } from '.'

const PERMISSIONS_STALE_MS = 60_000

export const useGetUserPermissions = ({
  realm,
  userId,
}: BaseQuery & { userId?: string }) => {
  return useQuery({
    ...window.tanstackApi.get('/realms/{realm_name}/users/{user_id}/permissions', {
      path: { realm_name: realm!, user_id: userId! },
    }).queryOptions,
    enabled: !!realm && !!userId,
    staleTime: PERMISSIONS_STALE_MS,
  })
}
