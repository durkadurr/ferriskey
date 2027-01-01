import type { ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { usePageAccess } from '@/hooks/use-page-access'

/** Shows `children` when the user may open the creation page, `create` under the current one by default. */
export function CreateGate({ to, children }: { to?: string; children: ReactNode }) {
  const { pathname } = useLocation()
  const { can } = usePageAccess()

  return can(to ?? `${pathname}/create`) ? children : null
}
