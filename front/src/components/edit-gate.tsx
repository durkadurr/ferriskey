import type { ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { usePageAccess } from '@/hooks/use-page-access'

interface EditGateProps {
  /** The page whose resource is edited, the current one by default. */
  to?: string
  children: ReactNode
}

/** Shows `children` when the user may change the resource of the page. */
export function EditGate({ to, children }: EditGateProps) {
  const { pathname } = useLocation()
  const { canEdit } = usePageAccess()

  return canEdit(to ?? pathname) ? children : null
}

/** Shows `children` to every reader, with the controls disabled for those who may not change the resource. */
export function EditFieldset({ to, children, className }: EditGateProps & { className?: string }) {
  const { pathname } = useLocation()
  const { canEdit } = usePageAccess()

  return (
    <fieldset disabled={!canEdit(to ?? pathname)} className={className ?? 'min-w-0'}>
      {children}
    </fieldset>
  )
}
