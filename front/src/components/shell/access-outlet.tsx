import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { PageLoadFailed } from '@/components/page-load-failed'
import { BasicSpinner } from '@/components/ui/spinner'
import { useLandingPages, usePageAccess } from '@/hooks/use-page-access'
import { usePanel } from './ciam/use-console-switch'

/** The routed page, or a redirect to the first page the user may open. */
export function AccessOutlet() {
  const { pathname } = useLocation()
  const { can, isPending, isError } = usePageAccess()
  const landing = useLandingPages()
  const panel = usePanel()

  if (can(pathname)) return <Outlet />
  if (isPending) {
    return (
      <div className='flex h-full items-center justify-center text-gray-500'>
        <BasicSpinner />
      </div>
    )
  }
  if (isError) return <PageLoadFailed />

  return <Navigate to={landing[panel] ?? landing.admin} replace />
}
