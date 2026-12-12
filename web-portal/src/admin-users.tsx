import { useEffect, useState } from 'react'
import type { AdminUsersService } from './api'

type Page = Awaited<ReturnType<AdminUsersService['list']>>
type User = Page['users'][number]

const statusLabels = {
  ENABLED: 'Enabled',
  PENDING: 'Setup pending',
  NOT_SET_UP: 'Not set up',
}

export function AdminUsersPanel({ service }: { service: AdminUsersService }) {
  const [offsets, setOffsets] = useState([0])
  const [page, setPage] = useState<Page>()
  const [target, setTarget] = useState<User>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const offset = offsets[offsets.length - 1]
  const nextOffset = page?.nextOffset

  useEffect(() => {
    let active = true
    void service.list(offset).then(result => {
      if (active) setPage(result)
    }).catch(reason => {
      if (active) setError(reason instanceof Error ? reason.message : 'Users could not be loaded.')
    })
    return () => { active = false }
  }, [offset, service])

  function navigate(next: number[]) {
    setPage(undefined)
    setTarget(undefined)
    setError('')
    setNotice('')
    setOffsets(next)
  }

  async function reset(user: User) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await service.resetOtp(user.id)
      setPage(current => current && ({
        ...current,
        users: current.users.map(item => item.id === user.id ? { ...item, otpStatus: 'NOT_SET_UP' } : item),
      }))
      setTarget(undefined)
      setNotice(`SignBird OTP reset for ${user.username}.`)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'OTP could not be reset.')
    } finally {
      setBusy(false)
    }
  }

  return <section className="panel signing-panel">
    <h1>Users</h1>
    {!page && !error && <p role="status">Loading users…</p>}
    {error && <p role="alert" className="feedback error">{error}</p>}
    {notice && <p role="status" className="feedback success">{notice}</p>}
    {page?.users.length === 0 && <p>No users on this page.</p>}
    {page && <dl>
      {page.users.map(user => <div key={user.id}>
        <dt>{user.username}</dt>
        <dd>SignBird OTP: {statusLabels[user.otpStatus]}</dd>
        <dd>{target?.id === user.id ? <>
          <p>Reset OTP for {user.username}? They will need to set up SignBird OTP again.</p>
          <button type="button" className="primary" disabled={busy} onClick={() => void reset(user)}>Confirm reset</button>{' '}
          <button type="button" className="secondary" disabled={busy} onClick={() => setTarget(undefined)}>Cancel</button>
        </> : <button type="button" className="secondary" disabled={busy || user.otpStatus === 'NOT_SET_UP'}
          aria-label={`Reset OTP for ${user.username}`} onClick={() => setTarget(user)}>Reset OTP</button>}</dd>
      </div>)}
    </dl>}
    <div>
      {offsets.length > 1 && <button type="button" className="secondary" disabled={busy}
        onClick={() => navigate(offsets.slice(0, -1))}>Previous page</button>}{' '}
      {nextOffset !== undefined && <button type="button" className="secondary" disabled={busy}
        onClick={() => navigate([...offsets, nextOffset])}>Next page</button>}
    </div>
  </section>
}
