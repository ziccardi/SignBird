import { useEffect, useState } from 'react'
import type { ActivationService, AutomaticSigningAuthorization } from './api'
import { CodeField } from './authenticator'

const statusLabels = {
  PENDING: 'Awaiting your approval',
  ACTIVE: 'Active',
  SUSPENDED: 'Suspended',
}

const actionLabels = {
  PENDING: 'Authorize',
  ACTIVE: 'Suspend',
  SUSPENDED: 'Resume',
}

export function AutomaticSigningPanel({ activation }: { activation: ActivationService }) {
  const [items, setItems] = useState<AutomaticSigningAuthorization[]>()
  const [selected, setSelected] = useState<string>()
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    let active = true
    void activation.listAuthorizations().then(result => {
      if (active) setItems(result)
    }).catch(reason => {
      if (active) setError(reason instanceof Error ? reason.message : 'Authorizations could not be loaded.')
    })
    return () => { active = false }
  }, [activation])

  function select(grantId?: string) {
    setSelected(grantId)
    setCode('')
    setError('')
    setNotice('')
  }

  async function update(item: AutomaticSigningAuthorization) {
    setBusy(true)
    setError('')
    const status = item.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE'
    try {
      const updated = await activation.updateAuthorization(item.grantId, {
        status, ...(status === 'ACTIVE' ? { code } : {}),
      })
      setItems(current => current?.map(entry => entry.grantId === updated.grantId ? updated : entry))
      select()
      setNotice(status === 'ACTIVE' ? 'Automatic signing authorized.' : 'Automatic signing suspended.')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Authorization could not be updated.')
    } finally {
      setCode('')
      setBusy(false)
    }
  }

  return <section className="panel signing-panel">
    <h1>Automatic signing</h1>
    {!items && !error && <p role="status">Loading authorizations…</p>}
    {error && <p role="alert" className="feedback error">{error}</p>}
    {notice && <p role="status" className="feedback success">{notice}</p>}
    {items?.length === 0 && <p>No automatic signing grants for your credentials.</p>}
    {items && <dl>
      {items.map(item => <div key={item.grantId}>
        <dt>{item.clientId}</dt>
        {item.label && <dd>{item.label}</dd>}
        <dd>Credential ID <code>{item.credentialId}</code></dd>
        <dd>{statusLabels[item.status]}</dd>
        <dd>{selected === item.grantId ? <form className="signing-form" onSubmit={event => {
          event.preventDefault()
          if (!busy) void update(item)
        }}>
          {item.status === 'ACTIVE'
            ? <p>Suspend new automatic signatures for this credential?</p>
            : <>
              <p>Allow this service account to sign automatically with this credential?</p>
              <CodeField id="automatic-signing-code" code={code} setCode={setCode} />
              <a href="#authenticator">Set up your authenticator</a>
            </>}
          <button type="submit" className="primary" disabled={busy}>Confirm {actionLabels[item.status].toLowerCase()}</button>{' '}
          <button type="button" className="secondary" disabled={busy} onClick={() => select()}>Cancel</button>
        </form> : <button type="button" className="secondary" disabled={busy} onClick={() => select(item.grantId)}>
          {actionLabels[item.status]}
        </button>}</dd>
      </div>)}
    </dl>}
  </section>
}
