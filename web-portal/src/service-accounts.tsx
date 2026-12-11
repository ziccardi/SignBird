import { useEffect, useState } from 'react'
import type { ServiceAccountsService } from './api'

type Inventory = Awaited<ReturnType<ServiceAccountsService['list']>>
type CreatedAccount = Awaited<ReturnType<ServiceAccountsService['create']>>

const message = (error: unknown) => error instanceof Error ? error.message : 'Operation failed.'

export function ServiceAccountsPanel({ service }: { service: ServiceAccountsService }) {
  const [inventory, setInventory] = useState<Inventory>()
  const [created, setCreated] = useState<CreatedAccount>()
  const [clientId, setClientId] = useState('')
  const [credentialId, setCredentialId] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    void service.list().then(data => {
      if (active) setInventory(data)
    }).catch(reason => {
      if (active) setError(message(reason))
    })
    return () => { active = false }
  }, [service])

  async function create() {
    setBusy(true)
    setError('')
    try {
      const result = await service.create({ clientId, credentialId })
      setCreated(result)
      setInventory(current => current && ({
        accounts: [...current.accounts, result.account],
        availableCredentials: current.availableCredentials.filter(item => item.credentialId !== result.account.credential.credentialId),
      }))
      setClientId('')
      setCredentialId('')
    } catch (reason) {
      setError(message(reason))
    } finally {
      setBusy(false)
    }
  }

  return <section className="panel signing-panel">
    <h1>Service accounts</h1>
    {!inventory && !error && <p role="status">Loading service accounts…</p>}
    {error && <p role="alert" className="feedback error">{error}</p>}
    {created && <section aria-labelledby="created-service-account">
      <h2 id="created-service-account">Service account created</h2>
      <p>Copy the client secret now. You can only view it on this screen.</p>
      <div className="signing-form">
        <label>Client ID<input readOnly value={created.account.clientId} /></label>
        <label>Client secret<input readOnly value={created.clientSecret} autoComplete="off" spellCheck={false} /></label>
        <button type="button" className="secondary" onClick={() => setCreated(undefined)}>Hide secret</button>
      </div>
    </section>}
    {inventory && <>
      {!created && (inventory.availableCredentials.length > 0
        ? <form className="signing-form" onSubmit={event => {
          event.preventDefault()
          if (!busy) void create()
        }}>
          <label>Client ID
            <input required value={clientId} onChange={event => setClientId(event.target.value)} disabled={busy}
              pattern="[a-z][a-z0-9\-]{2,62}" title="Use 3 to 63 lowercase letters, digits, or hyphens, starting with a letter." />
          </label>
          <label>Dedicated signing credential
            <select required disabled={busy} value={credentialId} onChange={event => setCredentialId(event.target.value)}>
              <option value="">Select a credential</option>
              {inventory.availableCredentials.map(credential =>
                <option key={credential.credentialId} value={credential.credentialId}>{credential.label}</option>)}
            </select>
          </label>
          <button className="primary" disabled={busy}>{busy ? 'Creating…' : 'Create service account'}</button>
        </form>
        : <p>No dedicated signing credentials are available for assignment.</p>)}
      <h2>Managed accounts</h2>
      {inventory.accounts.length === 0 ? <p>No managed service accounts yet.</p> : <dl>
        {inventory.accounts.map(account => <div key={account.clientId}>
          <dt>{account.clientId}</dt>
          <dd>{account.credential.label}</dd>
          <dd>Key ID <code>{account.credential.keyId}</code></dd>
          <dd>Credential ID <code>{account.credential.credentialId}</code></dd>
        </div>)}
      </dl>}
    </>}
  </section>
}
