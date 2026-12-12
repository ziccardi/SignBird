import { digestToBase64 } from './digest'
import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { certificateOption, keyOption, shortId } from './labels'
import { CodeField } from './authenticator'
import type { ActivationService, Certificate, Key, KeyCapability, DigestInput, SignatureRequest } from './api'

function digestToHex(base64: string) {
  return Array.from(atob(base64), byte => byte.charCodeAt(0).toString(16).padStart(2, '0')).join('')
}

const statuses = { PENDING: 'Pending', SIGNED: 'Signed', EXPIRED: 'Expired' }
const historyDate = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' })

export function SigningPanel({ activation, keys, capabilities, loadKey }: {
  activation: ActivationService
  keys: Key[]
  capabilities: KeyCapability[]
  loadKey: (keyId: string) => Promise<Key>
}) {
  const [enabled, setEnabled] = useState<boolean>()
  const [code, setCode] = useState('')
  const [keyId, setKeyId] = useState('')
  const [hashAlgorithm, setHashAlgorithm] = useState<DigestInput['hashAlgorithm']>()
  const profile = capabilities.find(item => item.algorithm === keys.find(key => key.keyId === keyId)?.algorithm)
  const hash = profile?.hashAlgorithms.find(item => item.algorithm === hashAlgorithm)
  const [credential, setCredential] = useState('')
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [digest, setDigest] = useState('')
  const [requests, setRequests] = useState<SignatureRequest[]>([])
  const [credentialAliases, setCredentialAliases] = useState<Record<string, string>>({})
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const request = requests.find(item => item.requestId === selected)

  const run = useCallback(async (action: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try {
      await action()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Operation failed.')
    } finally {
      setBusy(false)
    }
  }, [])

  const refresh = useCallback(async () => {
    const [status, history] = await Promise.allSettled([activation.status(), activation.list()])
    if (status.status === 'fulfilled') setEnabled(status.value.enabled)
    if (history.status === 'fulfilled') setRequests(history.value)
    if (history.status === 'rejected') throw history.reason
    if (status.status === 'rejected') throw status.reason
  }, [activation])

  useEffect(() => { void run(refresh) }, [refresh, run])

  useEffect(() => {
    let active = true
    const owned = new Set(keys.map(key => key.keyId))
    const keyIds = [...new Set(requests.map(item => item.keyId))].filter(id => owned.has(id))
    async function loadAliases() {
      const aliases: Record<string, string> = {}
      // Bound the number of simultaneous detail requests for large histories.
      const batchSize = 5
      for (let i = 0; active && i < keyIds.length; i += batchSize) {
        const batch = await Promise.allSettled(keyIds.slice(i, i + batchSize).map(loadKey))
        for (const result of batch) {
          if (result.status !== 'fulfilled') continue
          for (const certificate of result.value.certificates ?? []) {
            if (certificate.alias) aliases[certificate.credentialId] = certificate.alias
          }
        }
      }
      if (active) setCredentialAliases(aliases)
    }
    void loadAliases()
    return () => { active = false }
  }, [keys, loadKey, requests])

  function credentialLabel(item: SignatureRequest) {
    return credentialAliases[item.credentialId] || keys.find(key => key.keyId === item.keyId)?.alias || `Credential ${shortId(item.credentialId)}`
  }

  function show(item: SignatureRequest) {
    setRequests(items => [item, ...items.filter(existing => existing.requestId !== item.requestId)])
    setSelected(item.requestId)
    setCode('')
  }

  return (
    <section className="signing">
      <header className="intro">
        <div><h1>Sign a digest</h1><p>Sign a digest using a code from your authenticator app.</p></div>
        <button className="secondary" disabled={busy} onClick={() => void run(refresh)}><RefreshCw size={15} /> Refresh requests</button>
      </header>
      {error && <p className="feedback error" role="alert">{error}</p>}
      {busy && <p className="feedback" role="status">Working…</p>}
      {enabled === false && <p className="feedback">Before signing, <a href="#authenticator">set up your authenticator</a>.</p>}
      <div className="panels">
        <div className="signing-column">
          {enabled && <section className="panel signing-panel">
            <h2>New request</h2>
            <form className="signing-form" onSubmit={event => {
              event.preventDefault()
              if (!profile || !hash) return
              void run(async () => show(await activation.create({
                credentialId: credential,
                digest: digestToBase64(digest.trim(), hash.digestBytes),
                hashAlgorithm: hash.algorithm,
                signatureScheme: profile.signatureScheme,
              }, code)))
              setCode('')
            }}>
              <label htmlFor="signing-key">Key
                <select id="signing-key" defaultValue="" disabled={busy} onChange={event => {
                  const id = event.target.value
                  setKeyId(id)
                  const selected = keys.find(key => key.keyId === id)
                  setHashAlgorithm(capabilities.find(item => item.algorithm === selected?.algorithm)?.hashAlgorithms[0]?.algorithm)
                  setCredential('')
                  setCertificates([])
                  if (!id) return
                  void run(async () => {
                    const now = Date.now()
                    const detail = await loadKey(id)
                    setCertificates((detail.certificates ?? []).filter(item =>
                      Date.parse(item.notBefore) <= now && now < Date.parse(item.notAfter)))
                  })
                }}>
                  <option value="">Select a key</option>
                  {keys.map(key => <option key={key.keyId} value={key.keyId}>{keyOption(key, keys)}</option>)}
                </select>
              </label>
              <label htmlFor="signing-credential">Credential
                <select id="signing-credential" value={credential} onChange={event => setCredential(event.target.value)} required disabled={busy || !certificates.length}>
                  <option value="">{certificates.length ? 'Select a certificate' : 'No certificates available'}</option>
                  {certificates.map(cert => <option key={cert.credentialId} value={cert.credentialId}>{certificateOption(cert)}</option>)}
                </select>
              </label>
              <label>Hash algorithm
                <select value={hash?.algorithm ?? ''} disabled={!profile || busy} onChange={event => {
                  setHashAlgorithm(profile?.hashAlgorithms.find(item => item.algorithm === event.target.value)?.algorithm)
                }}>
                  {!profile && <option value="">Select a key first</option>}
                  {profile?.hashAlgorithms.map(item => <option key={item.algorithm}>{item.algorithm}</option>)}
                </select>
              </label>
              <label>Hexadecimal digest{hash ? ` (${hash.digestBytes * 2} characters)` : ''}
                <input value={digest} onChange={event => setDigest(event.target.value)} required disabled={!hash}
                  pattern={hash ? `[a-fA-F0-9]{${hash.digestBytes * 2}}` : undefined} spellCheck={false} />
              </label>
              <CodeField id="signing-code" code={code} setCode={setCode} />
              <button className="primary" disabled={busy || !credential || !hash}>Sign digest</button>
            </form>
          </section>}
          <section className="panel signing-panel">
            <h2>Signing requests</h2>
            {requests.length ? <ul className="signature-list">{requests.map(item => <li key={item.requestId}>
              <button className="secondary" aria-pressed={selected === item.requestId} disabled={busy} onClick={() => {
                setSelected(item.requestId)
                setError('')
              }}>
                <span className="history-entry">
                  <strong>{credentialLabel(item)}</strong>
                  {item.createdAt && <small><time dateTime={item.createdAt}>{historyDate.format(new Date(item.createdAt))}</time></small>}
                </span>
                <span>{statuses[item.status]}</span>
              </button>
            </li>)}</ul> : !busy && <p>No requests.</p>}
          </section>
        </div>
        <section className="panel signing-panel">
          <h2>Request details</h2>
          {!request ? <p>Select a request.</p> : <>
            <dl className="signature-details">
              <div><dt>Request ID</dt><dd><code>{request.requestId}</code></dd></div>
              {request.createdAt && <div><dt>Created</dt><dd><time dateTime={request.createdAt}>{historyDate.format(new Date(request.createdAt))}</time></dd></div>}
              <div><dt>Key</dt><dd><code>{request.keyId}</code></dd></div>
              <div><dt>Credential</dt><dd><code>{request.credentialId}</code></dd></div>
              <div><dt>Digest</dt><dd><code>{digestToHex(request.digest)}</code></dd></div>
              <div><dt>Scheme</dt><dd>{request.signatureScheme} · {request.hashAlgorithm}</dd></div>
              {request.status !== 'SIGNED' && <div><dt>Expires</dt><dd>{new Date(request.expiresAt).toLocaleString('en-GB')}</dd></div>}
              <div><dt>Status</dt><dd>{statuses[request.status]}</dd></div>
            </dl>
            {request.signature && <label className="signature-result">Base64 signature<textarea value={request.signature} readOnly rows={5} /></label>}
          </>}
        </section>
      </div>
    </section>
  )
}
