import { ArrowDownToLine, ArrowRight, BadgeCheck, ChevronRight, Clock, KeyRound, LogOut, Plus, RefreshCw, Settings, ShieldCheck, Signature } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import logo from './assets/signerbird-logo.png'
import type { Certificate, CsrInput, Key, KeyAlgorithm, KeyCapability, KeyService } from './api'
import { AutomaticSigningPanel } from './automatic-signing'
import { AuthenticatorPanel, CodeField } from './authenticator'
import { DocumentSigningPanel } from './documents'
import { downloadBlob } from './download'
import { AdminUsersPanel } from './admin-users'
import { ServiceAccountsPanel } from './service-accounts'
import { TsaSettingsPanel } from './tsa-settings'
import { TimestampPanel } from './timestamps'
import { certificateName, date, keyName } from './labels'
import { SigningPanel } from './signing'

const errorMessage = (error: unknown) => error instanceof Error ? error.message : 'Operation failed.'

async function certificatePem(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer())
  const text = new TextDecoder().decode(bytes)
  if (text.trimStart().startsWith('-----BEGIN ')) return text
  const encoded = btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''))
  const lines = encoded.match(/.{1,64}/g)?.join('\n') ?? ''
  return `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`
}

export function Brand() {
  return <img className="brand" src={logo} width={2172} height={724} alt="SignerBird — Sign on the fly" />
}

function download(name: string, pem: string) {
  downloadBlob(name, new Blob([pem], { type: 'application/x-pem-file' }))
}

const certificateDate = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'full', timeStyle: 'medium', timeZone: 'UTC',
})

function CertificateNameFields({ title, name }: { title: string; name: Certificate['subjectName'] }) {
  return <section>
    <h3>{title}</h3>
    <dl>
      <dt>Common Name (CN)</dt><dd>{name?.commonName || 'Not present'}</dd>
      <dt>Organization (O)</dt><dd>{name?.organization?.join(', ') || 'Not present'}</dd>
      <dt>Organizational Unit (OU)</dt><dd>{name?.organizationalUnit?.join(', ') || 'Not present'}</dd>
      <dt>Country (C)</dt><dd>{name?.country?.join(', ') || 'Not present'}</dd>
      <dt>State or Province (ST)</dt><dd>{name?.stateOrProvince?.join(', ') || 'Not present'}</dd>
      <dt>Locality (L)</dt><dd>{name?.locality?.join(', ') || 'Not present'}</dd>
    </dl>
  </section>
}

function CertificateEntry({ certificate, onRename, disabled }: { certificate: Certificate; onRename: () => void; disabled: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const start = new Date(certificate.notBefore).getTime()
  const end = new Date(certificate.notAfter).getTime()
  const label = Date.now() >= end ? 'Expired' : Date.now() < start ? 'Not yet valid' : 'Valid'
  return (
    <li className="certificate">
      <div className="certificate-title">
        <button type="button" className="certificate-link" aria-haspopup="dialog" onClick={() => dialog.current?.showModal()}>
          <BadgeCheck size={17} aria-hidden="true" /> {certificateName(certificate)}
        </button>
        <span className="tag">{label}</span>
      </div>
      <p>Valid from {date(certificate.notBefore)} to {date(certificate.notAfter)}</p>
      <button type="button" className="secondary file-button" disabled={disabled} onClick={onRename}>Edit alias</button>
      <dialog className="certificate-dialog" ref={dialog} aria-labelledby={titleId}>
        <h2 id={titleId}>Certificate details</h2>
        <CertificateNameFields title="Issued To" name={certificate.subjectName} />
        <CertificateNameFields title="Issued By" name={certificate.issuerName} />
        <section>
          <h3>Validity Period (UTC)</h3>
          <dl>
            <dt>Issued On</dt><dd>{certificateDate.format(start)}</dd>
            <dt>Expires On</dt><dd>{certificateDate.format(end)}</dd>
          </dl>
        </section>
        <section>
          <h3>SHA-256 Fingerprints</h3>
          <dl>
            <dt>Certificate</dt><dd><code>{certificate.certificateFingerprint || 'Unavailable'}</code></dd>
            <dt>Public Key</dt><dd><code>{certificate.publicKeyFingerprint || 'Unavailable'}</code></dd>
          </dl>
        </section>
        <details>
          <summary>Details</summary>
          <dl>
            {certificate.alias && <><dt>Alias</dt><dd>{certificate.alias}</dd></>}
            {certificate.subject && <><dt>Subject</dt><dd>{certificate.subject}</dd></>}
            {certificate.issuer && <><dt>Issuer</dt><dd>{certificate.issuer}</dd></>}
            {certificate.serialNumber && <><dt>Serial number (hex)</dt><dd><code>{certificate.serialNumber}</code></dd></>}
            <dt>Certificate ID</dt><dd><code>{certificate.certificateId}</code></dd>
            <dt>Status</dt><dd>{label}</dd>
          </dl>
        </details>
        <form method="dialog" className="change-actions">
          {certificate.certificatePem && <button type="button" className="primary" onClick={() => download(`${certificate.certificateId}.pem`, certificate.certificatePem)}><ArrowDownToLine size={16} /> Download certificate</button>}
          {certificate.chainPem && <button type="button" className="secondary" onClick={() => download(`${certificate.certificateId}-chain.pem`, certificate.chainPem)}>Download issuer chain</button>}
          <button className="secondary" autoFocus>Close</button>
        </form>
      </dialog>
    </li>
  )
}

export function Dashboard({ service, name, logout, demo = false }: {
  service: KeyService
  name: string
  logout: () => void | Promise<void>
  demo?: boolean
}) {
  const currentSection = () => location.hash.slice(1) || 'keys'
  const [signingOut, setSigningOut] = useState(false)
  const [logoutError, setLogoutError] = useState('')

  async function signOut() {
    setSigningOut(true)
    setLogoutError('')
    try {
      await logout()
    } catch (error) {
      setLogoutError(errorMessage(error))
      setSigningOut(false)
    }
  }

  const [section, setSection] = useState(currentSection)
  useEffect(() => {
    const navigate = () => setSection(currentSection())
    window.addEventListener('hashchange', navigate)
    return () => window.removeEventListener('hashchange', navigate)
  }, [])

  const [keys, setKeys] = useState<Key[]>([])
  const [capabilities, setCapabilities] = useState<KeyCapability[]>([])
  const [algorithm, setAlgorithm] = useState<KeyAlgorithm>()
  const [change, setChange] = useState<
    | { action: 'create'; title: string }
    | { action: 'issue'; title: string; key: Key }
    | { action: 'csr' | 'import'; title: string; key: Key }
    | { action: 'rename-key'; title: string; key: Key }
    | { action: 'rename-certificate'; title: string; key: Key; certificate: Certificate }
  >()
  const [alias, setAlias] = useState('')
  const [commonName, setCommonName] = useState('')
  const [certificateFile, setCertificateFile] = useState<File>()
  const [chainFile, setChainFile] = useState<File>()
  const [preparedCsr, setPreparedCsr] = useState<{ keyId: string; pem: string }>()
  const aliasInput = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (change) aliasInput.current?.focus()
  }, [change])
  const [code, setCode] = useState('')
  const [detail, setDetail] = useState<Key>()
  const [busy, setBusy] = useState('Loading…')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const requestIds = useRef(new Map<string, string>())
  const running = useRef(false)

  useEffect(() => {
    let active = true
    running.current = true
    async function load() {
      try {
        const [list, profiles] = await Promise.all([service.list(), service.capabilities()])
        if (!active) return
        setKeys(list)
        setCapabilities(profiles)
        const first = list[0]
        if (first) {
          const item = await service.detail(first.keyId)
          if (active) setDetail(item)
        }
      } catch (err) {
        if (active) setError(errorMessage(err))
      } finally {
        if (active) {
          running.current = false
          setBusy('')
        }
      }
    }
    void load()
    return () => { active = false }
  }, [service])

  async function run(label: string, action: () => Promise<void>) {
    if (running.current) return
    running.current = true
    setBusy(label)
    setError('')
    setNotice('')
    try {
      await action()
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      running.current = false
      setBusy('')
    }
  }

  async function mutate<T>(operation: string, action: (id: string) => Promise<T>) {
    const id = requestIds.current.get(operation) ?? crypto.randomUUID()
    requestIds.current.set(operation, id)
    const data = await action(id)
    requestIds.current.delete(operation)
    return data
  }

  function openChange(next: NonNullable<typeof change>) {
    setCode('')
    setError('')
    setNotice('')
    setAlgorithm(capabilities[0]?.algorithm)
    setCommonName(next.action === 'csr' ? next.key.alias?.slice(0, 64) ?? '' : '')
    setCertificateFile(undefined)
    setChainFile(undefined)
    setPreparedCsr(undefined)
    setAlias(next.action === 'rename-key' ? next.key.alias ?? '' :
      next.action === 'rename-certificate' ? next.certificate.alias ?? '' : '')
    setChange(next)
  }

  function createKey(otp: string, selectedAlgorithm: KeyAlgorithm) {
    void run('Generating key…', async () => {
      const created = await mutate(`create:${selectedAlgorithm}`, id => service.create(id, otp, selectedAlgorithm, alias))
      setKeys(list => [created, ...list.filter(item => item.keyId !== created.keyId)])
      setDetail({ ...created, certificates: [] })
      setChange(undefined)
      setNotice('Key generated.')
    })
  }

  function refresh() {
    void run('Refreshing…', async () => {
      const [list, profiles] = await Promise.all([service.list(), service.capabilities()])
      setKeys(list)
      setCapabilities(profiles)
      const id = list.find(item => item.keyId === detail?.keyId)?.keyId ?? list[0]?.keyId
      setDetail(id ? await service.detail(id) : undefined)
    })
  }

  function issueCertificate(key: Key, otp: string) {
    void run('Issuing certificate…', async () => {
      const certificate = await mutate(`issue:${key.keyId}`, id => service.issue(key.keyId, id, otp, alias))
      const history = (key.certificates ?? []).filter(item => item.certificateId !== certificate.certificateId)
      setDetail({ ...key, certificates: [certificate, ...history] })
      setChange(undefined)
      setNotice('Certificate issued.')
    })
  }

  function createCsr(key: Key, otp: string, form: FormData) {
    const field = (name: keyof CsrInput) => String(form.get(name) ?? '').trim() || undefined
    const subject: CsrInput = {
      commonName: commonName.trim(),
      organization: field('organization'),
      organizationalUnit: field('organizationalUnit'),
      country: field('country'),
      stateOrProvince: field('stateOrProvince'),
      locality: field('locality'),
    }
    const external = service.externalCertificates
    if (!external) return
    void run('Generating certificate request…', async () => {
      const pem = await external.createCsr(key.keyId, subject, otp)
      setPreparedCsr({ keyId: key.keyId, pem })
      setChange(undefined)
      setNotice('Certificate request ready.')
    })
  }

  function importCertificate(key: Key, otp: string) {
    const external = service.externalCertificates
    if (!external || !certificateFile) return
    void run('Importing certificate…', async () => {
      if (certificateFile.size + (chainFile?.size ?? 0) > 64 * 1024) {
        throw new Error('The certificate and issuer chain are too large.')
      }
      const input = {
        certificatePem: await certificatePem(certificateFile),
        chainPem: chainFile ? await chainFile.text() : undefined,
        alias,
      }
      const fingerprint = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(input)))
      const operation = `import:${key.keyId}:${btoa(String.fromCharCode(...new Uint8Array(fingerprint)))}`
      const certificate = await mutate(operation, id => external.importCertificate(key.keyId, id, otp, input))
      const history = (key.certificates ?? []).filter(item => item.certificateId !== certificate.certificateId)
      setDetail({ ...key, certificates: [certificate, ...history] })
      setChange(undefined)
      setNotice('Certificate imported.')
    })
  }

  function rename(next: Extract<NonNullable<typeof change>, { action: 'rename-key' | 'rename-certificate' }>, otp: string) {
    void run('Updating alias…', async () => {
      const value = alias.trim()
      if (next.action === 'rename-certificate') {
        const id = next.certificate.certificateId
        await service.renameCertificate(next.key.keyId, id, value, otp)
        setDetail({ ...next.key, certificates: next.key.certificates?.map(cert =>
          cert.certificateId === id ? { ...cert, alias: value } : cert) })
      } else {
        await service.renameKey(next.key.keyId, value, otp)
        setKeys(items => items.map(key => key.keyId === next.key.keyId ? { ...key, alias: value } : key))
        setDetail({ ...next.key, alias: value })
      }
      setChange(undefined)
      setNotice('Alias updated.')
    })
  }

  const history = detail?.certificates ?? []
  return (
    <div className="shell">
      <aside className="sidebar">
        <Brand />
        <nav aria-label="Main navigation">
          <a className={section === 'keys' ? 'nav-current' : 'nav-link'} href="#keys" aria-current={section === 'keys' ? 'page' : undefined}><KeyRound size={19} /> Keys and certificates <ChevronRight size={16} /></a>
          {service.activation && <a className={section === 'signatures' ? 'nav-current' : 'nav-link'} href="#signatures" aria-current={section === 'signatures' ? 'page' : undefined}><Signature size={19} /> Sign digest <ChevronRight size={16} /></a>}
          {service.documents && <a className={section === 'documents' ? 'nav-current' : 'nav-link'} href="#documents" aria-current={section === 'documents' ? 'page' : undefined}><Signature size={19} /> P7M signing <ChevronRight size={16} /></a>}
          {service.documents && <a className={section === 'timestamps' ? 'nav-current' : 'nav-link'} href="#timestamps" aria-current={section === 'timestamps' ? 'page' : undefined}><Clock size={19} /> Timestamp <ChevronRight size={16} /></a>}
          {service.adminUsers && <a className={section === 'settings/users' ? 'nav-current' : 'nav-link'} href="#settings/users" aria-current={section === 'settings/users' ? 'page' : undefined}><ShieldCheck size={19} /> Users <ChevronRight size={16} /></a>}
          {service.serviceAccounts && <a className={section === 'settings/service-accounts' ? 'nav-current' : 'nav-link'} href="#settings/service-accounts" aria-current={section === 'settings/service-accounts' ? 'page' : undefined}><ShieldCheck size={19} /> Service accounts <ChevronRight size={16} /></a>}
          {service.tsaSettings && <a className={section === 'settings/tsa' ? 'nav-current' : 'nav-link'} href="#settings/tsa" aria-current={section === 'settings/tsa' ? 'page' : undefined}><Settings size={19} /> Timestamp settings <ChevronRight size={16} /></a>}
          {service.activation && <a className={section === 'automatic-signing' ? 'nav-current' : 'nav-link'} href="#automatic-signing" aria-current={section === 'automatic-signing' ? 'page' : undefined}><ShieldCheck size={19} /> Automatic signing <ChevronRight size={16} /></a>}
          {service.activation && <a className={section === 'authenticator' ? 'nav-current' : 'nav-link'} href="#authenticator" aria-current={section === 'authenticator' ? 'page' : undefined}><ShieldCheck size={19} /> Authenticator <ChevronRight size={16} /></a>}
        </nav>
        <div className="profile">
          <div className="avatar" aria-hidden="true">{name.slice(0, 2).toUpperCase()}</div>
          <span title={name}>{name}</span>
        </div>
      </aside>
      <main className="workspace" id="keys">
        <header className="topbar">
          <span>Signing Portal</span>
          <div className="topbar-actions">
            <span className="environment"><span />{demo ? 'Local demo' : 'Test environment'}</span>
            <button type="button" className="secondary" disabled={signingOut} onClick={() => void signOut()}>
              <LogOut size={16} aria-hidden="true" /> {demo ? 'Exit demo' : 'Sign out'}
            </button>
          </div>
        </header>
        <div className="content">
          {logoutError && <p className="feedback error" role="alert">{logoutError}</p>}
          {section === 'automatic-signing' && service.activation ? <AutomaticSigningPanel activation={service.activation} /> : section === 'settings/users' && service.adminUsers ? <AdminUsersPanel service={service.adminUsers} /> : section === 'settings/service-accounts' && service.serviceAccounts ? <ServiceAccountsPanel service={service.serviceAccounts} /> : section === 'settings/tsa' && service.tsaSettings ? <TsaSettingsPanel service={service.tsaSettings} /> : section === 'timestamps' && service.documents ? <TimestampPanel timestamp={service.documents.timestamp} /> : section === 'documents' && service.documents ? <DocumentSigningPanel documents={service.documents} keys={keys} loadKey={service.detail} /> : section === 'authenticator' && service.activation ? <AuthenticatorPanel activation={service.activation} account={name} /> : section === 'signatures' && service.activation ? <SigningPanel activation={service.activation} keys={keys} capabilities={capabilities} loadKey={service.detail} /> : <>
          <section className="intro">
            <div>
              <h1>Keys and certificates</h1>
              <p>Generate test keys and manage their certificates.</p>
            </div>
            <button className="primary" disabled={!!busy || !capabilities.length} onClick={() => openChange({ action: 'create', title: 'Generate key' })}><Plus size={19} /> Generate key</button>
          </section>
          {demo && <p className="demo-banner"><ShieldCheck size={17} /> Demo changes are simulated and reset when you reload.</p>}
          {busy && <p className="feedback" role="status">{busy}</p>}
          {notice && <p className="feedback success" role="status">{notice}</p>}
          {error && <p className="feedback error" role="alert">{error}</p>}
          {preparedCsr && <button className="secondary file-button" onClick={() =>
            download(`${preparedCsr.keyId}.csr`, preparedCsr.pem)}><ArrowDownToLine size={16} /> Download CSR</button>}
          {change && <section className="panel signing-panel change-panel">
            <h2>{change.title}</h2>
            {'key' in change && <p>Key <strong>{keyName(change.key)}</strong></p>}
            {change.action === 'rename-certificate' && <p>Certificate <strong>{certificateName(change.certificate)}</strong></p>}
            <form className="signing-form" onSubmit={event => {
              event.preventDefault()
              if (change.action === 'create') {
                if (algorithm) createKey(code, algorithm)
              } else if (change.action === 'issue') issueCertificate(change.key, code)
              else if (change.action === 'csr') createCsr(change.key, code, new FormData(event.currentTarget))
              else if (change.action === 'import') importCertificate(change.key, code)
              else if (change.action === 'rename-key' || change.action === 'rename-certificate') rename(change, code)
              setCode('')
            }}>
              {change.action === 'create' && <label>Key algorithm
                <select value={algorithm} required onChange={event => {
                  setAlgorithm(capabilities.find(profile => profile.algorithm === event.target.value)?.algorithm)
                }}>
                  {capabilities.map(({ algorithm: option }) => <option key={option}>{option}</option>)}
                </select>
              </label>}
              {change.action === 'csr' ? <label>Common Name (CN)
                <input ref={aliasInput} value={commonName} onChange={event => setCommonName(event.target.value)} required maxLength={64} />
              </label> : <label>Alias (optional)
                <input ref={aliasInput} value={alias} onChange={event => setAlias(event.target.value)} />
              </label>}
              {change.action === 'csr' && <details className="csr-subject" key={change.key.keyId}>
                <summary>Subject details (optional)</summary>
                <label>Organization (O)<input name="organization" maxLength={64} /></label>
                <label>Organizational Unit (OU)<input name="organizationalUnit" maxLength={64} /></label>
                <label>Country (C)<input name="country" maxLength={2} pattern="[A-Za-z]{2}" title="Two-letter country code" /></label>
                <label>State or Province (ST)<input name="stateOrProvince" maxLength={128} /></label>
                <label>Locality (L)<input name="locality" maxLength={128} /></label>
              </details>}
              {change.action === 'import' && <>
                <label>CA-issued certificate (PEM or DER)
                  <input type="file" accept=".pem,.crt,.cer,.der" required onChange={event => setCertificateFile(event.target.files?.[0])} />
                </label>
                <label>Issuer chain (optional PEM, direct issuer first)
                  <input type="file" accept=".pem,.crt,.cer" onChange={event => setChainFile(event.target.files?.[0])} />
                </label>
              </>}
              {service.activation && <>
                <CodeField id="change-code" code={code} setCode={setCode} />
                <p>For first-time use, <a href="#authenticator" onClick={() => { setChange(undefined); setCode('') }}>set up your authenticator</a>.</p>
              </>}
              <div className="change-actions">
                <button className="primary" disabled={!!busy}>Confirm operation</button>
                <button type="button" className="secondary" disabled={!!busy} onClick={() => { setChange(undefined); setCode('') }}>Cancel</button>
              </div>
            </form>
          </section>}
          <div className="panels">
            <section className="panel inventory" aria-labelledby="inventory-title">
              <header className="panel-heading">
                <div><h2 id="inventory-title">My keys <span className="count">{keys.length}</span></h2></div>
                <button className="icon-button refresh" aria-label="Refresh list" title="Refresh list" disabled={!!busy} onClick={refresh}><RefreshCw size={17} /></button>
              </header>
              {keys.length ? (
                <div className="table-scroll">
                  <table>
                    <thead><tr><th>Key</th><th>Created on</th><th>Status</th></tr></thead>
                    <tbody>{keys.map(key => (
                      <tr key={key.keyId} className={detail?.keyId === key.keyId ? 'selected' : ''}>
                        <td><button className="key-link" title={key.keyId} disabled={!!busy} aria-pressed={detail?.keyId === key.keyId} onClick={() => void run('Loading key details…', async () => { setDetail(await service.detail(key.keyId)) })}><span className="key-icon"><KeyRound size={16} /></span><span><strong>{keyName(key)}</strong><small>{key.algorithm}</small></span></button></td>
                        <td>{date(key.createdAt)}</td>
                        <td><span className="status"><span />Active</span></td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              ) : <p className="empty">{busy ? 'Loading keys…' : 'No keys to display.'}</p>}
            </section>
            <section className="panel detail" aria-labelledby="detail-title">
              <header className="panel-heading"><h2 id="detail-title">Key details</h2><KeyRound size={18} aria-hidden="true" /></header>
              {detail ? (
                <div className="detail-body">
                  <dl>
                    <div><dt>Alias</dt><dd>{detail.alias || '—'}</dd></div>
                    <div><dt>Identifier</dt><dd><code>{detail.keyId}</code></dd></div>
                    <div><dt>Algorithm</dt><dd>{detail.algorithm}</dd></div>
                    <div><dt>Keystore</dt><dd>{detail.keystoreId}</dd></div>
                  </dl>
                  <div className="change-actions file-button">
                    {detail.publicKey && <button className="secondary" onClick={() => download(`${detail.keyId}-public.pem`, detail.publicKey)}><ArrowDownToLine size={16} /> Public key</button>}
                    <button type="button" className="secondary" disabled={!!busy} onClick={() =>
                      openChange({ action: 'rename-key', title: 'Edit key alias', key: detail })}>Edit key alias</button>
                  </div>
                  <div className="history">
                    <h3>Certificates <span className="count">{history.length}</span></h3>
                    {history.length ? <ul>{history.map(certificate => <CertificateEntry key={certificate.certificateId} certificate={certificate}
                      disabled={!!busy} onRename={() => openChange({
                        action: 'rename-certificate', title: 'Edit certificate alias', key: detail, certificate,
                      })} />)}</ul> : <p>No certificates have been issued for this key.</p>}
                    {service.externalCertificates && <div className="change-actions file-button">
                      <button className="secondary" disabled={!!busy} onClick={() =>
                        openChange({ action: 'csr', title: 'Generate CSR', key: detail })}>Generate CSR</button>
                      <button className="secondary" disabled={!!busy} onClick={() =>
                        openChange({ action: 'import', title: 'Import certificate', key: detail })}>Import certificate</button>
                    </div>}
                    <button className="secondary issue" disabled={!!busy} onClick={() => openChange({ action: 'issue', title: history.length ? 'Renew certificate' : 'Issue certificate', key: detail })}>{history.length ? 'Renew certificate' : 'Issue certificate'} <ArrowRight size={16} /></button>
                  </div>
                </div>
              ) : <p className="empty">Select a key to view its details.</p>}
            </section>
          </div>
          </>}
        </div>
      </main>
    </div>
  )
}
