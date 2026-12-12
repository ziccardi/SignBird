import { ArrowDownToLine, RefreshCw } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { certificateOption, keyOption } from './labels'
import { CodeField } from './authenticator'
import { downloadBlob } from './download'
import type { Certificate, DocumentService, Key, P7mJob, P7mSignatureProfile } from './api'

const statuses: Record<P7mJob['status'], string> = {
  QUEUED: 'Queued',
  AWAITING_APPROVAL: 'Awaiting approval',
  SIGNING_QUEUED: 'Signing queued',
  READY: 'Ready',
  FAILED: 'Processing failed',
  EXPIRED: 'Expired',
}

export function DocumentSigningPanel({ documents, keys, loadKey }: {
  documents: DocumentService
  keys: Key[]
  loadKey: (keyId: string) => Promise<Key>
}) {
  const [jobs, setJobs] = useState<P7mJob[]>([])
  const [selected, setSelected] = useState('')
  const [key, setKey] = useState('')
  const [credential, setCredential] = useState('')
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [profile, setProfile] = useState<P7mSignatureProfile>('CADES_BES')
  const [contentTimestamp, setContentTimestamp] = useState(false)
  const [file, setFile] = useState<File>()
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const fileInput = useRef<HTMLInputElement>(null)
  const approvalForm = useRef<HTMLFormElement>(null)
  const focusApproval = useRef(false)
  const job = jobs.find(item => item.jobId === selected)

  useEffect(() => {
    let active = true
    let timer: number | undefined
    async function refresh() {
      try {
        const list = await documents.list()
        if (active) setJobs(list)
      } catch (error) {
        if (active) setProblem(error instanceof Error ? error.message : 'Refresh failed.')
      } finally {
        if (active) timer = window.setTimeout(refresh, 3000)
      }
    }
    if (!busy) void refresh()
    return () => {
      active = false
      window.clearTimeout(timer)
    }
  }, [documents, busy])

  async function run(action: () => Promise<void>) {
    setBusy(true)
    setProblem('')
    try {
      await action()
    } catch (error) {
      setProblem(error instanceof Error ? error.message : 'Operation failed.')
    } finally {
      setBusy(false)
    }
  }

  function show(item: P7mJob) {
    setJobs(previous => [item, ...previous.filter(existing => existing.jobId !== item.jobId)])
    setSelected(item.jobId)
  }

  useEffect(() => {
    if (focusApproval.current && job?.status === 'AWAITING_APPROVAL') {
      approvalForm.current?.querySelector('input')?.focus()
      focusApproval.current = false
    }
  }, [job])

  function selectOperation(id: string) {
    focusApproval.current = false
    setSelected(id)
    setCode('')
  }

  function openApproval(id: string) {
    if (selected === id) {
      approvalForm.current?.querySelector('input')?.focus()
      return
    }
    selectOperation(id)
    focusApproval.current = true
  }

  async function downloadSignedFile(item: P7mJob) {
    downloadBlob(item.filename + '.p7m', await documents.download(item.jobId))
  }

  return <section>
    <header className="intro">
      <div><h1>Sign a file</h1><p>Upload a file, approve the signature, and download the result when it is ready.</p></div>
      <button className="secondary" disabled={busy} onClick={() => void run(async () => setJobs(await documents.list()))}><RefreshCw size={15} /> Refresh</button>
    </header>
    {problem && <p role="alert" className="feedback error">{problem}</p>}
    {busy && <p role="status" className="feedback">Working…</p>}
    <div className="panels">
      <div className="signing-column">
        <section className="panel signing-panel">
          <h2>Upload a file</h2>
          <form className="signing-form" onSubmit={event => {
            event.preventDefault()
            if (!file || !credential) return
            void run(async () => {
              if (file.size > 10 * 1024 * 1024 || file.size === 0) throw new Error('Upload a non-empty file up to 10 MB.')
              show(await documents.upload(key, credential, file, profile, profile === 'CADES_T' && contentTimestamp))
              setFile(undefined)
              if (fileInput.current) fileInput.current.value = ''
            })
          }}>
            <label>File to sign (max 10 MB)
              <input ref={fileInput} type="file" required onChange={event => setFile(event.target.files?.[0])} />
            </label>
            <label>Key
              <select value={key} required disabled={busy} onChange={event => {
                const id = event.target.value
                setKey(id)
                setCredential('')
                setCertificates([])
                if (id) void run(async () => {
                  const now = Date.now()
                  setCertificates(((await loadKey(id)).certificates ?? []).filter(cert =>
                    Date.parse(cert.notBefore) <= now && now < Date.parse(cert.notAfter)))
                })
              }}>
                <option value="">Select a key</option>
                {keys.map(item => <option key={item.keyId} value={item.keyId}>{keyOption(item, keys)}</option>)}
              </select>
            </label>
            <label>Credential
              <select value={credential} required disabled={busy || !certificates.length} onChange={event => setCredential(event.target.value)}>
                <option value="">Select a certificate</option>
                {certificates.map(cert => <option key={cert.credentialId} value={cert.credentialId}>{certificateOption(cert)}</option>)}
              </select>
            </label>
            <label>Signature profile
              <select value={profile} disabled={busy} onChange={event => {
                setProfile(event.target.value === 'CADES_T' ? 'CADES_T' : 'CADES_BES')
              }}>
                <option value="CADES_BES">CAdES-BES</option>
                <option value="CADES_T">CAdES-T (with timestamp)</option>
              </select>
            </label>
            {profile === 'CADES_T' && <label className="content-timestamp-option">
              <input type="checkbox" checked={contentTimestamp} disabled={busy}
                onChange={event => setContentTimestamp(event.target.checked)} />
              Also timestamp the original file
            </label>}
            <button className="primary" disabled={busy || !credential || !file}>Queue file</button>
          </form>
        </section>
        <section className="panel signing-panel">
          <h2>Operations</h2>
          {jobs.length ? <ul className="signature-list">{jobs.map(item => <li className="operation-entry" key={item.jobId}>
            <button className="secondary" aria-pressed={selected === item.jobId} disabled={busy}
              onClick={() => selectOperation(item.jobId)}><span className="break-value">{item.filename}</span><small>{statuses[item.status]}</small></button>
            {(item.status === 'AWAITING_APPROVAL' || item.status === 'READY') && <div className="operation-actions">
              {item.status === 'AWAITING_APPROVAL' && <button type="button" className="primary" disabled={busy}
                aria-label={`Approve signature for ${item.filename}`} onClick={() => openApproval(item.jobId)}>Approve signature</button>}
              {item.status === 'READY' && <button type="button" className="primary" disabled={busy}
                aria-label={`Download signed file ${item.filename}`} onClick={() => void run(() => downloadSignedFile(item))}>
                <ArrowDownToLine size={16} aria-hidden="true" /> Download signed file
              </button>}
            </div>}
          </li>)}</ul> : <p>No operations.</p>}
        </section>
      </div>
      <section className="panel signing-panel">
        <h2>Operation details</h2>
        {job ? <>
          <dl className="signature-details">
            <div><dt>File</dt><dd>{job.filename}</dd></div>
            <div><dt>Key</dt><dd><code>{job.keyId}</code></dd></div>
            <div><dt>Credential</dt><dd><code>{job.credentialId}</code></dd></div>
            <div><dt>Signature profile</dt><dd>{job.signatureProfile === 'CADES_T' ? 'CAdES-T' : 'CAdES-BES'}</dd></div>
            {job.signatureProfile === 'CADES_T' && <div><dt>Original file timestamp</dt><dd>{job.contentTimestamp ? 'Requested' : 'Not requested'}</dd></div>}
            <div><dt>Algorithm</dt><dd>{job.signatureScheme} · SHA-256</dd></div>
            <div><dt>Status</dt><dd role="status">{statuses[job.status]}</dd></div>
            <div><dt>Expires</dt><dd>{new Date(job.expiresAt).toLocaleString('en-GB')}</dd></div>
          </dl>
          {job.status === 'AWAITING_APPROVAL' && <form ref={approvalForm} className="signing-form" onSubmit={event => {
            event.preventDefault()
            const submitted = code
            setCode('')
            void run(async () => show(await documents.approve(job.jobId, submitted)))
          }}>
            <CodeField id="document-code" code={code} setCode={setCode} />
            <button className="primary" disabled={busy}>Approve signature</button>
            <p>For first-time use, <a href="#authenticator">set up your authenticator</a>.</p>
          </form>}
          {job.status === 'READY' && <button className="primary" disabled={busy}
            onClick={() => void run(() => downloadSignedFile(job))}><ArrowDownToLine size={16} aria-hidden="true" /> Download signed file</button>}
        </> : <p>Select an operation.</p>}
      </section>
    </div>
  </section>
}
