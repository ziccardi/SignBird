import { ArrowDownToLine } from 'lucide-react'
import { useState } from 'react'
import type { DocumentService, TimestampInput } from './api'
import { digestToBase64 } from './digest'
import { downloadBlob } from './download'

export function TimestampPanel({ timestamp }: { timestamp: DocumentService['timestamp'] }) {
  const [source, setSource] = useState<'file' | 'digest'>('file')
  const [hexDigest, setHexDigest] = useState('')
  const [file, setFile] = useState<File>()
  const [algorithm, setAlgorithm] = useState<TimestampInput['hashAlgorithm']>('SHA-256')
  const [result, setResult] = useState<{ token: Blob; filename: string }>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const digestBytes = algorithm === 'SHA-512' ? 64 : 32
  const clearFeedback = () => {
    setResult(undefined)
    setError('')
  }

  async function create(selected: File | undefined) {
    setBusy(true)
    clearFeedback()
    try {
      const digest = selected
        ? btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest(algorithm, await selected.arrayBuffer()))))
        : digestToBase64(hexDigest.trim(), digestBytes)
      const token = await timestamp({
        digest,
        hashAlgorithm: algorithm,
      })
      setResult({ token, filename: selected ? selected.name + '.tst' : 'digest.tst' })
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : 'Timestamp request failed.')
    } finally {
      setBusy(false)
    }
  }

  return <section className="panel signing-panel">
    <h1>Timestamp</h1>
    <p>Select a file to hash locally or enter an existing digest.</p>
    <form className="signing-form" onSubmit={event => {
      event.preventDefault()
      if (!busy && (source === 'digest' || file)) void create(source === 'file' ? file : undefined)
    }}>
      <label>Input
        <select value={source} disabled={busy} onChange={event => {
          setSource(event.target.value === 'digest' ? 'digest' : 'file')
          setFile(undefined)
          clearFeedback()
        }}>
          <option value="file">File</option>
          <option value="digest">Digest</option>
        </select>
      </label>
      {source === 'file' ?
        <label>File to timestamp
          <input type="file" required disabled={busy} onChange={event => {
            setFile(event.target.files?.[0])
            clearFeedback()
          }} />
        </label>
        : <label>Hexadecimal digest ({digestBytes * 2} characters)
          <input value={hexDigest} required disabled={busy} spellCheck={false} autoComplete="off"
            onChange={event => { setHexDigest(event.target.value); clearFeedback() }} />
        </label>}
      <label>Hash algorithm
        <select value={algorithm} disabled={busy} onChange={event => {
          setAlgorithm(event.target.value === 'SHA-512' ? 'SHA-512' : 'SHA-256')
          clearFeedback()
        }}>
          <option>SHA-256</option>
          <option>SHA-512</option>
        </select>
      </label>
      <button className="primary" disabled={busy || (source === 'file' ? !file : !hexDigest.trim())}>Request timestamp</button>
    </form>
    {busy && <p role="status">Requesting timestamp…</p>}
    {error && <p role="alert" className="feedback error">{error}</p>}
    {result && <button className="secondary" onClick={() => downloadBlob(result.filename, result.token)}>
      <ArrowDownToLine size={16} /> Download timestamp token
    </button>}
  </section>
}
