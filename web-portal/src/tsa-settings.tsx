import { useEffect, useState } from 'react'
import type { TsaSettings, TsaSettingsService } from './api'

export function TsaSettingsPanel({ service }: { service: TsaSettingsService }) {
  const [settings, setSettings] = useState<TsaSettings>()
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    let active = true
    void service.get().then(value => {
      if (active) {
        setSettings(value)
        setUrl(value.url)
      }
    }).catch(problem => {
      if (active) setError(problem instanceof Error ? problem.message : 'Settings could not be loaded.')
    }).finally(() => {
      if (active) setBusy(false)
    })
    return () => { active = false }
  }, [service])

  async function save() {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const updated = await service.update(url)
      setSettings(updated)
      setNotice('Timestamp settings saved.')
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : 'Settings could not be saved.')
    } finally {
      setBusy(false)
    }
  }

  return <section className="panel signing-panel">
    <h1>Timestamp settings</h1>
    {busy && <p role="status">{settings ? 'Saving…' : 'Loading…'}</p>}
    {error && <p role="alert" className="feedback error">{error}</p>}
    {notice && <p role="status" className="feedback success">{notice}</p>}
    {settings && <>
      <dl>
        <div><dt>Active TSA URL</dt><dd>{settings.url || 'Not configured'}</dd></div>
        <div><dt>Deployment default</dt><dd>{settings.defaultUrl || 'Not configured'}</dd></div>
      </dl>
      <form className="signing-form" onSubmit={event => {
        event.preventDefault()
        if (!busy) void save()
      }}>
        <label>TSA URL
          <select value={url} disabled={busy} onChange={event => { setUrl(event.target.value); setNotice('') }}>
            <option value="">Use deployment default</option>
            {settings.allowedUrls.map(endpoint => <option key={endpoint}>{endpoint}</option>)}
          </select>
        </label>
        <button className="primary" disabled={busy}>Save settings</button>
      </form>
    </>}
  </section>
}
