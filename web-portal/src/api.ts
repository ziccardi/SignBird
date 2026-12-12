import createClient from 'openapi-fetch'
import type { components, paths } from './api.generated'

export type Key = components['schemas']['Key']
export type KeyCapability = components['schemas']['KeyCapability']
export type KeyAlgorithm = components['schemas']['KeyAlgorithm']
export type DigestInput = Pick<SignatureRequest, 'credentialId' | 'digest' | 'hashAlgorithm' | 'signatureScheme'>
export type TimestampInput = components['schemas']['CreateDigestTimestampRequest']
export type CsrInput = components['schemas']['CreateCsrRequest']
export type Certificate = components['schemas']['Certificate']
export type P7mSignatureProfile = components['schemas']['P7mSignatureProfile']
export type P7mJob = components['schemas']['P7mJob']

export interface DocumentService {
  timestamp(input: TimestampInput): Promise<Blob>
  list(): Promise<P7mJob[]>
  upload(keyId: string, credentialId: string, file: File, signatureProfile: P7mSignatureProfile, contentTimestamp: boolean): Promise<P7mJob>
  approve(jobId: string, code: string): Promise<P7mJob>
  download(jobId: string): Promise<Blob>
}

export type SignatureRequest = components['schemas']['SignatureRequest']

export type AutomaticSigningAuthorization = components['schemas']['AutomaticSigningAuthorization']
export type AuthorizationUpdate = components['schemas']['UpdateAutomaticSigningAuthorization']

export interface ActivationService {
  listAuthorizations(): Promise<AutomaticSigningAuthorization[]>
  updateAuthorization(grantId: string, input: AuthorizationUpdate): Promise<AutomaticSigningAuthorization>
  status(): Promise<{ enabled: boolean }>
  enroll(): Promise<{ secret: string }>
  confirm(code: string): Promise<{ enabled: boolean }>
  list(): Promise<SignatureRequest[]>
  create(input: DigestInput, code: string): Promise<SignatureRequest>
}

type ImportCertificate = components['schemas']['ImportCertificateRequest']

export type TsaSettings = components['schemas']['TsaSettings']

export interface TsaSettingsService {
  get(): Promise<TsaSettings>
  update(url: string): Promise<TsaSettings>
}

export interface AdminUsersService {
  list(offset: number): Promise<components['schemas']['AdminUserPage']>
  resetOtp(userId: string): Promise<void>
}

export interface ServiceAccountsService {
  list(): Promise<components['schemas']['ServiceAccountInventory']>
  create(input: components['schemas']['CreateServiceAccountRequest']): Promise<components['schemas']['CreatedServiceAccount']>
}

export interface KeyService {
  tsaSettings?: TsaSettingsService
  adminUsers?: AdminUsersService
  serviceAccounts?: ServiceAccountsService
  externalCertificates?: {
    createCsr(keyId: string, subject: CsrInput, code: string): Promise<string>
    importCertificate(keyId: string, requestId: string, code: string, certificate: ImportCertificate): Promise<Certificate>
  }
  activation?: ActivationService
  documents?: DocumentService
  capabilities(): Promise<KeyCapability[]>
  list(): Promise<Key[]>
  detail(keyId: string): Promise<Key>
  create(requestId: string, code: string, algorithm: KeyAlgorithm, alias: string): Promise<Key>
  issue(keyId: string, requestId: string, code: string, alias: string): Promise<Certificate>
  renameKey(keyId: string, alias: string, code: string): Promise<void>
  renameCertificate(keyId: string, certificateId: string, alias: string, code: string): Promise<void>
}

function read<T>(result: { data?: T; error?: { message: string }; response: Response }): T {
  if (result.data !== undefined) return result.data
  if (result.response.status === 401) {
    throw new Error('Unauthorized session. Sign in again and check that the token includes the API audience.')
  }
  if (result.response.status >= 500 && typeof result.error !== 'object') {
    throw new Error('API Service is unreachable. Check that the SignBird services are running.')
  }
  throw new Error(result.error?.message || `Operation failed (HTTP ${result.response.status}).`)
}

function readCSC<T>(result: { data?: T; error?: components['schemas']['CscError']; response: Response }): T {
  if (result.error?.error === 'insufficient_scope') {
    throw new Error('CSC signing requires the service scope. Sign out and sign in again after it is enabled in Keycloak.')
  }
  return read({ ...result, error: result.error && { message: result.error.error_description } })
}

const hashOids = { 'SHA-256': '2.16.840.1.101.3.4.2.1', 'SHA-512': '2.16.840.1.101.3.4.2.3' } as const
const signatureOids = {
  'RSASSA-PKCS1-v1_5': { 'SHA-256': '1.2.840.113549.1.1.11', 'SHA-512': '1.2.840.113549.1.1.13' },
  ECDSA: { 'SHA-256': '1.2.840.10045.4.3.2', 'SHA-512': '1.2.840.10045.4.3.4' },
} as const

export function connectApi(getToken: () => Promise<string>, isAdministrator = false): KeyService {
  const client = createClient<paths>({ redirect: 'error' })
  client.use({
    async onRequest({ request }) {
      request.headers.set('Authorization', `Bearer ${await getToken()}`)
      return request
    },
  })

  return {
    adminUsers: isAdministrator ? {
      async list(offset) {
        return read(await client.GET('/v1/admin/users', { params: { query: { offset } }, cache: 'no-store' }))
      },
      async resetOtp(userId) {
        const result = await client.DELETE('/v1/admin/users/{userId}/otp', { params: { path: { userId } }, cache: 'no-store' })
        if (!result.response.ok) read(result)
      },
    } : undefined,
    serviceAccounts: isAdministrator ? {
      async list() {
        return read(await client.GET('/v1/admin/service-accounts', { cache: 'no-store' }))
      },
      async create(input) {
        return read(await client.POST('/v1/admin/service-accounts', { body: input, cache: 'no-store' }))
      },
    } : undefined,
    tsaSettings: isAdministrator ? {
      async get() {
        return read(await client.GET('/v1/settings/tsa'))
      },
      async update(url) {
        return read(await client.PUT('/v1/settings/tsa', { body: { url } }))
      },
    } : undefined,
    externalCertificates: {
      async createCsr(keyId, subject, code) {
        const result = read(await client.POST('/v1/keys/{keyId}/csr', {
          params: { path: { keyId }, header: { 'X-TOTP-Code': code } },
          body: subject,
        }))
        return result.csrPem
      },
      async importCertificate(keyId, requestId, code, certificate) {
        return read(await client.POST('/v1/keys/{keyId}/certificates', {
          params: { path: { keyId }, header: { 'Idempotency-Key': requestId, 'X-TOTP-Code': code } },
          body: certificate,
        }))
      },
    },
    documents: {
      async timestamp(input) {
        return read(await client.POST('/v1/timestamps/digest', {
          body: input,
          parseAs: 'blob',
        }))
      },
      async list() {
        return read(await client.GET('/v1/signatures/p7m'))
      },
      async upload(keyId, credentialId, file, signatureProfile, contentTimestamp) {
        return read(await client.POST('/v1/signatures/p7m', {
          body: { keyId, credentialId, file: file.name, signatureProfile, contentTimestamp },
          bodySerializer(body) {
            const form = new FormData()
            form.append('keyId', body.keyId)
            form.append('credentialId', body.credentialId)
            form.append('signatureProfile', signatureProfile)
            form.append('contentTimestamp', String(contentTimestamp))
            form.append('file', file)
            return form
          },
        }))
      },
      async approve(jobId, code) {
        return read(await client.POST('/v1/signatures/p7m/{jobId}/approve', {
          params: { path: { jobId } },
          body: { code },
        }))
      },
      async download(jobId) {
        return read(await client.GET('/v1/signatures/p7m/{jobId}/download', {
          params: { path: { jobId } },
          parseAs: 'blob',
        }))
      },
    },
    activation: {
      async listAuthorizations() {
        return read(await client.GET('/v1/automatic-signing/authorizations', { cache: 'no-store' }))
      },
      async updateAuthorization(grantId, input) {
        return read(await client.PUT('/v1/automatic-signing/authorizations/{grantId}', {
          params: { path: { grantId } }, body: input, cache: 'no-store',
        }))
      },
      async status() {
        return read(await client.GET('/v1/activation/totp'))
      },
      async enroll() {
        return read(await client.POST('/v1/activation/totp'))
      },
      async confirm(code) {
        return read(await client.POST('/v1/activation/totp/confirm', { body: { code } }))
      },
      async list() {
        return read(await client.GET('/v1/signatures/digest'))
      },
      async create(input, code) {
        const digest = {
          credentialID: input.credentialId,
          hashes: [input.digest],
          hashAlgorithmOID: hashOids[input.hashAlgorithm],
        }
        const { SAD } = readCSC(await client.POST('/csc/v2/credentials/authorize', {
          body: { ...digest, numSignatures: 1, authData: [{ id: 'OTP', value: code }] },
        }))
        const result = await client.POST('/csc/v2/signatures/signHash', {
          body: { ...digest, SAD, signAlgo: signatureOids[input.signatureScheme][input.hashAlgorithm] },
        })
        readCSC(result)
        const requestId = result.response.headers.get('X-SignBird-Request-Id')
        try {
          if (!requestId) throw new Error('Missing signature history identifier.')
          return read(await client.GET('/v1/signatures/digest/{requestId}', {
            params: { path: { requestId } }, cache: 'no-store',
          }))
        } catch {
          throw new Error('The digest was signed. Refresh requests to load its history entry.')
        }
      },
    },
    async list() {
      return read(await client.GET('/v1/keys'))
    },
    async capabilities() {
      return read(await client.GET('/v1/keys/capabilities'))
    },
    async detail(keyId) {
      return read(await client.GET('/v1/keys/{keyId}', { params: { path: { keyId } } }))
    },
    async create(requestId, code, algorithm, alias) {
      return read(await client.POST('/v1/keys', {
        params: { header: { 'Idempotency-Key': requestId, 'X-TOTP-Code': code } },
        body: { keystoreId: 'pkcs12-test', algorithm, alias },
      }))
    },
    async issue(keyId, requestId, code, alias) {
      return read(await client.POST('/v1/certificates', {
        params: { header: { 'Idempotency-Key': requestId, 'X-TOTP-Code': code } },
        body: { keyId, alias },
      }))
    },
    async renameKey(keyId, alias, code) {
      const result = await client.PATCH('/v1/keys/{keyId}', {
        params: { path: { keyId }, header: { 'X-TOTP-Code': code } },
        body: { alias },
      })
      if (!result.response.ok) read(result)
    },
    async renameCertificate(keyId, certificateId, alias, code) {
      const result = await client.PATCH('/v1/keys/{keyId}/certificates/{certificateId}', {
        params: { path: { keyId, certificateId }, header: { 'X-TOTP-Code': code } },
        body: { alias },
      })
      if (!result.response.ok) read(result)
    },
  }
}
