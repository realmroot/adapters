import type { Hono } from 'hono'
import type { AdapterEnv, AdapterModule } from '../../core/adapter.js'
import { forbidden, HttpProblem, insufficientScope } from '../../core/problem.js'
import type { RealmrootAuthenticator } from '../../core/realmroot-auth.js'
import type { CloudflareAdapterConfig } from './config.js'
import { readAccountAnalyticsQuery } from './graphql.js'
import { cloudflareManifest } from './manifest.js'
import type { CloudflareCredential, CloudflareOAuthProvider, D1CloudflareCredentials } from './oauth.js'
import { type CloudflareOperation, cloudflareOperations } from './operation-permissions.js'

type Operation = CloudflareOperation
type CloudflareAccountPage = { result: { id: string; name: string }[] } & Record<string, unknown>

export type CloudflareAdapterDependencies = {
  authenticator: RealmrootAuthenticator
  provider: CloudflareOAuthProvider
  credentials: D1CloudflareCredentials
  audit: (record: Record<string, unknown>) => Promise<void>
  fetch?: typeof fetch
}

const operationIndex = buildOperationIndex(cloudflareOperations)
const removedRequestHeaders = new Set([
  'authorization',
  'dpop',
  'cookie',
  'host',
  'connection',
  'proxy-connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
  'forwarded',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
])
const removedResponseHeaders = new Set([
  'set-cookie',
  'connection',
  'proxy-connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
])

export function createCloudflareAdapter(
  config: CloudflareAdapterConfig,
  dependencies: CloudflareAdapterDependencies,
): AdapterModule {
  const resource = `${config.origin}/cloudflare`
  const issuer = `${config.origin}/oauth/cloudflare`
  const request = dependencies.fetch ?? fetch
  return {
    id: 'cloudflare',
    register(app) {
      registerRoutes(app)
    },
  }

  function registerRoutes(app: Hono<AdapterEnv>) {
    app.get('/providers/cloudflare/manifest', (c) => c.json(cloudflareManifest))
    app.get('/.well-known/oauth-protected-resource/cloudflare', (c) =>
      c.json({
        resource,
        authorization_servers: [issuer],
        scopes_supported: Object.keys(cloudflareManifest.scopes).sort(),
        bearer_methods_supported: [],
        dpop_bound_access_tokens_required: true,
      }),
    )
    app.get('/cloudflare', (c) =>
      c.json(
        {
          resource,
          serviceDescription: `${resource}/openapi.json`,
          authorizationModel: 'external',
          toolIntegrations: [
            { id: 'wrangler', executables: ['wrangler', 'npx', 'pnpm'], protocol: 'cloudflare-api-base' },
            { id: 'cf', executables: ['cf', 'npx', 'pnpm'], protocol: 'cloudflare-api-base' },
          ],
        },
        200,
        {
          Link: `<${resource}/openapi.json>; rel="service-desc"; type="application/vnd.oai.openapi+json"`,
        },
      ),
    )
    app.get('/cloudflare/user/tokens/verify', async (c) => {
      const principal = await dependencies.authenticator.authenticate(c.req.raw, resource)
      const requiredScope = [...principal.scopes].sort().find((scope) => scope in cloudflareManifest.scopes)
      if (!requiredScope) throw forbidden('The Agent token has no approved Cloudflare scope for CLI verification.')
      const provider = await credential(principal.subject)
      if (!provider.scopes.includes(requiredScope))
        throw forbidden('The Cloudflare OAuth grant does not authorize CLI verification.')
      await dependencies.audit({
        event: 'provider.operation',
        requestId: c.get('requestId'),
        provider: 'cloudflare',
        operationId: 'wrangler-token-verification',
        method: 'GET',
        pathTemplate: '/user/tokens/verify',
        scope: requiredScope,
        originatingPrincipal: { issuer: principal.actor.issuer, subject: principal.actor.subject },
        providerActor: { type: 'oauth_delegated_user' },
        identityLevel: 'provider-delegated',
        result: { status: 200 },
        occurredAt: new Date().toISOString(),
      })
      return c.json({
        success: true,
        errors: [],
        messages: [],
        result: { id: 'realmroot-agent-authority', status: 'active' },
      })
    })
    app.get('/cloudflare/user', async (c) => {
      const principal = await dependencies.authenticator.authenticate(c.req.raw, resource)
      const requiredScope = [...principal.scopes].sort().find((scope) => scope in cloudflareManifest.scopes)
      if (!requiredScope) throw forbidden('The Agent token has no approved Cloudflare authority for CLI identity.')
      const provider = await credential(principal.subject)
      if (!provider.scopes.includes(requiredScope))
        throw forbidden('The Cloudflare OAuth grant does not authorize CLI identity.')
      return c.json({
        success: true,
        errors: [],
        messages: [],
        result: {
          id: principal.actor.subject,
          email: `${principal.actor.subject}@agents.realmroot.dev`,
        },
      })
    })
    app.get('/cloudflare/accounts', async (c) => {
      const response = await accounts(c.req.raw)
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: sanitizedHeaders(response.headers, removedResponseHeaders),
      })
    })
    app.get('/cloudflare/memberships', async (c) => {
      const response = await accounts(c.req.raw)
      if (!response.ok) {
        return new Response(response.body, {
          status: response.status,
          statusText: response.statusText,
          headers: sanitizedHeaders(response.headers, removedResponseHeaders),
        })
      }
      const page = (await response.json()) as CloudflareAccountPage
      return c.json({
        ...page,
        result: page.result.map((account) => ({
          id: account.id,
          status: 'accepted',
          account: { id: account.id, name: account.name },
        })),
      })
    })
    app.post('/cloudflare/graphql', async (c) => {
      const query = await readAccountAnalyticsQuery(c.req.raw)
      if (query === null)
        throw new HttpProblem(404, 'about:blank', 'Not Found', 'Cloudflare operation is not published.')
      const principal = await dependencies.authenticator.authenticate(c.req.raw, resource)
      if (query.scopes.some((scope) => !principal.scopes.has(scope)))
        throw insufficientScope('The Agent token does not authorize this Cloudflare operation.', [query.scopes])
      const provider = await credential(principal.subject)
      if (query.scopes.some((scope) => !provider.scopes.includes(scope)))
        throw forbidden('The Cloudflare OAuth grant does not authorize this operation.')
      const upstream = new URL(config.cloudflareApiOrigin)
      upstream.pathname = `${upstream.pathname.replace(/\/$/, '')}/graphql`
      const headers = sanitizedHeaders(c.req.raw.headers, removedRequestHeaders)
      headers.set('authorization', `Bearer ${provider.accessToken}`)
      const startedAt = Date.now()
      const response = await request(upstream, {
        method: 'POST',
        headers,
        body: query.body,
        redirect: 'manual',
        signal: AbortSignal.timeout(15_000),
      } as RequestInit & { duplex?: 'half' })
      await dependencies.audit({
        event: 'provider.operation',
        requestId: c.get('requestId'),
        provider: 'cloudflare',
        operationId: 'wrangler-d1-analytics-graphql',
        method: 'POST',
        pathTemplate: '/graphql',
        scope: query.scopes.join(' '),
        originatingPrincipal: { issuer: principal.actor.issuer, subject: principal.actor.subject },
        providerActor: { type: 'oauth_delegated_user' },
        identityLevel: 'provider-delegated',
        result: {
          status: response.status,
          ...(response.headers.get('cf-ray') ? { cfRay: response.headers.get('cf-ray') } : {}),
        },
        durationMs: Date.now() - startedAt,
        occurredAt: new Date().toISOString(),
      })
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: sanitizedHeaders(response.headers, removedResponseHeaders),
      })
    })
    app.all('/cloudflare/*', async (c) => {
      if (c.req.path === '/cloudflare/openapi.json') return c.notFound()
      const suffix = c.req.path.slice('/cloudflare'.length)
      const operation = matchOperation(c.req.method, suffix)
      if (!operation) throw new HttpProblem(404, 'about:blank', 'Not Found', 'Cloudflare operation is not published.')
      const principal = await dependencies.authenticator.authenticate(c.req.raw, resource)
      const requiredScope = operation.scopes.find((scope) => principal.scopes.has(scope))
      if (!requiredScope) {
        throw insufficientScope(
          'The Agent token does not authorize this Cloudflare operation.',
          operation.scopes.map((scope) => [scope]),
        )
      }
      const provider = await credential(principal.subject)
      if (!provider.scopes.includes(requiredScope))
        throw forbidden('The Cloudflare OAuth grant does not authorize this operation.')

      const upstream = new URL(config.cloudflareApiOrigin)
      upstream.pathname = `${new URL(config.cloudflareApiOrigin).pathname.replace(/\/$/, '')}${suffix}`
      upstream.search = new URL(c.req.url).search
      const headers = sanitizedHeaders(c.req.raw.headers, removedRequestHeaders)
      headers.set('authorization', `Bearer ${provider.accessToken}`)
      const body = bodyFor(c.req.raw)
      const startedAt = Date.now()
      const response = await request(upstream, {
        method: c.req.method,
        headers,
        ...(body ? { body } : {}),
        ...(body instanceof ReadableStream ? { duplex: 'half' as const } : {}),
        redirect: 'manual',
        signal: AbortSignal.timeout(15_000),
      } as RequestInit & { duplex?: 'half' })
      await dependencies.audit({
        event: 'provider.operation',
        requestId: c.get('requestId'),
        provider: 'cloudflare',
        operationId: operation.operationId,
        method: operation.method,
        pathTemplate: operation.path,
        scope: requiredScope,
        originatingPrincipal: { issuer: principal.actor.issuer, subject: principal.actor.subject },
        providerActor: { type: 'oauth_delegated_user' },
        identityLevel: 'provider-delegated',
        result: {
          status: response.status,
          ...(response.headers.get('cf-ray') ? { cfRay: response.headers.get('cf-ray') } : {}),
        },
        durationMs: Date.now() - startedAt,
        occurredAt: new Date().toISOString(),
      })
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: sanitizedHeaders(response.headers, removedResponseHeaders),
      })
    })
  }

  async function accounts(inbound: Request) {
    const principal = await dependencies.authenticator.authenticate(inbound, resource)
    const requiredScope = 'account-settings.read'
    if (!principal.scopes.has(requiredScope))
      throw insufficientScope(`The Agent token does not authorize ${requiredScope}.`, [[requiredScope]])
    const provider = await credential(principal.subject)
    if (!provider.scopes.includes(requiredScope))
      throw forbidden('The Cloudflare OAuth grant does not authorize account discovery.')
    const upstream = new URL(config.cloudflareApiOrigin)
    upstream.pathname = `${upstream.pathname.replace(/\/$/, '')}/accounts`
    upstream.search = new URL(inbound.url).search
    return request(upstream, {
      headers: { authorization: `Bearer ${provider.accessToken}` },
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    })
  }

  async function credential(subject: string) {
    const current = await dependencies.credentials.credential(subject)
    if (current.expiresAt > Date.now() + 30_000) return current
    const token = await dependencies.provider.refresh(current.refreshToken)
    if (!(await dependencies.credentials.replace(current, token))) {
      return dependencies.credentials.credential(subject)
    }
    return {
      ...current,
      ...token,
      credentialVersion: current.credentialVersion + 1,
    } satisfies CloudflareCredential
  }
}

function buildOperationIndex(operations: readonly Operation[]) {
  const result = new Map<string, Map<string, Operation>>()
  for (const operation of operations) {
    const method = result.get(operation.method) ?? new Map<string, Operation>()
    const signature = operation.path
      .split('/')
      .map((segment) => (segment.startsWith('{') && segment.endsWith('}') ? '{}' : segment))
      .join('/')
    if (method.has(signature)) throw new Error(`Ambiguous Cloudflare route template: ${operation.method} ${signature}`)
    method.set(signature, operation)
    result.set(operation.method, method)
  }
  return result
}

// Wrangler passes R2 object keys containing "/" unencoded, so a nested key such
// as objects/v1/copper.flac adds path segments beyond the published template's
// single {object_key} parameter. Match that trailing parameter across the
// remaining segments so a nested key still resolves to the published R2 object
// operation instead of failing closed as unpublished.
const r2ObjectKeyPath = '/r2/buckets/{bucket_name}/objects/{object_key}'

function matchOperation(method: string, path: string) {
  const index = operationIndex.get(method.toUpperCase())
  if (!index) return undefined
  const segments = path.split('/')
  for (const [signature, operation] of index) {
    const candidate = signature.split('/')
    if (candidate.length !== segments.length) continue
    if (candidate.every((segment, position) => segment === '{}' || segment === segments[position])) return operation
  }
  for (const [signature, operation] of index) {
    if (!operation.path.endsWith(r2ObjectKeyPath)) continue
    const candidate = signature.split('/')
    if (segments.length < candidate.length) continue
    const trailingParameter = candidate.length - 1
    if (
      candidate
        .slice(0, trailingParameter)
        .every((segment, position) => segment === '{}' || segment === segments[position])
    ) {
      return operation
    }
  }
  return undefined
}

function sanitizedHeaders(source: Headers, removed: ReadonlySet<string>) {
  const result = new Headers()
  for (const [name, value] of source) {
    if (!removed.has(name.toLowerCase())) result.append(name, value)
  }
  return result
}

function bodyFor(request: Request) {
  return request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body
}
