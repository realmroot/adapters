import { describe, expect, it, vi } from 'vitest'
import { createApp } from '../../src/app.js'
import type { AgentPrincipal } from '../../src/core/realmroot-auth.js'
import { createCloudflareAdapter } from '../../src/providers/cloudflare/adapter.js'
import { cloudflareManifest } from '../../src/providers/cloudflare/manifest.js'
import {
  createCloudflareExternalAuthorization,
  createCloudflareOAuthProvider,
} from '../../src/providers/cloudflare/oauth.js'

const resource = 'https://adapters.example/cloudflare'

describe('Cloudflare adapter', () => {
  it('keeps offline access in the provider authorization request', async () => {
    const provider = createCloudflareOAuthProvider({
      clientId: 'client-1',
      clientSecret: 'secret-1',
      redirectUri: 'https://adapters.example/oauth/cloudflare/provider/callback',
      authorizationOrigin: 'https://dash.cloudflare.com',
    })

    const authorization = createCloudflareExternalAuthorization({
      origin: 'https://adapters.example',
      provider,
      credentials: {} as never,
      scopes: ['d1.read'],
    })
    if (!authorization.begin) throw new Error('Cloudflare authorization must define begin().')
    const started = await authorization.begin({
      providerState: 'state-1',
      scopes: ['openid', 'offline_access', 'd1.read'],
      authorizationDetails: [],
    })
    const url = new URL(started.url)

    expect(url.searchParams.get('scope')).toBe('openid offline_access d1.read')
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] advertises Wrangler and cf execution', async () => {
    const { app } = fixture()
    const response = await app.request('/cloudflare')
    await expect(response.json()).resolves.toMatchObject({
      toolIntegrations: [
        { id: 'wrangler', executables: ['wrangler', 'npx', 'pnpm'], protocol: 'cloudflare-api-base' },
        { id: 'cf', executables: ['cf', 'npx', 'pnpm'], protocol: 'cloudflare-api-base' },
      ],
    })
  })

  it('[spec: cloudflare-adapter/cloudflare-wrangler-token-verification] verifies Wrangler with one approved scope', async () => {
    const { app, credential } = fixture({ principal: principal(['dns.write']) })
    const response = await app.request('/cloudflare/user/tokens/verify')
    expect(response.status).toBe(200)
    await expect(response.json()).resolves.toEqual({
      success: true,
      errors: [],
      messages: [],
      result: { id: 'realmroot-agent-authority', status: 'active' },
    })
    expect(credential).toHaveBeenCalledWith('user-1')

    const user = await app.request('/cloudflare/user')
    await expect(user.json()).resolves.toMatchObject({
      success: true,
      result: { id: 'agent-1', email: 'agent-1@agents.realmroot.dev' },
    })
  })

  it('[spec: cloudflare-adapter/cloudflare-wrangler-account-resolution] lists approved accounts as memberships without roles', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/accounts?page=1&per_page=50')
      expect(request.headers.get('authorization')).toBe('Bearer provider-access')
      return Response.json({
        success: true,
        errors: [],
        messages: [],
        result: [{ id: 'account-1', name: 'Realmroot', settings: { enforce_twofactor: false } }],
        result_info: { page: 1, per_page: 50, count: 1, total_count: 1, total_pages: 1 },
      })
    })
    const { app } = fixture({ upstream, principal: principal(['account-settings.read']) })

    const response = await app.request('/cloudflare/memberships?page=1&per_page=50')

    expect(response.status).toBe(200)
    await expect(response.json()).resolves.toEqual({
      success: true,
      errors: [],
      messages: [],
      result: [{ id: 'account-1', status: 'accepted', account: { id: 'account-1', name: 'Realmroot' } }],
      result_info: { page: 1, per_page: 50, count: 1, total_count: 1, total_pages: 1 },
    })
  })

  it('[spec: cloudflare-adapter/cloudflare-wrangler-account-resolution] reports the account authority membership lookup needs', async () => {
    const { app, credential } = fixture({ principal: principal(['dns.write']) })

    const response = await app.request('/cloudflare/memberships')

    expect(response.status).toBe(403)
    expect(response.headers.get('www-authenticate')).toBe(
      'DPoP error="insufficient_scope", scope="account-settings.read"',
    )
    expect(credential).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-wrangler-token-verification] lists accounts with account read authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/accounts?per_page=50')
      expect(request.headers.get('authorization')).toBe('Bearer provider-access')
      return Response.json({ success: true, result: [{ id: 'account-1', name: 'Realmroot' }] })
    })
    const { app } = fixture({ upstream, principal: principal(['account-settings.read']) })
    const response = await app.request('/cloudflare/accounts?per_page=50')
    expect(response.status).toBe(200)
    await expect(response.json()).resolves.toMatchObject({ result: [{ id: 'account-1', name: 'Realmroot' }] })
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-scope-challenge] reports the account authority Wrangler needs', async () => {
    const { app, credential } = fixture({ principal: principal(['dns.read']) })

    const response = await app.request('/cloudflare/accounts')

    expect(response.status).toBe(403)
    expect(response.headers.get('www-authenticate')).toBe(
      'DPoP error="insufficient_scope", scope="account-settings.read"',
    )
    expect(credential).not.toHaveBeenCalled()
  })

  it('publishes protected-resource discovery for proven OAuth scopes', async () => {
    const { app } = fixture()
    const response = await app.request('/.well-known/oauth-protected-resource/cloudflare')
    expect(response.status).toBe(200)
    await expect(response.json()).resolves.toMatchObject({
      resource,
      authorization_servers: ['https://adapters.example/oauth/cloudflare'],
      dpop_bound_access_tokens_required: true,
    })
  })

  it('exchanges the original Agent token and transparently forwards a scoped write without leaking credentials', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/zones/zone-1/dns_records?trace=private')
      expect(request.method).toBe('POST')
      expect(request.headers.get('authorization')).toBe('Bearer provider-access')
      expect(request.headers.get('dpop')).toBeNull()
      expect(request.headers.get('cookie')).toBeNull()
      expect(request.headers.get('x-forwarded-for')).toBeNull()
      expect(request.headers.get('idempotency-key')).toBe('operation-1')
      await expect(request.json()).resolves.toEqual({ type: 'TXT', name: 'proof.example', content: 'ok' })
      return Response.json({ success: true }, { status: 201, headers: { 'CF-Ray': 'ray-1', ETag: 'etag-1' } })
    })
    const { app, audit, credential } = fixture({ upstream })
    const response = await app.request('/cloudflare/zones/zone-1/dns_records?trace=private', {
      method: 'POST',
      headers: {
        authorization: 'DPoP inbound-secret',
        dpop: 'proof-secret',
        cookie: 'session=secret',
        'x-forwarded-for': '127.0.0.1',
        'idempotency-key': 'operation-1',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ type: 'TXT', name: 'proof.example', content: 'ok' }),
    })
    expect(response.status).toBe(201)
    expect(response.headers.get('cf-ray')).toBe('ray-1')
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
    const auditText = JSON.stringify(audit.mock.calls[0]?.[0])
    expect(auditText).toContain('dns-records-for-a-zone-create-dns-record')
    expect(auditText).not.toContain('realmroot-agent-token')
    expect(auditText).not.toContain('provider-access')
    expect(auditText).not.toContain('trace=private')
    expect(auditText).not.toContain('proof.example')
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler service preflight with read authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/accounts/account-1/workers/services/wallet')
      expect(request.method).toBe('GET')
      return Response.json({ success: true, result: { default_environment: { environment: 'production' } } })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.read']) })

    const response = await app.request('/cloudflare/accounts/account-1/workers/services/wallet')

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler service deletion with write authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/accounts/account-1/workers/services/wallet')
      expect(request.method).toBe('DELETE')
      return Response.json({ success: true, result: null })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.write']) })

    const response = await app.request('/cloudflare/accounts/account-1/workers/services/wallet', {
      method: 'DELETE',
    })

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler custom domains with write authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe(
        'https://api.cloudflare.com/client/v4/accounts/account-1/workers/scripts/wallet/domains/records',
      )
      expect(request.method).toBe('PUT')
      await expect(request.json()).resolves.toEqual([{ hostname: 'wallet.example' }])
      return Response.json({ success: true, result: null })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.write']) })

    const response = await app.request('/cloudflare/accounts/account-1/workers/scripts/wallet/domains/records', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify([{ hostname: 'wallet.example' }]),
    })

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler remote preview session creation with write authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/zones/zone-1/workers/edge-preview')
      expect(request.method).toBe('GET')
      return Response.json({ success: true, result: { token: 'preview-token' } })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.write']) })

    const response = await app.request('/cloudflare/zones/zone-1/workers/edge-preview')

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler remote preview upload with write authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe(
        'https://api.cloudflare.com/client/v4/accounts/account-1/workers/scripts/wallet/edge-preview',
      )
      expect(request.method).toBe('POST')
      expect(request.headers.get('cf-preview-upload-config-token')).toBe('preview-session')
      return Response.json({ success: true, result: { preview_token: 'preview-token' } })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.write']) })

    const response = await app.request('/cloudflare/accounts/account-1/workers/scripts/wallet/edge-preview', {
      method: 'POST',
      headers: { 'cf-preview-upload-config-token': 'preview-session' },
      body: 'preview bundle',
    })

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler custom-domain changesets with write authority', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe(
        'https://api.cloudflare.com/client/v4/accounts/account-1/workers/scripts/wallet/domains/changeset?replace_state=true',
      )
      expect(request.method).toBe('POST')
      await expect(request.json()).resolves.toEqual([{ hostname: 'wallet.example' }])
      return Response.json({ success: true, result: { updated: [] } })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-scripts.write']) })

    const response = await app.request(
      '/cloudflare/accounts/account-1/workers/scripts/wallet/domains/changeset?replace_state=true',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify([{ hostname: 'wallet.example' }]),
      },
    )

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('forwards the pinned Wrangler Container list and deployment operations', async () => {
    const operations = [
      ['GET', '/accounts/account-1/containers/me', 'containers.read'],
      ['GET', '/accounts/account-1/containers/applications', 'containers.read'],
      ['POST', '/accounts/account-1/containers/applications', 'containers.write'],
      ['POST', '/accounts/account-1/containers/applications/app-1/rollouts', 'containers.write'],
      ['GET', '/accounts/account-1/containers/dash/applications', 'containers.read'],
      ['GET', '/accounts/account-1/containers/dash/applications/app-1/instances', 'containers.read'],
      ['POST', '/accounts/account-1/containers/registries/registry.example/credentials', 'containers.write'],
    ] as const

    for (const [method, path, scope] of operations) {
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe(`https://api.cloudflare.com/client/v4${path}`)
        expect(request.method).toBe(method)
        return Response.json({ success: true, result: [] })
      })
      const { app, credential } = fixture({ upstream, principal: principal([scope]) })

      const response = await app.request(`/cloudflare${path}`, { method })

      expect(response.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(1)
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards the Wrangler Worker Previews operations', async () => {
    const previews = '/accounts/account-1/workers/workers/worker-1/previews'
    const operations = [
      ['GET', previews, 'workers-scripts.read'],
      ['POST', `${previews}?ignore_base_config=true`, 'workers-scripts.write'],
      ['GET', `${previews}/feature%2Fbranch`, 'workers-tail.read'],
      ['PUT', `${previews}/feature-branch`, 'workers-scripts.write'],
      ['PATCH', `${previews}/feature-branch`, 'workers-scripts.write'],
      ['DELETE', `${previews}/feature-branch`, 'workers-scripts.write'],
      ['GET', `${previews}/feature-branch/deployments`, 'workers-scripts.read'],
      ['POST', `${previews}/feature-branch/deployments`, 'workers-scripts.write'],
      ['GET', `${previews}/feature-branch/deployments/latest`, 'workers-scripts.read'],
      ['PATCH', `${previews}/feature-branch/deployments/latest`, 'workers-scripts.write'],
      ['DELETE', `${previews}/feature-branch/deployments/deployment-1`, 'workers-scripts.write'],
    ] as const

    for (const [method, path, scope] of operations) {
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe(`https://api.cloudflare.com/client/v4${path}`)
        expect(request.method).toBe(method)
        return Response.json({ success: true, result: {} })
      })
      const { app, credential } = fixture({ upstream, principal: principal([scope]) })

      const response = await app.request(`/cloudflare${path}`, {
        method,
        ...(method === 'GET' || method === 'DELETE' ? {} : { body: '{}' }),
      })

      expect(response.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(1)
    }

    const readOnly = fixture({ principal: principal(['workers-scripts.read']) })
    const denied = await readOnly.app.request(`/cloudflare${previews}`, { method: 'POST', body: '{}' })
    expect(denied.status).toBe(403)
    expect(denied.headers.get('www-authenticate')).toBe(
      'DPoP error="insufficient_scope", scope="workers-scripts.write"',
    )
    expect(readOnly.credential).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-scope-challenge] fails closed and reports operation scope alternatives', async () => {
    const unpublished = fixture()
    expect((await unpublished.app.request('/cloudflare/not-an-operation')).status).toBe(404)
    expect(unpublished.credential).not.toHaveBeenCalled()

    const denied = fixture({ principal: principal(['dns.read']) })
    const response = await denied.app.request('/cloudflare/zones/zone-1/dns_records', { method: 'POST' })
    expect(response.status).toBe(403)
    expect(response.headers.get('www-authenticate')).toBe('DPoP error="insufficient_scope", scope="dns.write"')
    expect(denied.credential).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler R2 object uploads with slash-containing keys', async () => {
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe(
        'https://api.cloudflare.com/client/v4/accounts/account-1/r2/buckets/bucket-a/objects/v1/copper.flac',
      )
      expect(request.method).toBe('PUT')
      return Response.json({ success: true, result: null })
    })
    const { app, credential } = fixture({ upstream, principal: principal(['workers-r2.write']) })

    const response = await app.request('/cloudflare/accounts/account-1/r2/buckets/bucket-a/objects/v1/copper.flac', {
      method: 'PUT',
      headers: { 'content-type': 'application/octet-stream' },
      body: 'copper fixture',
    })

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] forwards Wrangler R2 object reads and deletes with slash-containing keys', async () => {
    for (const method of ['GET', 'DELETE'] as const) {
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe(
          'https://api.cloudflare.com/client/v4/accounts/account-1/r2/buckets/bucket-a/objects/v1/copper.flac',
        )
        expect(request.method).toBe(method)
        return Response.json({ success: true, result: null })
      })
      const scope = method === 'GET' ? 'workers-r2.read' : 'workers-r2.write'
      const { app, credential } = fixture({ upstream, principal: principal([scope]) })

      const response = await app.request('/cloudflare/accounts/account-1/r2/buckets/bucket-a/objects/v1/copper.flac', {
        method,
      })

      expect(response.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(1)
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-scope-challenge] refuses R2 object writes without write authority', async () => {
    const upstream = vi.fn(async () => Response.json({ success: true }))
    const { app, credential } = fixture({ upstream, principal: principal(['workers-r2.read']) })

    const response = await app.request('/cloudflare/accounts/account-1/r2/buckets/bucket-a/objects/v1/copper.flac', {
      method: 'PUT',
      body: 'copper fixture',
    })

    expect(response.status).toBe(403)
    expect(response.headers.get('www-authenticate')).toBe('DPoP error="insufficient_scope", scope="workers-r2.write"')
    expect(credential).not.toHaveBeenCalled()
    expect(upstream).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-d1-analytics] forwards the read-only D1 analytics query with account read authority', async () => {
    const query = `query getD1MetricsOverviewQuery($accountTag: string, $filter: ZoneWorkersRequestsFilter_InputObject) {
      viewer {
        accounts(filter: {accountTag: $accountTag}) {
          d1AnalyticsAdaptiveGroups(limit: 10000, filter: $filter) {
            sum { readQueries writeQueries rowsRead rowsWritten }
            dimensions { datetimeHour }
          }
        }
      }
    }`
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/graphql')
      expect(request.method).toBe('POST')
      expect(request.headers.get('authorization')).toBe('Bearer provider-access')
      expect(request.headers.get('dpop')).toBeNull()
      await expect(request.json()).resolves.toMatchObject({ operationName: 'getD1MetricsOverviewQuery' })
      return Response.json({ data: { viewer: { accounts: [{ d1AnalyticsAdaptiveGroups: [] }] } } })
    })
    const { app, credential, audit } = fixture({ upstream, principal: principal(['account-analytics.read']) })

    const response = await app.request('/cloudflare/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        query,
        operationName: 'getD1MetricsOverviewQuery',
        variables: { accountTag: 'account-1' },
      }),
    })

    expect(response.status).toBe(200)
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).toHaveBeenCalledTimes(1)
    const auditText = JSON.stringify(audit.mock.calls[0]?.[0])
    expect(auditText).toContain('wrangler-d1-analytics-graphql')
    expect(auditText).not.toContain('getD1MetricsOverviewQuery')
    expect(auditText).not.toContain('provider-access')
  })

  it('[spec: cloudflare-adapter/cloudflare-d1-analytics] refuses GraphQL mutations and unrelated queries', async () => {
    const upstream = vi.fn(async () => Response.json({ success: true }))
    const { app, credential } = fixture({ upstream, principal: principal(['account-analytics.read']) })

    for (const query of [
      'mutation { viewer { accounts { name } } }',
      'query { zones(filter: {zoneTag: "z"}) { httpRequests1mGroups { count } } }',
      'query { viewer { accounts { name } } }',
      'query { viewer { zones { httpRequests1mGroups { count } } } }',
    ]) {
      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query }),
      })
      expect(response.status).toBe(404)
    }
    expect(credential).not.toHaveBeenCalled()
    expect(upstream).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-d1-analytics] challenges an Agent without account analytics read authority', async () => {
    const upstream = vi.fn(async () => Response.json({ success: true }))
    const { app, credential } = fixture({ upstream, principal: principal(['dns.read']) })

    const response = await app.request('/cloudflare/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'query { viewer { accounts { d1AnalyticsAdaptiveGroups { count } } } }' }),
    })

    expect(response.status).toBe(403)
    expect(response.headers.get('www-authenticate')).toBe(
      'DPoP error="insufficient_scope", scope="account-analytics.read"',
    )
    expect(credential).not.toHaveBeenCalled()
    expect(upstream).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] advertises connectivity directory scopes in protected-resource metadata and manifest', async () => {
    const scopes = ['connectivity-directory.admin', 'connectivity-directory.bind', 'connectivity-directory.read']
    const { app } = fixture()
    const metadata = await app.request('/.well-known/oauth-protected-resource/cloudflare')
    const metadataBody = (await metadata.json()) as { scopes_supported: string[] }
    expect(metadataBody.scopes_supported).toEqual(expect.arrayContaining(scopes))

    const manifest = await app.request('/providers/cloudflare/manifest')
    const manifestBody = (await manifest.json()) as { scopes: Record<string, unknown> }
    for (const scope of scopes) {
      expect(manifestBody.scopes[scope]).toEqual({ providerPermissions: { oauthScope: scope } })
    }

    const provider = createCloudflareOAuthProvider({
      clientId: 'client-1',
      clientSecret: 'secret-1',
      redirectUri: 'https://adapters.example/oauth/cloudflare/provider/callback',
      authorizationOrigin: 'https://dash.cloudflare.com',
    })
    const authorization = createCloudflareExternalAuthorization({
      origin: 'https://adapters.example',
      provider,
      credentials: {} as never,
      scopes: Object.keys(cloudflareManifest.scopes),
    })
    expect(authorization.scopes).toEqual(expect.arrayContaining(scopes))
    if (!authorization.begin) throw new Error('Cloudflare authorization must define begin().')
    const started = await authorization.begin({
      providerState: 'state-1',
      scopes: [...authorization.scopes],
      authorizationDetails: [],
    })
    const requested = new URL(started.url).searchParams.get('scope')?.split(' ') ?? []
    expect(requested).toEqual(expect.arrayContaining(scopes))
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] forwards Connectivity Directory reads with read, bind, or admin authority', async () => {
    for (const scope of [
      'connectivity-directory.read',
      'connectivity-directory.bind',
      'connectivity-directory.admin',
    ]) {
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.method).toBe('GET')
        expect(request.headers.get('authorization')).toBe('Bearer provider-access')
        return Response.json({ success: true, result: [] })
      })
      const { app, credential } = fixture({ upstream, principal: principal([scope]) })

      const list = await app.request('/cloudflare/accounts/account-1/connectivity/directory/services?type=http')
      const get = await app.request('/cloudflare/accounts/account-1/connectivity/directory/services/service-1')

      expect(list.status).toBe(200)
      expect(get.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(2)
      expect(upstream.mock.calls.map(([input]) => String(input))).toEqual([
        'https://api.cloudflare.com/client/v4/accounts/account-1/connectivity/directory/services?type=http',
        'https://api.cloudflare.com/client/v4/accounts/account-1/connectivity/directory/services/service-1',
      ])
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] forwards Connectivity Directory writes with admin authority', async () => {
    for (const [method, suffix, body] of [
      ['POST', '/services', { type: 'http', name: 'service-1' }],
      ['PUT', '/services/service-1', { type: 'http', name: 'service-1' }],
      ['DELETE', '/services/service-1', null],
    ] as const) {
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.method).toBe(method)
        expect(request.headers.get('authorization')).toBe('Bearer provider-access')
        if (body) await expect(request.json()).resolves.toEqual(body)
        return Response.json({ success: true, result: { id: 'service-1' } })
      })
      const { app, credential } = fixture({ upstream, principal: principal(['connectivity-directory.admin']) })

      const response = await app.request(`/cloudflare/accounts/account-1/connectivity/directory${suffix}`, {
        method,
        ...(body ? { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {}),
      })

      expect(response.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(1)
      expect(String(upstream.mock.calls[0]?.[0])).toBe(
        `https://api.cloudflare.com/client/v4/accounts/account-1/connectivity/directory${suffix}`,
      )
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] rejects Connectivity Directory writes without admin authority and challenges missing read authority', async () => {
    for (const scope of ['connectivity-directory.read', 'connectivity-directory.bind']) {
      for (const [method, suffix] of [
        ['POST', '/services'],
        ['PUT', '/services/service-1'],
        ['DELETE', '/services/service-1'],
      ] as const) {
        const upstream = vi.fn(async () => Response.json({ success: true }))
        const { app, credential } = fixture({ upstream, principal: principal([scope]) })

        const response = await app.request(`/cloudflare/accounts/account-1/connectivity/directory${suffix}`, { method })

        expect(response.status).toBe(403)
        expect(response.headers.get('www-authenticate')).toBe(
          'DPoP error="insufficient_scope", scope="connectivity-directory.admin"',
        )
        expect(credential).not.toHaveBeenCalled()
        expect(upstream).not.toHaveBeenCalled()
      }
    }

    for (const scope of ['argotunnel.read', 'workers-scripts.write']) {
      const upstream = vi.fn(async () => Response.json({ success: true }))
      const { app, credential } = fixture({ upstream, principal: principal([scope]) })

      const response = await app.request('/cloudflare/accounts/account-1/connectivity/directory/services')

      expect(response.status).toBe(403)
      expect(response.headers.get('www-authenticate')).toBe(
        'DPoP error="insufficient_scope", scope="connectivity-directory.admin", DPoP error="insufficient_scope", scope="connectivity-directory.bind", DPoP error="insufficient_scope", scope="connectivity-directory.read"',
      )
      expect(credential).not.toHaveBeenCalled()
      expect(upstream).not.toHaveBeenCalled()
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] fails closed when the stored provider credential predates connectivity directory scopes', async () => {
    for (const [scope, method, path] of [
      ['connectivity-directory.read', 'GET', '/cloudflare/accounts/account-1/connectivity/directory/services'],
      ['connectivity-directory.admin', 'POST', '/cloudflare/accounts/account-1/connectivity/directory/services'],
    ] as const) {
      const upstream = vi.fn(async () => Response.json({ success: true }))
      const credential = vi.fn(async () => ({
        subject: 'user-1',
        displayName: 'User One',
        accessToken: 'provider-access',
        refreshToken: 'provider-refresh',
        expiresAt: Date.now() + 300_000,
        scopes: ['argotunnel.read', 'workers-scripts.write'],
        credentialVersion: 1,
      }))
      const adapter = createCloudflareAdapter(
        {
          origin: 'https://adapters.example',
          clientId: 'cloudflare-client',
          clientSecret: 'cloudflare-secret',
          credentialEncryptionKey: 'key',
          authorizationOrigin: 'https://dash.cloudflare.com',
          cloudflareApiOrigin: 'https://api.cloudflare.com/client/v4',
        },
        {
          authenticator: { authenticate: vi.fn(async () => principal([scope])) },
          provider: { refresh: vi.fn() } as never,
          credentials: { credential, replace: vi.fn() } as never,
          audit: vi.fn(async () => undefined),
          fetch: upstream,
        },
      )
      const app = createApp([adapter])

      const response = await app.request(path, {
        method,
        ...(method === 'POST'
          ? {
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ type: 'http', name: 'service-1' }),
            }
          : {}),
      })

      expect(response.status).toBe(403)
      await expect(response.json()).resolves.toMatchObject({
        detail: 'The Cloudflare OAuth grant does not authorize this operation.',
      })
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).not.toHaveBeenCalled()
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] forwards read-only R2 analytics queries with account analytics read authority', async () => {
    for (const dataset of ['r2OperationsAdaptiveGroups', 'r2StorageAdaptiveGroups', 'r2BandwidthUsageAdaptiveGroups']) {
      const query = `query R2Metrics($accountTag: string) {
        viewer {
          accounts(filter: {accountTag: $accountTag}) {
            ${dataset}(limit: 100) { count }
          }
        }
      }`
      const raw = JSON.stringify({
        query,
        operationName: 'R2Metrics',
        variables: { accountTag: 'account-1' },
      })
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe('https://api.cloudflare.com/client/v4/graphql')
        expect(request.method).toBe('POST')
        expect(request.headers.get('authorization')).toBe('Bearer provider-access')
        expect(request.headers.get('dpop')).toBeNull()
        expect(init?.body).toBe(raw)
        return Response.json({ data: { viewer: { accounts: [{ [dataset]: [] }] } } })
      })
      const { app, credential, audit } = fixture({ upstream, principal: principal(['account-analytics.read']) })

      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json', dpop: 'agent-proof' },
        body: raw,
      })

      expect(response.status).toBe(200)
      expect(credential).toHaveBeenCalledWith('user-1')
      expect(upstream).toHaveBeenCalledTimes(1)
      const auditText = JSON.stringify(audit.mock.calls[0]?.[0])
      expect(auditText).toContain('wrangler-d1-analytics-graphql')
      expect(auditText).toContain('account-analytics.read')
      expect(auditText).not.toContain('R2Metrics')
      expect(auditText).not.toContain('accountTag')
      expect(auditText).not.toContain(dataset)
      expect(auditText).not.toContain('provider-access')
      expect(auditText).not.toContain('realmroot-agent-token')
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] forwards read-only Durable Objects analytics queries with account analytics read authority', async () => {
    const datasets = [
      'durableObjectsInvocationsAdaptiveGroups',
      'durableObjectsPeriodicGroups',
      'durableObjectsStorageGroups',
      'durableObjectsSubrequestsAdaptiveGroups',
      'durableObjectsSqlStorageGroups',
    ]
    for (const dataset of datasets) {
      const raw = JSON.stringify({
        query: `query { viewer { accounts { ${dataset}(limit: 100) { count } } } }`,
      })
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe('https://api.cloudflare.com/client/v4/graphql')
        expect(request.headers.get('authorization')).toBe('Bearer provider-access')
        expect(init?.body).toBe(raw)
        return Response.json({ data: { viewer: { accounts: [{ [dataset]: [] }] } } })
      })
      const { app, audit } = fixture({ upstream, principal: principal(['account-analytics.read']) })

      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: raw,
      })

      expect(response.status).toBe(200)
      expect(upstream).toHaveBeenCalledTimes(1)
      const auditText = JSON.stringify(audit.mock.calls[0]?.[0])
      expect(auditText).toContain('wrangler-d1-analytics-graphql')
      expect(auditText).toContain('account-analytics.read')
      expect(auditText).not.toContain(dataset)
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] forwards read-only Workers analytics queries with account analytics read authority', async () => {
    const datasets = ['workersInvocationsAdaptive', 'workersInvocationsScheduled', 'workersSubrequestsAdaptiveGroups']
    for (const dataset of datasets) {
      const raw = JSON.stringify({
        query: `query { viewer { accounts { ${dataset}(limit: 100) { count } } } }`,
      })
      const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = input instanceof Request ? input : new Request(input, init)
        expect(request.url).toBe('https://api.cloudflare.com/client/v4/graphql')
        expect(request.headers.get('authorization')).toBe('Bearer provider-access')
        expect(init?.body).toBe(raw)
        return Response.json({ data: { viewer: { accounts: [{ [dataset]: [] }] } } })
      })
      const { app, audit } = fixture({ upstream, principal: principal(['account-analytics.read']) })

      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: raw,
      })

      expect(response.status).toBe(200)
      expect(upstream).toHaveBeenCalledTimes(1)
      const auditText = JSON.stringify(audit.mock.calls[0]?.[0])
      expect(auditText).toContain('wrangler-d1-analytics-graphql')
      expect(auditText).toContain('account-analytics.read')
      expect(auditText).not.toContain(dataset)
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] forwards combined and aliased allowlisted analytics queries', async () => {
    const raw = JSON.stringify({
      query: `query Combined($accountTag: string) {
        viewer {
          accounts(filter: {accountTag: $accountTag}) {
            hourly: r2StorageAdaptiveGroups(limit: 100) { count }
            ops: r2OperationsAdaptiveGroups(limit: 100) { count }
            durableObjectsInvocationsAdaptiveGroups(limit: 100) { count }
            d1AnalyticsAdaptiveGroups(limit: 100) { count }
          }
        }
      }`,
      operationName: 'Combined',
      variables: { accountTag: 'account-1' },
    })
    const upstream = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      expect(request.url).toBe('https://api.cloudflare.com/client/v4/graphql')
      expect(request.headers.get('authorization')).toBe('Bearer provider-access')
      expect(init?.body).toBe(raw)
      return Response.json({ data: { viewer: { accounts: [{}] } } })
    })
    const { app } = fixture({ upstream, principal: principal(['account-analytics.read']) })

    const response = await app.request('/cloudflare/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: raw,
    })

    expect(response.status).toBe(200)
    expect(upstream).toHaveBeenCalledTimes(1)
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] refuses unlisted datasets, mixed selections, alias smuggling, and fragments', async () => {
    const upstream = vi.fn(async () => Response.json({ success: true }))
    const { app, credential } = fixture({ upstream, principal: principal(['account-analytics.read']) })

    for (const query of [
      'query { viewer { accounts { kvOperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { queueMessageOperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { aiInferenceAdaptiveGroups { count } } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } kvOperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } name } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } __typename } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups: name } } }',
      'query { viewer { accounts { d1AnalyticsAdaptiveGroups: kvOperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { ...AccountFields } } } fragment AccountFields on account { r2OperationsAdaptiveGroups { count } }',
      'query { viewer { accounts { ... on account { r2OperationsAdaptiveGroups { count } } } } }',
      'mutation { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
      'subscription { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
    ]) {
      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query }),
      })
      expect(response.status).toBe(404)
      await expect(response.json()).resolves.toMatchObject({ detail: 'Cloudflare operation is not published.' })
    }
    expect(credential).not.toHaveBeenCalled()
    expect(upstream).not.toHaveBeenCalled()
  })

  it('[spec: cloudflare-adapter/cloudflare-account-analytics] enforces account-analytics.read on both Agent token and provider OAuth grant', async () => {
    const queries = [
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { durableObjectsInvocationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { workersInvocationsAdaptive { count } } } }',
    ]
    for (const query of queries) {
      const upstream = vi.fn(async () => Response.json({ success: true }))
      const { app, credential } = fixture({ upstream, principal: principal(['workers-r2.read']) })

      const response = await app.request('/cloudflare/graphql', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query }),
      })

      expect(response.status).toBe(403)
      expect(response.headers.get('www-authenticate')).toBe(
        'DPoP error="insufficient_scope", scope="account-analytics.read"',
      )
      expect(credential).not.toHaveBeenCalled()
      expect(upstream).not.toHaveBeenCalled()
    }

    const upstream = vi.fn(async () => Response.json({ success: true }))
    const audit = vi.fn(async (_record: Record<string, unknown>) => undefined)
    const credential = vi.fn(async () => ({
      subject: 'user-1',
      displayName: 'User One',
      accessToken: 'provider-access',
      refreshToken: 'provider-refresh',
      expiresAt: Date.now() + 300_000,
      scopes: ['workers-r2.read'],
      credentialVersion: 1,
    }))
    const adapter = createCloudflareAdapter(
      {
        origin: 'https://adapters.example',
        clientId: 'cloudflare-client',
        clientSecret: 'cloudflare-secret',
        credentialEncryptionKey: 'key',
        authorizationOrigin: 'https://dash.cloudflare.com',
        cloudflareApiOrigin: 'https://api.cloudflare.com/client/v4',
      },
      {
        authenticator: { authenticate: vi.fn(async () => principal(['account-analytics.read'])) },
        provider: { refresh: vi.fn() } as never,
        credentials: { credential, replace: vi.fn() } as never,
        audit,
        fetch: upstream,
      },
    )
    const app = createApp([adapter])

    const response = await app.request('/cloudflare/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }' }),
    })

    expect(response.status).toBe(403)
    await expect(response.json()).resolves.toMatchObject({
      detail: 'The Cloudflare OAuth grant does not authorize this operation.',
    })
    expect(credential).toHaveBeenCalledWith('user-1')
    expect(upstream).not.toHaveBeenCalled()
  })
})

function fixture(options: { upstream?: typeof fetch; principal?: AgentPrincipal } = {}) {
  const audit = vi.fn(async (_record: Record<string, unknown>) => undefined)
  const credential = vi.fn(async () => ({
    subject: 'user-1',
    displayName: 'User One',
    accessToken: 'provider-access',
    refreshToken: 'provider-refresh',
    expiresAt: Date.now() + 300_000,
    scopes: [...(options.principal?.scopes ?? new Set(['dns.write']))],
    credentialVersion: 1,
  }))
  const adapter = createCloudflareAdapter(
    {
      origin: 'https://adapters.example',
      clientId: 'cloudflare-client',
      clientSecret: 'cloudflare-secret',
      credentialEncryptionKey: 'key',
      authorizationOrigin: 'https://dash.cloudflare.com',
      cloudflareApiOrigin: 'https://api.cloudflare.com/client/v4',
    },
    {
      authenticator: { authenticate: vi.fn(async () => options.principal ?? principal(['dns.write'])) },
      provider: { refresh: vi.fn() } as never,
      credentials: { credential, replace: vi.fn() } as never,
      audit,
      fetch: options.upstream ?? vi.fn(async () => Response.json({ success: true })),
    },
  )
  return { app: createApp([adapter]), audit, credential }
}

function principal(scopes: string[]): AgentPrincipal {
  return {
    subjectToken: 'realmroot-agent-token',
    subject: 'user-1',
    issuer: 'https://id.example/api/auth',
    actor: { issuer: 'https://id.example/api/auth', subject: 'agent-1', profile: 'ai_agent' },
    scopes: new Set(scopes),
    connectionId: 'connection-1',
    authorizationDetails: [],
  }
}
