import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { cloudflareOperations } from '../../src/providers/cloudflare/operation-permissions.js'

const root = resolve(import.meta.dirname, '../..')

describe('generated Cloudflare OpenAPI', () => {
  it('pins sources and partitions every official operation into one published route or explicit exclusion', async () => {
    const [source, catalog, exclusions, openapi, wranglerCompatibility] = await Promise.all([
      json('providers/cloudflare/source.json'),
      json('providers/cloudflare/oauth-scopes.json'),
      json('providers/cloudflare/exclusions.json'),
      json('public/cloudflare/openapi.json'),
      json('providers/cloudflare/wrangler-compatibility-operations.json'),
    ])
    expect(source.commit).toMatch(/^[a-f0-9]{40}$/)
    expect(source.openapiSha256).toMatch(/^[a-f0-9]{64}$/)
    expect(catalog.sha256).toBe(createHash('sha256').update(JSON.stringify(catalog.scopes)).digest('hex'))
    expect(cloudflareOperations).toHaveLength(2708)
    expect(exclusions.operations).toHaveLength(600)
    const additiveCompatibilityOperations = wranglerCompatibility.operations.filter(
      (operation: { officialOperationId?: string }) => !operation.officialOperationId,
    )
    expect(cloudflareOperations.length - additiveCompatibilityOperations.length + exclusions.operations.length).toBe(
      3286,
    )

    const routeKeys = new Set(cloudflareOperations.map((operation) => `${operation.method} ${operation.path}`))
    const exclusionKeys = new Set(
      exclusions.operations.map(
        (operation: { method: string; path: string }) => `${operation.method} ${operation.path}`,
      ),
    )
    expect(routeKeys.size).toBe(cloudflareOperations.length)
    expect(exclusionKeys.size).toBe(exclusions.operations.length)
    expect([...routeKeys].some((key) => exclusionKeys.has(key))).toBe(false)

    const catalogIds = new Set(catalog.scopes.map((scope: { id: string }) => scope.id))
    for (const operation of cloudflareOperations) {
      expect(operation.scopes.length).toBeGreaterThan(0)
      expect(operation.scopes.every((scope) => catalogIds.has(scope))).toBe(true)
      expect(openapi.paths[operation.path]?.[operation.method.toLowerCase()]?.operationId).toBe(operation.operationId)
    }
    expect(Buffer.byteLength(JSON.stringify(openapi))).toBeLessThan(20 * 1024 * 1024)
  })

  it('[spec: cloudflare-adapter/cloudflare-connectivity-directory] publishes Connectivity Directory operations with separated read and write scopes', async () => {
    const [openapi, exclusions] = await Promise.all([
      json('public/cloudflare/openapi.json'),
      json('providers/cloudflare/exclusions.json'),
    ])
    const read = ['connectivity-directory.admin', 'connectivity-directory.bind', 'connectivity-directory.read']
    const write = ['connectivity-directory.admin']
    const collection = '/accounts/{account_id}/connectivity/directory/services'
    const item = `${collection}/{service_id}`
    const expected = [
      ['GET', collection, 'connectivity-services-list', read],
      ['GET', item, 'connectivity-services-get', read],
      ['POST', collection, 'connectivity-services-post', write],
      ['PUT', item, 'connectivity-services-put', write],
      ['DELETE', item, 'connectivity-services-delete', write],
    ] as const

    for (const [method, path, operationId, scopes] of expected) {
      expect(cloudflareOperations.find((operation) => operation.method === method && operation.path === path)).toEqual({
        method,
        path,
        operationId,
        scopes,
      })
      expect(openapi.paths[path]?.[method.toLowerCase()]).toMatchObject({
        operationId,
        tags: ['Connectivity Services'],
        security: scopes.map((scope) => ({ realmrootOidc: [scope] })),
      })
      expect(
        exclusions.operations.some(
          (operation: { method: string; path: string }) => operation.method === method && operation.path === path,
        ),
      ).toBe(false)
    }

    for (const path of [
      '/accounts/{account_id}/slurper/source/connectivity-precheck',
      '/accounts/{account_id}/slurper/target/connectivity-precheck',
    ]) {
      expect(
        exclusions.operations.some(
          (operation: { method: string; path: string }) => operation.method === 'PUT' && operation.path === path,
        ),
      ).toBe(true)
    }

    const workerPut = cloudflareOperations.find(
      (operation) =>
        operation.method === 'PUT' && operation.path === '/accounts/{account_id}/workers/scripts/{script_name}',
    )
    expect(workerPut?.scopes.some((scope) => scope.startsWith('connectivity-directory.'))).toBe(false)
    const tunnels = cloudflareOperations.find(
      (operation) => operation.method === 'GET' && operation.path === '/accounts/{account_id}/cfd_tunnel',
    )
    expect(tunnels?.scopes).toContain('argotunnel.read')
    expect(tunnels?.scopes.some((scope) => scope.startsWith('connectivity-directory.'))).toBe(false)
  })

  it('publishes Zone discovery and DNS read/write commands for Restish acceptance', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    expect(openapi.paths['/zones'].get.security).toContainEqual({ realmrootOidc: ['zone.read'] })
    expect(openapi['x-cli-config']).toEqual({ command_layout: 'tags' })
    expect(openapi.paths['/zones/{zone_id}/dns_records'].get.security).toEqual(
      expect.arrayContaining([{ realmrootOidc: ['dns.read'] }, { realmrootOidc: ['dns.write'] }]),
    )
    expect(openapi.paths['/zones/{zone_id}/dns_records'].post.security).toEqual([{ realmrootOidc: ['dns.write'] }])

    const addressMapMembership =
      openapi.paths['/accounts/{account_id}/addressing/address_maps/{address_map_id}/accounts/{account_id_2}'].delete
    expect(addressMapMembership.parameters).toEqual(
      expect.arrayContaining([expect.objectContaining({ in: 'path', name: 'account_id_2' })]),
    )
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] publishes pinned Wrangler compatibility operations', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    const path = '/accounts/{account_id}/workers/services/{service_name}'
    const operation = cloudflareOperations.find((candidate) => candidate.method === 'GET' && candidate.path === path)

    expect(operation).toEqual({
      method: 'GET',
      path,
      operationId: 'wrangler-workers-get-service',
      scopes: ['workers-scripts.read'],
    })
    expect(openapi.paths[path]?.get.security).toEqual([{ realmrootOidc: ['workers-scripts.read'] }])
    expect(openapi.paths[path]?.delete).toMatchObject({
      operationId: 'wrangler-workers-delete-service',
      security: [{ realmrootOidc: ['workers-scripts.write'] }],
    })

    const domainRecordsPath = '/accounts/{account_id}/workers/scripts/{script_name}/domains/records'
    expect(
      cloudflareOperations.find((candidate) => candidate.method === 'PUT' && candidate.path === domainRecordsPath),
    ).toEqual({
      method: 'PUT',
      path: domainRecordsPath,
      operationId: 'wrangler-workers-replace-domain-records',
      scopes: ['workers-scripts.write'],
    })
    expect(openapi.paths[domainRecordsPath]?.put.security).toEqual([{ realmrootOidc: ['workers-scripts.write'] }])

    for (const previewPath of [
      '/zones/{zoneId}/workers/edge-preview',
      '/accounts/{accountId}/workers/subdomain/edge-preview',
    ]) {
      expect(
        cloudflareOperations.find((candidate) => candidate.method === 'GET' && candidate.path === previewPath),
      ).toMatchObject({ path: previewPath, scopes: ['workers-scripts.write'] })
      expect(openapi.paths[previewPath]?.get.security).toEqual([{ realmrootOidc: ['workers-scripts.write'] }])
    }

    const previewUploadPath = '/accounts/{accountId}/workers/scripts/{scriptName}/edge-preview'
    expect(
      cloudflareOperations.find((candidate) => candidate.method === 'POST' && candidate.path === previewUploadPath),
    ).toMatchObject({ path: previewUploadPath, scopes: ['workers-scripts.write'] })
    expect(openapi.paths[previewUploadPath]?.post.security).toEqual([{ realmrootOidc: ['workers-scripts.write'] }])

    const domainChangesetPath = '/accounts/{accountId}/workers/scripts/{scriptName}/domains/changeset'
    expect(
      cloudflareOperations.find((candidate) => candidate.method === 'POST' && candidate.path === domainChangesetPath),
    ).toMatchObject({ path: domainChangesetPath, scopes: ['workers-scripts.write'] })
    expect(openapi.paths[domainChangesetPath]?.post.security).toEqual([{ realmrootOidc: ['workers-scripts.write'] }])

    for (const [method, path, scopes] of [
      ['post', '/accounts/{account_id}/d1/database/{database_id}/export', ['d1.read']],
      ['post', '/accounts/{account_id}/d1/database/{database_id}/import', ['d1.write']],
      ['post', '/accounts/{account_id}/d1/database/{database_id}/time_travel/restore', ['d1.write']],
      ['patch', '/accounts/{account_id}/workers/scripts/{script_name}/secrets-bulk', ['workers-scripts.write']],
    ] as const) {
      expect(openapi.paths[path]?.[method]).toMatchObject({
        security: scopes.map((scope) => ({ realmrootOidc: [scope] })),
        'x-realmroot-compatibility-source': { officialOperationId: expect.any(String) },
      })
    }
  })

  it('publishes the pinned Wrangler Container list and deployment operations', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    const expected = [
      ['GET', '/accounts/{account_id}/containers/me', ['containers.read', 'containers.write']],
      ['GET', '/accounts/{account_id}/containers/applications', ['containers.read', 'containers.write']],
      ['POST', '/accounts/{account_id}/containers/applications', ['containers.write']],
      ['POST', '/accounts/{account_id}/containers/applications/{application_id}/rollouts', ['containers.write']],
      ['GET', '/accounts/{account_id}/containers/dash/applications', ['containers.read', 'containers.write']],
      [
        'GET',
        '/accounts/{account_id}/containers/dash/applications/{application_id}/instances',
        ['containers.read', 'containers.write'],
      ],
      ['POST', '/accounts/{account_id}/containers/registries/{domain}/credentials', ['containers.write']],
    ] as const

    for (const [method, path, scopes] of expected) {
      expect(cloudflareOperations.find((operation) => operation.method === method && operation.path === path)).toEqual(
        expect.objectContaining({ method, path, scopes }),
      )
      expect(openapi.paths[path]?.[method.toLowerCase()].security).toEqual(
        scopes.map((scope) => ({ realmrootOidc: [scope] })),
      )
      expect(openapi.paths[path]?.[method.toLowerCase()]['x-realmroot-compatibility-source']).toMatchObject({
        package: 'wrangler',
        version: '4.120.0',
      })
    }
  })

  it('[spec: cloudflare-adapter/cloudflare-d1-analytics] publishes the account-scoped D1 analytics GraphQL operation', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    expect(
      cloudflareOperations.find((operation) => operation.method === 'POST' && operation.path === '/graphql'),
    ).toEqual({
      method: 'POST',
      path: '/graphql',
      operationId: 'wrangler-d1-analytics-graphql',
      scopes: ['account-analytics.read'],
    })
    expect(openapi.paths['/graphql']?.post.security).toEqual([{ realmrootOidc: ['account-analytics.read'] }])
  })

  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] publishes the Wrangler Worker Previews operations', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    const read = ['workers-scripts.read', 'workers-scripts.write', 'workers-tail.read']
    const write = ['workers-scripts.write']
    const previews = '/accounts/{account_id}/workers/workers/{worker_id}/previews'
    const expected = [
      ['GET', previews, read],
      ['POST', previews, write],
      ['GET', `${previews}/{preview_id}`, read],
      ['PUT', `${previews}/{preview_id}`, write],
      ['PATCH', `${previews}/{preview_id}`, write],
      ['DELETE', `${previews}/{preview_id}`, write],
      ['GET', `${previews}/{preview_id}/deployments`, read],
      ['POST', `${previews}/{preview_id}/deployments`, write],
      ['PATCH', `${previews}/{preview_id}/deployments/latest`, write],
      ['GET', `${previews}/{preview_id}/deployments/{deployment_id}`, read],
      ['DELETE', `${previews}/{preview_id}/deployments/{deployment_id}`, write],
    ] as const

    for (const [method, path, scopes] of expected) {
      expect(cloudflareOperations.find((operation) => operation.method === method && operation.path === path)).toEqual(
        expect.objectContaining({ method, path, scopes }),
      )
      expect(openapi.paths[path]?.[method.toLowerCase()].security).toEqual(
        scopes.map((scope) => ({ realmrootOidc: [scope] })),
      )
      expect(openapi.paths[path]?.[method.toLowerCase()]['x-realmroot-compatibility-source']).toMatchObject({
        package: 'wrangler',
        version: '4.158.0',
      })
    }
  })
})

describe('generated Cloudflare OpenAPI Wrangler storage routes', () => {
  it('[spec: cloudflare-adapter/cloudflare-native-tool-discovery] publishes the R2 and Worker base-config operations Wrangler calls', async () => {
    const openapi = await json('public/cloudflare/openapi.json')
    const r2Read = ['workers-r2.read', 'workers-r2.write']
    const r2Write = ['workers-r2.write']
    const bucket = '/accounts/{account_id}/r2/buckets/{bucket_name}'
    const expected = [
      ['GET', bucket, r2Read],
      ['PATCH', bucket, r2Write],
      ['GET', `${bucket}/cors`, r2Read],
      ['PUT', `${bucket}/cors`, r2Write],
      ['DELETE', `${bucket}/cors`, r2Write],
      ['GET', `${bucket}/domains/custom`, r2Read],
      ['POST', `${bucket}/domains/custom`, r2Write],
      ['PUT', `${bucket}/domains/custom/{domain}`, r2Write],
      ['GET', `${bucket}/domains/managed`, r2Read],
      ['PUT', `${bucket}/domains/managed`, r2Write],
      ['GET', `${bucket}/lifecycle`, r2Read],
      ['PUT', `${bucket}/lifecycle`, r2Write],
      ['GET', `${bucket}/local-uploads`, r2Read],
      ['PUT', `${bucket}/local-uploads`, r2Write],
      ['GET', `${bucket}/lock`, r2Read],
      ['PUT', `${bucket}/lock`, r2Write],
      ['GET', `${bucket}/objects/{object_key}`, r2Read],
      ['PUT', `${bucket}/objects/{object_key}`, r2Write],
      ['GET', `${bucket}/sippy`, r2Read],
      ['PUT', `${bucket}/sippy`, r2Write],
      ['PATCH', '/accounts/{account_id}/workers/workers/{worker_id}', ['workers-scripts.write']],
    ] as const

    for (const [method, path, scopes] of expected) {
      expect(cloudflareOperations.find((operation) => operation.method === method && operation.path === path)).toEqual(
        expect.objectContaining({ method, path, scopes }),
      )
      expect(openapi.paths[path]?.[method.toLowerCase()].security).toEqual(
        scopes.map((scope) => ({ realmrootOidc: [scope] })),
      )
    }
    expect(cloudflareOperations.some((operation) => operation.path.endsWith('/r2/temp-access-credentials'))).toBe(false)
  })
})

async function json(path: string) {
  return JSON.parse(await readFile(resolve(root, path), 'utf8'))
}
