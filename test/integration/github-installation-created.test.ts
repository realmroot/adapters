import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { D1GitHubConnections } from '../../src/providers/github/connections.js'
import { handleGitHubWebhook } from '../../src/providers/github/webhooks.js'
import { D1RuntimeState } from '../../src/storage/d1-runtime-state.js'

const secret = 'github-webhook-secret'

describe('GitHub installation created webhook', () => {
  it('[spec: github-adapter/github-installation-created] adds a bound user installation as a Context and ignores unbound installers', async () => {
    const now = Date.now()
    const connections = new D1GitHubConnections(env.DB, new D1RuntimeState(env.DB))
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO github_connection_binding
            (broker_reference, owner_subject, github_user_id, github_login, display_name, scopes_json, status, created_at, updated_at)
           VALUES ('github:17', '17', 17, 'controller', 'Controller', '["metadata:read"]', 'active', ?, ?)`,
      ).bind(now, now),
      env.DB.prepare(
        `INSERT INTO github_connection_context
            (broker_reference, installation_id, account_login, target_type, created_at, status, scopes_json, updated_at, repository_selection)
           VALUES ('github:17', 401, 'controller', 'User', ?, 'active', '["metadata:read"]', ?, 'all')`,
      ).bind(now, now),
    ])
    const created = installationCreated({ installationId: 402, accountLogin: 'bonaysoft', senderId: 17 })

    await handleGitHubWebhook({ request: await signed('created-402', created), secret, connections })

    const authorization = await connections.externalAuthorization('17')
    expect(authorization.contexts).toEqual([
      {
        installationId: 401,
        accountLogin: 'controller',
        targetType: 'User',
        scopes: ['metadata:read'],
        repositorySelection: 'all',
        repositories: [],
      },
      {
        installationId: 402,
        accountLogin: 'bonaysoft',
        targetType: 'Organization',
        scopes: ['issues:read', 'issues:write', 'metadata:read'],
        repositorySelection: 'selected',
        repositories: [{ id: 21, fullName: 'bonaysoft/app' }],
      },
    ])
    expect(authorization.scopes).toEqual(['issues:read', 'issues:write', 'metadata:read'])
    const delivery = await env.DB.prepare(
      'SELECT state, event_json AS eventJson FROM github_webhook_delivery WHERE delivery_id = ?',
    )
      .bind('created-402')
      .first<{ state: string; eventJson: string }>()
    expect(delivery?.state).toBe('completed')
    expect(JSON.parse(delivery?.eventJson ?? 'null')).toMatchObject({
      type: 'resourcesChanged',
      brokerReference: 'github:17',
      revision: 1,
      authorizationDetails: [
        { installation_id: '401' },
        { installation_id: '402', identifier: 'bonaysoft', account_login: 'bonaysoft' },
      ],
      authorityConstraints: [
        { authorizationDetails: [{ installation_id: '401' }], scopes: ['metadata:read'] },
        {
          authorizationDetails: [{ installation_id: '402' }],
          scopes: ['issues:read', 'issues:write', 'metadata:read'],
        },
      ],
    })

    await handleGitHubWebhook({ request: await signed('created-402', created), secret, connections })
    await expect(connections.externalAuthorization('17')).resolves.toEqual(authorization)
    await expect(
      env.DB.prepare(
        "SELECT event_revision AS revision FROM github_connection_binding WHERE broker_reference = 'github:17'",
      ).first(),
    ).resolves.toEqual({ revision: 1 })

    await handleGitHubWebhook({
      request: await signed(
        'created-403',
        installationCreated({ installationId: 403, accountLogin: 'other', senderId: 99 }),
      ),
      secret,
      connections,
    })
    await expect(
      env.DB.prepare('SELECT COUNT(*) AS count FROM github_connection_context WHERE installation_id = 403').first(),
    ).resolves.toEqual({ count: 0 })
    await expect(connections.externalAuthorization('17')).resolves.toEqual(authorization)
  })
  it('[spec: github-adapter/github-installation-created] does not restore an installation whose deletion arrived first', async () => {
    const now = Date.now()
    const connections = new D1GitHubConnections(env.DB, new D1RuntimeState(env.DB))
    await env.DB.prepare(
      `INSERT INTO github_connection_binding
          (broker_reference, owner_subject, github_user_id, github_login, display_name, scopes_json, status, created_at, updated_at)
         VALUES ('github:18', '18', 18, 'late', 'Late', '[]', 'active', ?, ?)`,
    )
      .bind(now, now)
      .run()
    const deleted = {
      action: 'deleted',
      installation: { id: 404, updated_at: '2027-01-15T09:00:00.000Z' },
      sender: { id: 18 },
    }

    await handleGitHubWebhook({ request: await signed('deleted-404', deleted), secret, connections })
    await handleGitHubWebhook({
      request: await signed(
        'created-404',
        installationCreated({ installationId: 404, accountLogin: 'gone', senderId: 18 }),
      ),
      secret,
      connections,
    })

    await expect(
      env.DB.prepare('SELECT COUNT(*) AS count FROM github_connection_context WHERE installation_id = 404').first(),
    ).resolves.toEqual({ count: 0 })
  })
})

function installationCreated(input: { installationId: number; accountLogin: string; senderId: number }) {
  return {
    action: 'created',
    installation: {
      id: input.installationId,
      account: { login: input.accountLogin, id: 5000 + input.installationId, type: 'Organization' },
      target_type: 'Organization',
      permissions: { issues: 'write', metadata: 'read' },
      repository_selection: 'selected',
      created_at: '2027-01-15T08:00:00.000Z',
      updated_at: '2027-01-15T08:00:00.000Z',
      suspended_at: null,
    },
    repositories: [{ id: 21, node_id: 'R_21', name: 'app', full_name: `${input.accountLogin}/app`, private: true }],
    sender: { login: 'installer', id: input.senderId, type: 'User' },
  }
}

async function signed(delivery: string, payload: unknown) {
  const body = JSON.stringify(payload)
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)))
  return new Request('https://adapter.example/github/webhooks', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Delivery': delivery,
      'X-GitHub-Event': 'installation',
      'X-Hub-Signature-256': `sha256=${[...signature].map((byte) => byte.toString(16).padStart(2, '0')).join('')}`,
    },
    body,
  })
}
