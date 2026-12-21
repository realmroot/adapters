import { generateKeyPairSync } from 'node:crypto'
import { Hono } from 'hono'
import { describe, expect, it, vi } from 'vitest'
import type { D1ExternalOAuthStore, ExternalOAuthIntent } from '../../src/core/external-oauth-store.js'
import {
  GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
  githubInstallationAuthorizationDetail,
} from '../../src/providers/github/authorization-details.js'
import { createGitHubProvider } from '../../src/providers/github/client.js'
import type { D1GitHubConnections } from '../../src/providers/github/connections.js'
import { createGitHubExternalAuthorization } from '../../src/providers/github/external-authorization.js'
import { permissionsToScopes } from '../../src/providers/github/permissions.js'
import type { GitHubInstallation } from '../../src/providers/github/types.js'

describe('GitHub external authorization', () => {
  it('[spec: github-adapter/github-context-catalog] exposes stable installation details with human labels', async () => {
    const contexts = [
      {
        installationId: 701,
        accountLogin: 'realmroot',
        targetType: 'Organization',
        scopes: ['metadata:read'],
        repositorySelection: 'all' as const,
        repositories: [],
      },
    ]
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: {} as never,
      connections: {
        externalAuthorization: vi.fn(async () => ({ scopes: ['metadata:read'], contexts })),
      } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['metadata:read'],
    })

    await expect(
      external.authorization.authorizationDetailsCatalog?.list({ subject: '70', page: 1, pageSize: 10 }),
    ).resolves.toEqual({
      items: [
        {
          authorizationDetail: {
            type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
            installation_id: '701',
            identifier: 'realmroot',
            account_login: 'realmroot',
            target_type: 'Organization',
            repository_selection: 'all',
          },
          grantedScopes: ['metadata:read'],
          display: {
            label: 'realmroot',
            description: 'Organization GitHub App installation',
            metadata: {
              installation_id: '701',
              target_type: 'Organization',
              repository_selection: 'all',
            },
          },
        },
      ],
      pagination: { page: 1, pageSize: 10, totalItems: 1, totalPages: 1 },
    })
  })

  it('rejects a scope that another installation grants but the selected installation does not', async () => {
    const contexts = [
      {
        installationId: 701,
        accountLogin: 'saltbo',
        targetType: 'User',
        scopes: ['metadata:read'],
        repositorySelection: 'all' as const,
        repositories: [],
      },
      {
        installationId: 702,
        accountLogin: 'realmroot',
        targetType: 'Organization',
        scopes: ['administration:write', 'metadata:read'],
        repositorySelection: 'all' as const,
        repositories: [],
      },
    ]
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: {} as never,
      connections: {
        externalAuthorization: vi.fn(async () => ({
          scopes: ['administration:write', 'metadata:read'],
          contexts,
        })),
      } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['administration:write', 'metadata:read'],
    })

    await expect(
      external.authorization.validateScopes?.({
        subject: '70',
        scopes: ['administration:write'],
        authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: '701' }],
      }),
    ).resolves.toBe(false)
  })

  it('accepts a scope granted by the selected installation after the subject token was issued', async () => {
    const authorizationDetail = {
      type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
      installation_id: '701',
    }
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: {} as never,
      connections: {
        externalAuthorization: vi.fn(async () => ({
          scopes: ['metadata:read'],
          contexts: [
            {
              installationId: 701,
              accountLogin: 'saltbo',
              targetType: 'User',
              scopes: ['actions:read', 'metadata:read'],
              repositorySelection: 'all' as const,
              repositories: [],
            },
          ],
        })),
      } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['actions:read', 'metadata:read'],
    })

    await expect(
      external.authorization.validateScopes?.({
        subject: '70',
        scopes: ['actions:read'],
        authorizationDetails: [authorizationDetail],
      }),
    ).resolves.toBe(true)
  })

  it('accepts read scopes implied by a write installation permission', async () => {
    const installation = {
      id: 701,
      htmlUrl: 'https://github.com/organizations/realmroot/settings/installations/701',
      accountLogin: 'realmroot',
      targetType: 'Organization',
      permissions: { metadata: 'read', pull_requests: 'write' } as const,
      repositorySelection: 'all' as const,
      repositories: [],
      updatedAt: '2027-01-15T07:00:00.000Z',
    }
    const connections = {
      upsertExternalAuthorization: vi.fn(async () => [
        {
          installationId: installation.id,
          accountLogin: installation.accountLogin,
          targetType: installation.targetType,
          scopes: ['metadata:read', 'pull_requests:read', 'pull_requests:write'],
          repositorySelection: installation.repositorySelection,
          repositories: [],
        },
      ]),
    }
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: {
        authorizationUrl: vi.fn(() => 'https://github.com/login/oauth/authorize'),
        exchangeUserCode: vi.fn(async () => 'user-token'),
        getUser: vi.fn(async () => ({ id: 70, login: 'controller', name: 'Controller' })),
        listUserInstallations: vi.fn(async () => [installation]),
        accountId: vi.fn(),
        newInstallationUrl: vi.fn(async () => 'https://github.com/apps/example/installations/new'),
        permissionUpdateUrl: vi.fn((installation: GitHubInstallation) => `${installation.htmlUrl}/permissions/update`),
      },
      connections: connections as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['metadata:read', 'pull_requests:read', 'pull_requests:write'],
    })

    await expect(
      external.authorization.complete({
        callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
        intent: intent(),
        nextProviderState: () => 'next-state',
      }),
    ).resolves.toMatchObject({
      type: 'complete',
      grant: { scopes: ['metadata:read', 'openid', 'pull_requests:read'] },
    })
  })

  it('returns the complete installation snapshot after a concrete connection request', async () => {
    const selected = githubInstallation({ administration: 'write' })
    const other = {
      ...selected,
      id: 702,
      htmlUrl: 'https://github.com/settings/installations/702',
      accountLogin: 'controller',
      targetType: 'User',
    }
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: githubConnection([selected, other]),
      connections: {
        upsertExternalAuthorization: vi.fn(async () => [connectionContext(selected), connectionContext(other)]),
      } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['administration:read'],
    })

    await expect(
      external.authorization.complete({
        callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
        intent: {
          ...intent(),
          scopes: ['administration:read', 'openid'],
          authorizationDetails: [
            { type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: String(selected.id) },
          ],
        },
        nextProviderState: () => 'next-state',
      }),
    ).resolves.toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: [
          expect.objectContaining({
            type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
            installation_id: String(selected.id),
          }),
          expect.objectContaining({
            type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
            installation_id: String(other.id),
          }),
        ],
      },
    })
  })

  it('[spec: github-adapter/github-account-center-reconnect] picks up a new installation when Account Center requests every advertised scope', async () => {
    const provider = createGitHubProvider({
      appId: '123',
      privateKey: generateKeyPairSync('rsa', { modulusLength: 2048 })
        .privateKey.export({ type: 'pkcs8', format: 'pem' })
        .toString(),
      apiOrigin: 'https://api.github.test',
      fetcher: vi.fn(async () =>
        Response.json({ slug: 'realmroot', permissions: { emails: 'read', issues: 'write', metadata: 'read' } }),
      ),
    })
    const advertisedScopes = permissionsToScopes(await provider.appPermissions())
    const userInstallation = {
      ...githubInstallation({ issues: 'write' }),
      id: 701,
      htmlUrl: 'https://github.com/settings/installations/701',
      accountLogin: 'controller',
      targetType: 'User',
    }
    const orgInstallation = { ...githubInstallation({ issues: 'write' }), id: 702 }
    const newOrgInstallation = {
      ...githubInstallation({ issues: 'write' }),
      id: 703,
      htmlUrl: 'https://github.com/organizations/bonaysoft/settings/installations/703',
      accountLogin: 'bonaysoft',
    }
    const installations = [userInstallation, orgInstallation, newOrgInstallation]
    const connections = {
      upsertExternalAuthorization: vi.fn(async (_user: unknown, current: typeof installations) =>
        current.map((installation) => ({
          installationId: installation.id,
          accountLogin: installation.accountLogin,
          targetType: installation.targetType,
          scopes: permissionsToScopes(installation.permissions),
          repositorySelection: installation.repositorySelection,
          repositories: [],
        })),
      ),
    }
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: githubConnection(installations),
      connections: connections as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: advertisedScopes,
    })

    const result = await external.authorization.complete({
      callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
      intent: { ...intent(), scopes: ['openid', 'offline_access', ...external.authorization.scopes.slice(2)] },
      nextProviderState: () => 'next-state',
    })

    expect(result).toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: [
          expect.objectContaining({ installation_id: '701', account_login: 'controller' }),
          expect.objectContaining({ installation_id: '702', account_login: 'realmroot' }),
          expect.objectContaining({ installation_id: '703', account_login: 'bonaysoft' }),
        ],
      },
    })
    expect(connections.upsertExternalAuthorization).toHaveBeenCalledWith(
      expect.objectContaining({ id: 70 }),
      installations,
    )
    expect(external.authorization.scopes).not.toContain('emails:read')
  })

  it('[spec: github-adapter/github-installation-permission-upgrade] reviews the selected installation when it lacks a requested installation permission', async () => {
    const selected = githubInstallation({ administration: 'read' })
    const other = { ...githubInstallation({ administration: 'write' }), id: 702, accountLogin: 'controller' }
    const connections = { upsertExternalAuthorization: vi.fn() }
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: githubConnection([selected, other]),
      connections: connections as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['administration:read', 'administration:write'],
    })

    await expect(
      external.authorization.complete({
        callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
        intent: {
          ...intent(),
          scopes: ['administration:write', 'openid'],
          authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: '701' }],
        },
        nextProviderState: () => 'permission-update-state',
      }),
    ).resolves.toMatchObject({
      type: 'continue',
      stage: 'permission-update',
      data: { expectedInstallationId: 701 },
    })
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-installation-permission-upgrade] continues through a target installation permission update', async () => {
    const installation = githubInstallation({ administration: 'read' })
    const connections = { upsertExternalAuthorization: vi.fn() }
    const connection = githubConnection([installation])
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection,
      connections: connections as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['administration:read', 'administration:write'],
    })

    await expect(
      external.authorization.complete({
        callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
        intent: {
          ...intent(),
          scopes: ['administration:write', 'openid'],
          authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: '701' }],
        },
        nextProviderState: () => 'permission-update-state',
      }),
    ).resolves.toEqual({
      type: 'continue',
      providerState: 'permission-update-state',
      stage: 'permission-update',
      data: {
        expectedInstallationId: 701,
        permissionUpdateUrl: 'https://github.com/organizations/realmroot/settings/installations/701/permissions/update',
        subject: '70',
        displayName: 'Controller',
      },
      url: 'https://adapter.example/github/permission-update?state=permission-update-state',
    })
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-installation-permission-upgrade] resumes only after the target installation accepts the permission', async () => {
    const before = githubInstallation({ administration: 'read' })
    const after = githubInstallation({ administration: 'write' })
    const other = {
      ...after,
      id: 702,
      htmlUrl: 'https://github.com/settings/installations/702',
      accountLogin: 'controller',
      targetType: 'User',
    }
    const externalAuthorization = vi
      .fn()
      .mockResolvedValueOnce({ scopes: ['administration:read'], contexts: [connectionContext(before)] })
      .mockResolvedValueOnce({
        scopes: ['administration:read', 'administration:write'],
        contexts: [connectionContext(after), connectionContext(other)],
      })
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: githubConnection([before]),
      connections: { externalAuthorization } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['administration:read', 'administration:write'],
    })
    const permissionUpdateIntent = {
      ...intent(),
      scopes: ['administration:write', 'openid'],
      authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: '701' }],
      providerStage: 'permission-update',
      providerData: { expectedInstallationId: 701, subject: '70', displayName: 'Controller' },
    }

    await expect(external.authorization.resume?.({ intent: permissionUpdateIntent })).resolves.toEqual({
      type: 'pending',
    })
    await expect(external.authorization.resume?.({ intent: permissionUpdateIntent })).resolves.toEqual({
      type: 'complete',
      grant: {
        subject: '70',
        displayName: 'Controller',
        scopes: ['administration:write', 'openid'],
        authorizationDetails: [
          expect.objectContaining({
            type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
            installation_id: '701',
          }),
          expect.objectContaining({
            type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
            installation_id: '702',
          }),
        ],
      },
    })
  })

  it('[spec: github-adapter/github-installation-permission-upgrade] opens the exact installation permission review and polls the preserved intent', async () => {
    const oauthStore = {
      intentByProviderState: vi.fn(async () => ({
        ...intent(),
        providerStage: 'permission-update',
        providerData: {
          expectedInstallationId: 701,
          permissionUpdateUrl:
            'https://github.com/organizations/realmroot/settings/installations/701/permissions/update',
          subject: '70',
          displayName: 'Controller',
        },
      })),
    }
    const connection = githubConnection([])
    const external = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection,
      connections: {} as D1GitHubConnections,
      oauthStore: oauthStore as unknown as D1ExternalOAuthStore,
      scopes: ['administration:write'],
    })
    const app = new Hono()
    external.installationCallback.register(app as never)

    const response = await app.request('https://adapter.example/github/permission-update?state=permission-update-state')

    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    await expect(response.text()).resolves.toContain(
      'https://github.com/organizations/realmroot/settings/installations/701/permissions/update',
    )
  })
})

describe('GitHub installation named by identifier', () => {
  const requested = { type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, identifier: 'bonaysoft' }
  const existing = githubInstallation({ issues: 'write' })
  const bonaysoft = {
    ...githubInstallation({ issues: 'write' }),
    id: 703,
    htmlUrl: 'https://github.com/organizations/bonaysoft/settings/installations/703',
    accountLogin: 'BonaySoft',
  }

  function external(installations: ReturnType<typeof githubInstallation>[]) {
    const connection = githubConnection(installations)
    const connections = {
      upsertExternalAuthorization: vi.fn(async (_user: unknown, current: typeof installations) =>
        current.map(connectionContext),
      ),
    }
    return {
      connection,
      connections,
      authorization: createGitHubExternalAuthorization({
        origin: 'https://adapter.example',
        connection,
        connections: connections as unknown as D1GitHubConnections,
        oauthStore: {} as D1ExternalOAuthStore,
        scopes: ['metadata:read'],
      }).authorization,
    }
  }

  function complete(
    authorization: ReturnType<typeof external>['authorization'],
    overrides: Partial<ExternalOAuthIntent> = {},
  ) {
    return authorization.complete({
      callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
      intent: { ...intent(), scopes: ['metadata:read', 'openid'], authorizationDetails: [requested], ...overrides },
      nextProviderState: () => 'install-state',
    })
  }

  it('[spec: github-adapter/github-install-named-account] completes when the named account already has the App', async () => {
    const { authorization, connection } = external([existing, bonaysoft])

    await expect(complete(authorization)).resolves.toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: [
          expect.objectContaining({ installation_id: '701', identifier: 'realmroot' }),
          expect.objectContaining({ installation_id: '703', identifier: 'BonaySoft' }),
        ],
      },
    })
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-install-named-account] sends the controller to install the App on the named account', async () => {
    const { authorization, connection, connections } = external([existing])

    await expect(complete(authorization)).resolves.toEqual({
      type: 'continue',
      providerState: 'install-state',
      stage: 'install',
      data: {},
      url: 'https://github.com/apps/example/installations/new/permissions?suggested_target_id=9001&state=install-state',
    })
    expect(connection.accountId).toHaveBeenCalledWith('user-token', 'bonaysoft')
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-install-named-account] completes with the new installation after the install', async () => {
    const { authorization } = external([existing, bonaysoft])

    await expect(
      complete(authorization, { providerStage: 'oauth-selected', providerData: { expectedInstallationId: 703 } }),
    ).resolves.toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: expect.arrayContaining([
          expect.objectContaining({ installation_id: '703', identifier: 'BonaySoft' }),
        ]),
      },
    })
  })

  it('[spec: github-adapter/github-install-named-account] fails when the App was installed on another account', async () => {
    const other = { ...bonaysoft, id: 704, accountLogin: 'someone-else' }
    const { authorization, connections } = external([existing, other])

    await expect(
      complete(authorization, { providerStage: 'oauth-selected', providerData: { expectedInstallationId: 704 } }),
    ).resolves.toEqual({
      type: 'error',
      error: 'access_denied',
      description: 'The GitHub App was installed on someone-else, not on the requested account bonaysoft.',
    })
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-install-named-account] fails when the named account does not exist', async () => {
    const { authorization, connection } = external([existing])

    await expect(
      complete(authorization, {
        authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, identifier: 'missing' }],
      }),
    ).resolves.toEqual({
      type: 'error',
      error: 'access_denied',
      description: 'The GitHub account missing does not exist.',
    })
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-identifier-exchange] accepts identifier-only details matched against granted ones', async () => {
    const contexts = [connectionContext(existing), connectionContext(bonaysoft)]
    const authorization = createGitHubExternalAuthorization({
      origin: 'https://adapter.example',
      connection: {} as never,
      connections: {
        externalAuthorization: vi.fn(async () => ({ scopes: ['administration:read', 'metadata:read'], contexts })),
      } as unknown as D1GitHubConnections,
      oauthStore: {} as D1ExternalOAuthStore,
      scopes: ['metadata:read'],
    }).authorization
    const granted = contexts.map(githubInstallationAuthorizationDetail)
    const covered = [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, identifier: 'bonaysoft' }]
    const uncovered = [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, identifier: 'elsewhere' }]
    const conflicting = [
      { type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE, installation_id: '701', identifier: 'bonaysoft' },
    ]

    expect(authorization.authorizationDetailsSubset?.({ requested: covered, granted })).toBe(true)
    expect(authorization.authorizationDetailsSubset?.({ requested: uncovered, granted })).toBe(false)
    expect(authorization.authorizationDetailsSubset?.({ requested: conflicting, granted })).toBe(false)
    for (const validate of [authorization.validateScopes, authorization.validateGrant]) {
      await expect(
        validate?.({ subject: '70', scopes: ['metadata:read'], authorizationDetails: covered }),
      ).resolves.toBe(true)
      await expect(
        validate?.({ subject: '70', scopes: ['metadata:read'], authorizationDetails: uncovered }),
      ).resolves.toBe(false)
    }
  })
})

describe('GitHub uncovered accounts at authorize', () => {
  const existing = githubInstallation({ issues: 'write' })
  const bonaysoft = {
    ...githubInstallation({ issues: 'write' }),
    id: 703,
    htmlUrl: 'https://github.com/organizations/bonaysoft/settings/installations/703',
    accountLogin: 'BonaySoft',
  }
  const detail = (fields: Record<string, unknown>) => ({
    type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
    ...fields,
  })

  function setup(installations: ReturnType<typeof githubInstallation>[], scopes: string[] = ['metadata:read']) {
    const connection = githubConnection(installations)
    const connections = {
      upsertExternalAuthorization: vi.fn(async (_user: unknown, current: typeof installations) =>
        current.map(connectionContext),
      ),
    }
    return {
      connection,
      connections,
      authorization: createGitHubExternalAuthorization({
        origin: 'https://adapter.example',
        connection,
        connections: connections as unknown as D1GitHubConnections,
        oauthStore: {} as D1ExternalOAuthStore,
        scopes,
      }).authorization,
    }
  }

  function complete(
    authorization: ReturnType<typeof setup>['authorization'],
    overrides: Partial<ExternalOAuthIntent> = {},
  ) {
    return authorization.complete({
      callbackUrl: 'https://adapter.example/github/oauth/callback?code=provider-code',
      intent: { ...intent(), scopes: ['metadata:read', 'openid'], ...overrides },
      nextProviderState: () => 'install-state',
    })
  }

  function expectAccessDenied(result: unknown) {
    expect(result).toMatchObject({ type: 'error', error: 'access_denied', description: expect.any(String) })
    return (result as { description: string }).description
  }

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails at authorize naming every uncovered account when several named accounts are uninstalled', async () => {
    const { authorization, connection, connections } = setup([existing])
    const description = expectAccessDenied(
      await complete(authorization, {
        authorizationDetails: [detail({ identifier: 'bonaysoft' }), detail({ identifier: 'acme' })],
      }),
    )

    expect(description).toContain('bonaysoft')
    expect(description).toContain('acme')
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(connection.accountId).not.toHaveBeenCalled()
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails at authorize instead of generic install when the user has no installations and requests several accounts', async () => {
    const { authorization, connection, connections } = setup([])
    const description = expectAccessDenied(
      await complete(authorization, {
        authorizationDetails: [detail({ identifier: 'bonaysoft' }), detail({ identifier: 'acme' })],
      }),
    )

    expect(description).toContain('bonaysoft')
    expect(description).toContain('acme')
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] names only uncovered accounts when some requested accounts are already installed', async () => {
    const { authorization, connection, connections } = setup([existing])
    const description = expectAccessDenied(
      await complete(authorization, {
        authorizationDetails: [
          detail({ identifier: 'RealmRoot' }),
          detail({ identifier: 'bonaysoft' }),
          detail({ identifier: 'acme' }),
        ],
      }),
    )

    expect(description).toContain('bonaysoft')
    expect(description).toContain('acme')
    expect(description.toLowerCase()).not.toContain('realmroot')
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] installs the single missing account when other requested accounts are already installed', async () => {
    const authorizationDetails = [detail({ identifier: 'realmroot' }), detail({ identifier: 'bonaysoft' })]
    const first = setup([existing])

    await expect(complete(first.authorization, { authorizationDetails })).resolves.toEqual({
      type: 'continue',
      providerState: 'install-state',
      stage: 'install',
      data: {},
      url: 'https://github.com/apps/example/installations/new/permissions?suggested_target_id=9001&state=install-state',
    })
    expect(first.connection.accountId).toHaveBeenCalledWith('user-token', 'bonaysoft')
    expect(first.connections.upsertExternalAuthorization).not.toHaveBeenCalled()

    const second = setup([existing, bonaysoft])
    await expect(
      complete(second.authorization, {
        providerStage: 'oauth-selected',
        providerData: { expectedInstallationId: 703 },
        authorizationDetails,
      }),
    ).resolves.toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: expect.arrayContaining([
          expect.objectContaining({ installation_id: '701', identifier: 'realmroot' }),
          expect.objectContaining({ installation_id: '703', identifier: 'BonaySoft' }),
        ]),
      },
    })
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] deduplicates repeated identifiers for the same uninstalled account case-insensitively', async () => {
    const { authorization, connection, connections } = setup([existing])

    await expect(
      complete(authorization, {
        authorizationDetails: [detail({ identifier: 'bonaysoft' }), detail({ identifier: 'BonaySoft' })],
      }),
    ).resolves.toEqual({
      type: 'continue',
      providerState: 'install-state',
      stage: 'install',
      data: {},
      url: 'https://github.com/apps/example/installations/new/permissions?suggested_target_id=9001&state=install-state',
    })
    expect(connection.accountId).toHaveBeenCalledTimes(1)
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails at authorize when installation_id disagrees with identifier', async () => {
    const mismatched = detail({ installation_id: '701', identifier: 'bonaysoft' })

    for (const installations of [[existing], [existing, bonaysoft]]) {
      const { authorization, connection, connections } = setup(installations)
      const description = expectAccessDenied(await complete(authorization, { authorizationDetails: [mismatched] }))

      expect(description).toContain('701')
      expect(description).toContain('realmroot')
      expect(description).toContain('bonaysoft')
      expect(connection.newInstallationUrl).not.toHaveBeenCalled()
      expect(connection.accountId).not.toHaveBeenCalled()
      expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
    }
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] completes when installation_id and identifier agree case-insensitively', async () => {
    const { authorization, connection } = setup([existing])

    await expect(
      complete(authorization, {
        authorizationDetails: [detail({ installation_id: '701', identifier: 'RealmRoot' })],
      }),
    ).resolves.toMatchObject({
      type: 'complete',
      grant: {
        authorizationDetails: [expect.objectContaining({ installation_id: '701', identifier: 'realmroot' })],
      },
    })
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails at authorize when a requested installation_id is not installed', async () => {
    const first = setup([existing])
    const firstDescription = expectAccessDenied(
      await complete(first.authorization, {
        authorizationDetails: [detail({ installation_id: '999', identifier: 'bonaysoft' })],
      }),
    )

    expect(firstDescription).toContain('999')
    expect(firstDescription).toContain('bonaysoft')
    expect(first.connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(first.connections.upsertExternalAuthorization).not.toHaveBeenCalled()

    const second = setup([existing])
    const secondDescription = expectAccessDenied(
      await complete(second.authorization, {
        authorizationDetails: [detail({ installation_id: '701' }), detail({ installation_id: '999' })],
      }),
    )

    expect(secondDescription).toContain('999')
    expect(second.connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(second.connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails at authorize naming every uncovered account when a mismatch is combined with an uninstalled account', async () => {
    const { authorization, connection, connections } = setup([existing])
    const description = expectAccessDenied(
      await complete(authorization, {
        authorizationDetails: [
          detail({ installation_id: '701', identifier: 'bonaysoft' }),
          detail({ identifier: 'acme' }),
        ],
      }),
    )

    for (const expected of ['701', 'realmroot', 'bonaysoft', 'acme']) expect(description).toContain(expected)
    expect(connection.newInstallationUrl).not.toHaveBeenCalled()
    expect(connection.accountId).not.toHaveBeenCalled()
    expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] fails closed for corrupt installation_id or identifier fields at authorize and token validation', async () => {
    const corrupt = [
      detail({ identifier: '' }),
      detail({ installation_id: 'not-a-number' }),
      detail({ installation_id: 701, identifier: 'realmroot' }),
      detail({ installation_id: '701', identifier: '' }),
    ]
    const granted = [connectionContext(existing)].map(githubInstallationAuthorizationDetail)

    for (const invalid of corrupt) {
      const { authorization, connection, connections } = setup([existing])

      await expect(complete(authorization, { authorizationDetails: [invalid] })).resolves.toEqual({
        type: 'error',
        error: 'access_denied',
        description: expect.any(String),
      })
      expect(connection.newInstallationUrl).not.toHaveBeenCalled()
      expect(connections.upsertExternalAuthorization).not.toHaveBeenCalled()
      expect(authorization.authorizationDetailsSubset?.({ requested: [invalid], granted })).toBe(false)
    }
  })

  it('[spec: github-adapter/github-uncovered-accounts-authorize-error] requires every targeted installation to hold the requested scopes', async () => {
    const authorizationDetails = [detail({ identifier: 'realmroot' }), detail({ identifier: 'bonaysoft' })]
    const readOnlyBonaysoft = {
      ...githubInstallation({}),
      id: 703,
      htmlUrl: 'https://github.com/organizations/bonaysoft/settings/installations/703',
      accountLogin: 'BonaySoft',
    }
    const partial = setup([existing, readOnlyBonaysoft], ['metadata:read', 'issues:write'])

    await expect(
      complete(partial.authorization, { scopes: ['issues:write', 'openid'], authorizationDetails }),
    ).resolves.toMatchObject({
      type: 'continue',
      stage: 'permission-update',
      data: expect.objectContaining({ expectedInstallationId: 703 }),
    })
    expect(partial.connections.upsertExternalAuthorization).not.toHaveBeenCalled()

    const none = setup([githubInstallation({}), readOnlyBonaysoft], ['metadata:read', 'issues:write'])
    await expect(
      complete(none.authorization, { scopes: ['issues:write', 'openid'], authorizationDetails }),
    ).resolves.toEqual({
      type: 'error',
      error: 'access_denied',
      description: 'The selected GitHub installation permission update was not approved.',
    })
    expect(none.connections.upsertExternalAuthorization).not.toHaveBeenCalled()
  })
})

function githubInstallation(permissions: Record<string, 'read' | 'write'>) {
  return {
    id: 701,
    htmlUrl: 'https://github.com/organizations/realmroot/settings/installations/701',
    accountLogin: 'realmroot',
    targetType: 'Organization',
    permissions: { metadata: 'read' as const, ...permissions },
    repositorySelection: 'all' as const,
    repositories: [],
    updatedAt: '2027-01-15T07:00:00.000Z',
  }
}

function githubConnection(installations: ReturnType<typeof githubInstallation>[]) {
  return {
    authorizationUrl: vi.fn((state: string) => `https://github.com/login/oauth/authorize?state=${state}`),
    exchangeUserCode: vi.fn(async () => 'user-token'),
    getUser: vi.fn(async () => ({ id: 70, login: 'controller', name: 'Controller' })),
    listUserInstallations: vi.fn(async () => installations),
    accountId: vi.fn(async (_token: string, login: string) => (login === 'missing' ? null : 9001)),
    newInstallationUrl: vi.fn(async (state: string, targetId?: number) =>
      targetId
        ? `https://github.com/apps/example/installations/new/permissions?suggested_target_id=${targetId}&state=${state}`
        : `https://github.com/apps/example/installations/new?state=${state}`,
    ),
    permissionUpdateUrl: vi.fn(
      (installation: ReturnType<typeof githubInstallation>) => `${installation.htmlUrl}/permissions/update`,
    ),
  }
}

function connectionContext(installation: ReturnType<typeof githubInstallation>) {
  const permissions = installation.permissions as Record<string, 'read' | 'write'>
  return {
    installationId: installation.id,
    accountLogin: installation.accountLogin,
    targetType: installation.targetType,
    scopes:
      permissions.administration === 'write'
        ? ['administration:read', 'administration:write', 'metadata:read']
        : ['administration:read', 'metadata:read'],
    repositorySelection: installation.repositorySelection,
    repositories: [],
  }
}

function intent(): ExternalOAuthIntent {
  return {
    id: 'intent-1',
    providerId: 'github',
    clientId: 'client-1',
    redirectUri: 'https://id.realmroot.dev/oauth/account-connection/callback',
    realmrootState: 'realmroot-state',
    scopes: ['metadata:read', 'openid', 'pull_requests:read'],
    authorizationDetails: [{ type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE }],
    codeChallenge: 'challenge',
    providerStage: 'oauth',
    providerData: {},
    expiresAt: Date.now() + 60_000,
  }
}
