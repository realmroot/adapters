import { describe, expect, it } from 'vitest'
import { HttpProblem } from '../../src/core/problem.js'
import { readAccountAnalyticsQuery } from '../../src/providers/cloudflare/graphql.js'

const endpoint = 'https://adapters.example/cloudflare/graphql'

function graphqlRequest(body: string | null, headers: Record<string, string> = {}) {
  return new Request(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  })
}

function queryRequest(query: string, extra: Record<string, unknown> = {}) {
  return graphqlRequest(JSON.stringify({ query, ...extra }))
}

describe('Cloudflare GraphQL analytics query validation', () => {
  it('accepts allowlisted D1, R2, Durable Object, and Workers datasets including aliases and selected operationName', async () => {
    const d1Datasets = [
      'd1AnalyticsAdaptiveGroups',
      'd1AnalyticsAdaptive',
      'd1QueriesAdaptiveGroups',
      'd1QueriesAdaptive',
    ]
    const r2Datasets = ['r2OperationsAdaptiveGroups', 'r2StorageAdaptiveGroups', 'r2BandwidthUsageAdaptiveGroups']
    const durableObjectDatasets = [
      'durableObjectsInvocationsAdaptiveGroups',
      'durableObjectsPeriodicGroups',
      'durableObjectsStorageGroups',
      'durableObjectsSubrequestsAdaptiveGroups',
      'durableObjectsSqlStorageGroups',
    ]
    const workersDatasets = [
      'workersInvocationsAdaptive',
      'workersInvocationsScheduled',
      'workersSubrequestsAdaptiveGroups',
    ]

    for (const dataset of [...d1Datasets, ...r2Datasets, ...durableObjectDatasets, ...workersDatasets]) {
      const raw = JSON.stringify({
        query: `query { viewer { accounts(filter: { accountTag: "account-1" }) { ${dataset}(limit: 10) { count } } } }`,
      })
      await expect(readAccountAnalyticsQuery(graphqlRequest(raw))).resolves.toEqual({
        body: raw,
        scopes: ['account-analytics.read'],
      })
    }

    const combinedRaw = JSON.stringify({
      query: `query Combined($accountTag: string) {
        viewer {
          accounts(filter: { accountTag: $accountTag }) {
            hourly: r2StorageAdaptiveGroups(limit: 10) { count }
            ops: r2OperationsAdaptiveGroups(limit: 10) { count }
            durableObjectsInvocationsAdaptiveGroups(limit: 10) { count }
            d1AnalyticsAdaptiveGroups(limit: 10) { count }
          }
        }
      }`,
      variables: { accountTag: 'account-1' },
      operationName: 'Combined',
    })
    await expect(readAccountAnalyticsQuery(graphqlRequest(combinedRaw))).resolves.toEqual({
      body: combinedRaw,
      scopes: ['account-analytics.read'],
    })

    const multiOperationRaw = JSON.stringify({
      query: `query R2Ops { viewer { accounts { r2OperationsAdaptiveGroups(limit: 10) { count } } } }
        query Other { viewer { accounts { name } } }`,
      operationName: 'R2Ops',
    })
    await expect(readAccountAnalyticsQuery(graphqlRequest(multiOperationRaw))).resolves.toEqual({
      body: multiOperationRaw,
      scopes: ['account-analytics.read'],
    })
  })

  it('refuses unlisted datasets, mixed selections, alias smuggling, fragment smuggling, mutations, subscriptions, and malformed payloads', async () => {
    const queries = [
      // Unlisted datasets
      ...['kvOperationsAdaptiveGroups', 'queueMessageOperationsAdaptiveGroups', 'aiInferenceAdaptiveGroups'].map(
        (dataset) => `query { viewer { accounts { ${dataset} { count } } } }`,
      ),
      ...[
        'workersAnalyticsEngineAdaptiveGroups',
        'r2CatalogDataOperationsAdaptiveGroups',
        'r2sqlOperationsAdaptiveGroups',
      ].map((dataset) => `query { viewer { accounts { ${dataset} { count } } } }`),
      ...['__schema', '__type', '__typename'].map((field) => `query { viewer { accounts { ${field} } } }`),
      // Mixed allowed and disallowed selections
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } kvOperationsAdaptiveGroups { count } } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } name } } }',
      'query { viewer { accounts { r2OperationsAdaptiveGroups { count } __typename } } }',
      // Alias smuggling
      'query { viewer { accounts { r2OperationsAdaptiveGroups: name } } }',
      'query { viewer { accounts { d1AnalyticsAdaptiveGroups: kvOperationsAdaptiveGroups { count } } } }',
      // Fragment smuggling at viewer, accounts, and dataset levels
      'query { viewer { ...ViewerFields } } fragment ViewerFields on viewer { accounts { r2OperationsAdaptiveGroups { count } } }',
      'query { viewer { accounts { ...AccountFields } } } fragment AccountFields on account { r2OperationsAdaptiveGroups { count } }',
      'query { viewer { accounts { ... on account { r2OperationsAdaptiveGroups { count } } } } }',
      // Mutations and subscriptions
      'mutation { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
      'subscription { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
      // Missing or unknown operationName in a multi-operation document
      'query R2Ops { viewer { accounts { r2OperationsAdaptiveGroups { count } } } } query Other { viewer { accounts { d1AnalyticsAdaptive { count } } } }',
      // Structurally unrelated queries
      'query { zones { httpRequests1mGroups { count } } }',
      'query { viewer { zones { httpRequests1mGroups { count } } } }',
      'query { viewer { accounts { name } } }',
    ]

    for (const query of queries) {
      await expect(readAccountAnalyticsQuery(queryRequest(query))).resolves.toBeNull()
    }
    await expect(
      readAccountAnalyticsQuery(
        queryRequest('query R2Ops { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }', {
          operationName: 'Unknown',
        }),
      ),
    ).resolves.toBeNull()

    // Malformed payloads
    for (const raw of [
      '{',
      JSON.stringify({ query: '' }),
      JSON.stringify({ query: 42 }),
      JSON.stringify({
        query: 'query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
        variables: 'nope',
      }),
      JSON.stringify({
        query: 'query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }',
        operationName: '',
      }),
      JSON.stringify({ query: 'query { viewer { accounts { r2OperationsAdaptiveGroups { count } }' }),
    ]) {
      await expect(readAccountAnalyticsQuery(graphqlRequest(raw))).resolves.toBeNull()
    }
  })

  it('rejects missing and oversized GraphQL request bodies with 400', async () => {
    const missing = readAccountAnalyticsQuery(graphqlRequest(null))
    await expect(missing).rejects.toBeInstanceOf(HttpProblem)
    await expect(missing).rejects.toMatchObject({ status: 400 })

    const declared = readAccountAnalyticsQuery(
      graphqlRequest('{"query":"query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }"}', {
        'content-length': String(64 * 1024 + 1),
      }),
    )
    await expect(declared).rejects.toBeInstanceOf(HttpProblem)
    await expect(declared).rejects.toMatchObject({ status: 400 })

    const oversizedBody = JSON.stringify({
      query: `query { viewer { accounts { r2OperationsAdaptiveGroups { count } } } }`,
      variables: { padding: 'x'.repeat(64 * 1024) },
    })
    const streamed = graphqlRequest(oversizedBody)
    expect(streamed.headers.get('content-length')).toBeNull()
    const streamedResult = readAccountAnalyticsQuery(streamed)
    await expect(streamedResult).rejects.toBeInstanceOf(HttpProblem)
    await expect(streamedResult).rejects.toMatchObject({ status: 400 })
  })
})
