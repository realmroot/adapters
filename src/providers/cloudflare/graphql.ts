import { type DocumentNode, type FieldNode, getOperationAST, Kind, parse, type SelectionSetNode } from 'graphql'
import { z } from 'zod'
import { badRequest } from '../../core/problem.js'

const maxGraphqlRequestBytes = 64 * 1024
const requestSchema = z.object({
  query: z.string().min(1),
  variables: z.record(z.string(), z.unknown()).nullable().optional(),
  operationName: z.string().min(1).nullable().optional(),
})

// The Cloudflare GraphQL Analytics API serves usage datasets under
// viewer.accounts. The Adapter publishes only the read-only D1, R2, Durable
// Object, and Workers usage datasets, so the account-analytics.read grant can
// never reach a mutation or an unrelated dataset. Any other GraphQL document
// is refused as unpublished.
const analyticsDatasetScopes: ReadonlyMap<string, string> = new Map([
  ['d1AnalyticsAdaptiveGroups', 'account-analytics.read'],
  ['d1AnalyticsAdaptive', 'account-analytics.read'],
  ['d1QueriesAdaptiveGroups', 'account-analytics.read'],
  ['d1QueriesAdaptive', 'account-analytics.read'],
  ['r2OperationsAdaptiveGroups', 'account-analytics.read'],
  ['r2StorageAdaptiveGroups', 'account-analytics.read'],
  ['r2BandwidthUsageAdaptiveGroups', 'account-analytics.read'],
  ['durableObjectsInvocationsAdaptiveGroups', 'account-analytics.read'],
  ['durableObjectsPeriodicGroups', 'account-analytics.read'],
  ['durableObjectsStorageGroups', 'account-analytics.read'],
  ['durableObjectsSubrequestsAdaptiveGroups', 'account-analytics.read'],
  ['durableObjectsSqlStorageGroups', 'account-analytics.read'],
  ['workersInvocationsAdaptive', 'account-analytics.read'],
  ['workersInvocationsScheduled', 'account-analytics.read'],
  ['workersSubrequestsAdaptiveGroups', 'account-analytics.read'],
])

export type CloudflareAnalyticsQuery = { body: string; scopes: readonly string[] }

/**
 * Reads and validates the body of a POST to the published Cloudflare /graphql
 * operation. Returns the original body text and the required scopes when it is
 * an account-scoped, read-only analytics query over allowlisted datasets, and
 * null when it does not match the published operation. Oversized or malformed
 * bodies throw a bad-request problem.
 */
export async function readAccountAnalyticsQuery(request: Request): Promise<CloudflareAnalyticsQuery | null> {
  const raw = await boundedBody(request)
  return parseAccountAnalyticsQuery(raw)
}

function parseAccountAnalyticsQuery(raw: string): CloudflareAnalyticsQuery | null {
  let body: z.infer<typeof requestSchema>
  let document: DocumentNode
  try {
    body = requestSchema.parse(JSON.parse(raw))
    document = parse(body.query)
  } catch {
    return null
  }
  const operation = getOperationAST(document, body.operationName ?? undefined)
  if (operation?.operation !== 'query') return null

  const scopes = new Set<string>()
  const viewerFields = directFields(operation.selectionSet)
  if (!viewerFields || viewerFields.length === 0 || viewerFields.some((field) => field.name.value !== 'viewer')) {
    return null
  }
  for (const viewerField of viewerFields) {
    const accountFields = directFields(viewerField.selectionSet)
    if (
      !accountFields ||
      accountFields.length === 0 ||
      accountFields.some((field) => field.name.value !== 'accounts')
    ) {
      return null
    }
    for (const accountsField of accountFields) {
      const datasets = directFields(accountsField.selectionSet)
      if (!datasets || datasets.length === 0) return null
      for (const dataset of datasets) {
        const scope = analyticsDatasetScopes.get(dataset.name.value)
        if (!scope) return null
        scopes.add(scope)
      }
    }
  }
  return { body: raw, scopes: [...scopes].sort() }
}

// The published operation disallows fragments at the viewer, accounts, and
// dataset levels, so a fragment cannot smuggle a field outside the allowlist.
function directFields(selectionSet: SelectionSetNode | undefined): readonly FieldNode[] | null {
  if (!selectionSet) return null
  const fields: FieldNode[] = []
  for (const selection of selectionSet.selections) {
    if (selection.kind !== Kind.FIELD) return null
    fields.push(selection)
  }
  return fields
}

async function boundedBody(request: Request): Promise<string> {
  const declared = Number(request.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > maxGraphqlRequestBytes) throw requestTooLarge()
  if (!request.body) throw badRequest('Cloudflare GraphQL request body is required.')
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > maxGraphqlRequestBytes) {
      await reader.cancel()
      throw requestTooLarge()
    }
    chunks.push(value)
  }
  const bytes = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  return new TextDecoder().decode(bytes)
}

function requestTooLarge() {
  return badRequest(`Cloudflare GraphQL requests may not exceed ${maxGraphqlRequestBytes} bytes.`)
}
