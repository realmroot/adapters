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
// viewer.accounts. The Adapter publishes only the read-only D1 usage datasets,
// so the account-analytics.read grant can never reach a mutation or an
// unrelated dataset. Any other GraphQL document is refused as unpublished.
const d1AnalyticsDatasets = new Set([
  'd1AnalyticsAdaptiveGroups',
  'd1AnalyticsAdaptive',
  'd1QueriesAdaptiveGroups',
  'd1QueriesAdaptive',
])

/**
 * Reads and validates the body of a POST to the published Cloudflare /graphql
 * operation. Returns the original body text when it is an account-scoped,
 * read-only D1 analytics query, and null when it does not match the published
 * operation. Oversized or malformed bodies throw a bad-request problem.
 */
export async function readD1AnalyticsQuery(request: Request): Promise<string | null> {
  const raw = await boundedBody(request)
  return isD1AnalyticsReadQuery(raw) ? raw : null
}

function isD1AnalyticsReadQuery(raw: string): boolean {
  let body: z.infer<typeof requestSchema>
  let document: DocumentNode
  try {
    body = requestSchema.parse(JSON.parse(raw))
    document = parse(body.query)
  } catch {
    return false
  }
  const operation = getOperationAST(document, body.operationName ?? undefined)
  if (operation?.operation !== 'query') return false

  const viewerFields = directFields(operation.selectionSet)
  if (!viewerFields || viewerFields.length === 0 || viewerFields.some((field) => field.name.value !== 'viewer')) {
    return false
  }
  for (const viewerField of viewerFields) {
    const accountFields = directFields(viewerField.selectionSet)
    if (
      !accountFields ||
      accountFields.length === 0 ||
      accountFields.some((field) => field.name.value !== 'accounts')
    ) {
      return false
    }
    for (const accountsField of accountFields) {
      const datasets = directFields(accountsField.selectionSet)
      if (!datasets || datasets.length === 0 || datasets.some((field) => !d1AnalyticsDatasets.has(field.name.value))) {
        return false
      }
    }
  }
  return true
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
