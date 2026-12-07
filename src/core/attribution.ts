import type { AgentDisplay } from './agent-info.js'
import { badRequest } from './problem.js'
import type { AgentPrincipal } from './realmroot-auth.js'

const marker = '<!-- realmroot-agent:'
const footerPattern =
  /(?:^|\r?\n\r?\n)---\r?\n\r?\n<sub data-realmroot-agent>[^\r\n]*<\/sub>\r?\n<!-- realmroot-agent: ([^\r\n]*) -->\s*$/

export function attributedBody(
  body: string | undefined,
  principal: AgentPrincipal,
  display: AgentDisplay,
  requestId: string,
) {
  const original = withoutOwnFooter(body ?? '', principal)
  if (original.includes(marker) || original.includes('data-realmroot-agent')) {
    throw badRequest('The body contains a reserved Realmroot attribution marker.', 'reserved-attribution')
  }
  const name = escapeMarkdown(display.name)
  const visible = `<sub data-realmroot-agent>🤖 Created by [${name}](${display.identityUrl}) via [Realmroot](https://realmroot.dev)</sub>`
  const machine = `${marker} issuer=${encodeURIComponent(principal.actor.issuer)} subject=${encodeURIComponent(principal.actor.subject)} request=${encodeURIComponent(requestId)} -->`
  return `${original}${original ? '\n\n' : ''}---\n\n${visible}\n${machine}`
}

function withoutOwnFooter(body: string, principal: AgentPrincipal) {
  const footer = footerPattern.exec(body)
  if (!footer) return body
  const identity = `issuer=${encodeURIComponent(principal.actor.issuer)} subject=${encodeURIComponent(principal.actor.subject)} `
  return footer[1]?.startsWith(identity) ? body.slice(0, footer.index) : body
}

function escapeMarkdown(value: string) {
  return value.replace(/[\\[\]()_*`]/g, '\\$&')
}
