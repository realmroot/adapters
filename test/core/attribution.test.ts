import { describe, expect, it } from 'vitest'
import { attributedBody } from '../../src/core/attribution.js'

const principal = {
  subject: 'organization-1',
  issuer: 'https://id.realmroot.dev/api/auth',
  actor: { issuer: 'https://id.realmroot.dev/api/auth', subject: 'agt_123', profile: 'ai_agent' as const },
  scopes: new Set<string>(),
}

describe('Agent attribution', () => {
  it('adds visible and machine-readable identity without changing the original content', () => {
    const body = attributedBody(
      'Original body',
      principal,
      {
        name: 'Research [Agent]',
        picture: 'https://example.com/agent.png',
        identityUrl: 'https://id.example/agentinfo?sub=agt_123',
      },
      'request-1',
    )

    expect(body).toContain('Original body\n\n---')
    expect(body).toContain('Created by [Research \\[Agent\\]]')
    expect(body).toContain('issuer=https%3A%2F%2Fid.realmroot.dev%2Fapi%2Fauth')
    expect(body).toContain('subject=agt_123')
    expect(body).toContain('request=request-1')
  })

  it('rejects caller-supplied reserved attribution', () => {
    expect(() =>
      attributedBody(
        '<!-- realmroot-agent: forged -->',
        principal,
        { name: 'Agent', picture: 'https://example.com/a.png', identityUrl: 'https://example.com/agent' },
        'request-1',
      ),
    ).toThrow('reserved Realmroot attribution marker')
  })

  it('[spec: github-adapter/github-attributed-body-edit] replaces its own trailing footer when a read body is written back', () => {
    const created = attributedBody('Original body', principal, display, 'request-1')
    const edited = attributedBody(
      `${created.replace('Original body', 'Edited body')}\n`,
      principal,
      display,
      'request-2',
    )

    expect(edited).toBe(attributedBody('Edited body', principal, display, 'request-2'))
    expect(edited.match(/data-realmroot-agent/g)).toHaveLength(1)
    expect(attributedBody(created.replace('Original body', ''), principal, display, 'request-2')).toBe(
      attributedBody('', principal, display, 'request-2'),
    )
    expect(attributedBody(created.replaceAll('\n', '\r\n'), principal, display, 'request-2')).toBe(
      attributedBody('Original body', principal, display, 'request-2'),
    )
  })

  it('[spec: github-adapter/github-attributed-body-edit] still rejects another Agent footer and markers above the footer', () => {
    const other = { ...principal, actor: { ...principal.actor, subject: 'agt_other' } }
    const foreign = attributedBody('Original body', other, display, 'request-1')
    expect(() => attributedBody(foreign, principal, display, 'request-2')).toThrow(
      'reserved Realmroot attribution marker',
    )
    const own = attributedBody('Original body', principal, display, 'request-1')
    expect(() => attributedBody(`<!-- realmroot-agent: forged -->\n${own}`, principal, display, 'request-2')).toThrow(
      'reserved Realmroot attribution marker',
    )
  })
})

const display = { name: 'Agent', picture: 'https://example.com/a.png', identityUrl: 'https://example.com/agent' }
