export const GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE =
  'https://adapters.realmroot.dev/authorization-details/github-installation'

export type GitHubInstallationAuthorizationContext = {
  installationId: number
  accountLogin: string
  targetType: string
  repositorySelection: 'all' | 'selected'
  repositories: readonly { id: number; fullName: string }[]
}

export function githubInstallationAuthorizationDetail(context: GitHubInstallationAuthorizationContext) {
  return {
    type: GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE,
    installation_id: String(context.installationId),
    identifier: context.accountLogin,
    account_login: context.accountLogin,
    target_type: context.targetType,
    repository_selection: context.repositorySelection,
    ...(context.repositorySelection === 'selected'
      ? {
          repositories: context.repositories.map((repository) => ({
            id: String(repository.id),
            full_name: repository.fullName,
          })),
        }
      : {}),
  }
}

export function githubInstallationAuthorizationDetailDisplay(context: GitHubInstallationAuthorizationContext) {
  return {
    label: context.accountLogin,
    description: `${context.targetType} GitHub App installation`,
    metadata: {
      installation_id: String(context.installationId),
      target_type: context.targetType,
      repository_selection: context.repositorySelection,
    },
  }
}

/**
 * Whether a requested installation detail names this installation. A request names it by `installation_id`, by
 * `identifier` (the account login, compared case-insensitively as GitHub does), or by both, which must then agree.
 */
export function githubInstallationDetailSelects(
  detail: Record<string, unknown>,
  installation: { installationId: number | string; accountLogin: string },
) {
  if (detail.type !== GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE) return false
  const byId = typeof detail.installation_id === 'string'
  const byIdentifier = typeof detail.identifier === 'string'
  if (!byId && !byIdentifier) return false
  return (
    (!byId || detail.installation_id === String(installation.installationId)) &&
    (!byIdentifier || sameAccountLogin(detail.identifier as string, installation.accountLogin))
  )
}

/** The account a requested detail names by `identifier` alone, when it does not name an installation. */
export function githubRequestedAccountLogin(detail: Record<string, unknown>) {
  return detail.type === GITHUB_INSTALLATION_AUTHORIZATION_DETAIL_TYPE &&
    typeof detail.identifier === 'string' &&
    detail.identifier.length > 0 &&
    detail.installation_id === undefined
    ? detail.identifier
    : null
}

export function sameAccountLogin(left: string, right: string) {
  return left.toLowerCase() === right.toLowerCase()
}
