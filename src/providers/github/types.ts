export type GitHubPermissionAccess = 'read' | 'write' | 'admin'
export type GitHubPermissions = Readonly<Record<string, GitHubPermissionAccess>>

export type GitHubInstallationTokenRequest = Readonly<{
  installationId: number
  permissions?: GitHubPermissions
  repositories?: readonly string[]
}>

export interface GitHubProvider {
  /** The App's permissions that an installation can grant; account permissions are excluded. */
  appPermissions(): Promise<GitHubPermissions>
  /** The App's URL slug, as in https://github.com/apps/<slug>. */
  appSlug(): Promise<string>
  openApiDocument(): Promise<Response>
  installationToken(input: GitHubInstallationTokenRequest): Promise<string>
  request(request: Request, installationToken: string, mode?: 'api' | 'git'): Promise<Response>
}

export type GitHubUser = Readonly<{ id: number; login: string; name: string | null }>
export type GitHubInstallation = Readonly<{
  id: number
  htmlUrl: string
  accountLogin: string
  targetType: string
  permissions: GitHubPermissions
  repositorySelection: 'all' | 'selected'
  repositories: readonly GitHubRepository[]
  updatedAt: string
}>

export type GitHubRepository = Readonly<{ id: number; fullName: string }>

export interface GitHubConnectionProvider {
  authorizationUrl(state: string): string
  exchangeUserCode(code: string): Promise<string>
  getUser(token: string): Promise<GitHubUser>
  listUserInstallations(token: string): Promise<GitHubInstallation[]>
  /** The numeric ID of a GitHub user or organization, or null when no account has that login. */
  accountId(token: string, login: string): Promise<number | null>
  /** The App install page; a target account ID preselects that account. */
  newInstallationUrl(state: string, targetId?: number): Promise<string>
  permissionUpdateUrl(installation: GitHubInstallation): string
}
