Feature: GitHub App adapter
  Realmroot Agents use a GitHub App installation without receiving its credentials.

  @journey:worker-runtime @entrypoint:http
  Scenario: The adapter runs as an independent Cloudflare Worker
    Given the Worker has its own D1 binding and provider secrets
    When an Agent request reaches the Worker
    Then no Node server or filesystem is required
    And DPoP replay and audit state are durably stored in D1

  @journey:github-contract @entrypoint:http
  Scenario: Realmroot registers GitHub as an external Resource Server
    Given the adapter publishes its own OAuth issuer
    When Realmroot discovers the installation Resource URL
    Then RFC 9728 metadata advertises the exact Resource and supported scopes
    And the metadata advertises authorization, credential, and revocation endpoints
    And the Resource advertises GitHub's installation-token operations with a service-desc link
    And each operation declares its native GitHub App permission scope

  @journey:github-provider-connection @entrypoint:http
  Scenario: One Realmroot owner keeps one GitHub external authorization across reauthorization
    Given a Realmroot owner has authorized a GitHub account and its App installations
    When the same owner reauthorizes that GitHub account
    Then the adapter keeps one stable external subject for the owner
    And replaces the installation authorization details with the newly authorized set

  @journey:github-account-center-reconnect @entrypoint:http
  Scenario: Updating GitHub authorization picks up App installations added since the last connection
    Given a Realmroot owner connected a GitHub account with several App installations
    And the owner has since installed the App on another organization
    When the owner updates the GitHub authorization from Account Center, requesting every advertised scope
    Then the authorization completes without a permission review
    And the installation authorization details are replaced by every current installation, including the new one
    And the Resource advertises only scopes that an App installation can grant
    But GitHub account permissions, which only user access tokens carry, are not advertised

  @journey:github-installation-permission-upgrade @entrypoint:http
  Scenario: Authorization resumes after a GitHub installation permission upgrade
    Given an existing GitHub App installation lacks a newly requested permission
    When the owner authorizes that permission through Realmroot
    Then the adapter preserves the original authorization transaction
    And opens the exact target installation's permission review
    And waits for GitHub's signed lifecycle event instead of expecting an unsupported browser callback
    And resumes the same Realmroot authorization when that target installation accepts the permission
    And returns automatically to the pending Realmroot approval
    But it does not show an adapter insufficient-scope page

  @journey:github-context-catalog @entrypoint:http
  Scenario: GitHub describes installation Contexts without exposing credentials
    Given the Adapter holds an active GitHub external authorization
    When Realmroot reads the advertised authorization-detail catalog with the connected subject token
    Then the adapter returns each active installation with its account name, stable installation ID, account type, and repository selection
    And reports the exact scopes currently granted by each installation
    And the response uses the shared authorization-detail catalog representation
    And the authorization detail type is a stable URI owned by the Adapter
    And every installation authorization detail the adapter emits carries the account login as its identifier
    But it does not expose installation credentials

  @journey:github-install-named-account @entrypoint:http
  Scenario: An Agent request names a GitHub account that is not yet a Context
    Given a Realmroot owner has connected GitHub App installations
    And an Agent's request names a GitHub account by identifier, without an installation ID
    When the owner authorizes that request
    Then an account the App is already installed on completes normally and is granted with the same identifier
    And an account without the App sends the owner to GitHub's install page with that account preselected
    And after the install the authorization completes with the new installation granted under that identifier
    But an install on a different account fails with an error that names both accounts
    And an account that does not exist on GitHub fails with an error that names it

  @journey:github-uncovered-accounts-authorize-error @entrypoint:http
  Scenario: Authorization fails at authorize time when a request names GitHub accounts the connection does not cover
    Given a Realmroot owner has connected GitHub App installations
    And an Agent's request carries installation details the connection does not cover
    When the owner authorizes that request
    Then a single identifier-only account without the App still sends the owner to GitHub's install page
    But several identifier-only accounts without the App fail with an error that names every uncovered account
    And an installation ID that disagrees with its identifier fails with an error that names the installation and both accounts
    And an installation ID the connection does not cover fails with an error that names it
    And an installation detail with an empty or non-string installation ID or identifier fails closed
    And the error names only the accounts the connection does not cover
    But a request covered by several installations requires every one of them to hold the requested scopes

  @journey:github-identifier-exchange @entrypoint:http
  Scenario: A token request names its installation by identifier
    Given a Realmroot owner's connection covers an installation on an account
    When Realmroot exchanges a token whose authorization detail names only that account's identifier
    Then the adapter accepts it as within the connection and checks the scopes that installation grants
    And a request with that token runs against that installation
    But an identifier the connection does not cover is rejected

  @journey:github-provider-revocation @entrypoint:http
  Scenario: Realmroot disconnects a GitHub Provider connection
    Given Realmroot holds an Adapter-issued refresh token for the Provider connection
    When Realmroot sends that token to the Adapter's OAuth revocation endpoint
    Then the refresh token and its installation authority become unusable
    And repeating standard OAuth revocation does not restore authority

  @journey:github-installation-lifecycle @entrypoint:http
  Scenario: GitHub installation lifecycle changes immediately constrain connected authority
    Given a Realmroot owner has connected one or more GitHub App installations
    When GitHub reports an installation deletion, suspension, restoration, or permission change
    Then the adapter verifies the delivery signature before changing installation context
    And rejects an oversized delivery before signature verification
    And the adapter immediately removes, suspends, restores, or updates the affected installation context
    And older lifecycle state cannot replace newer provider state
    And equal-timestamp suspension, authority reduction, and deletion cannot be undone by an ambiguous expansion
    And subsequent token issuance and execution use the updated Adapter-owned authority

  @journey:github-installation-created @entrypoint:http
  Scenario: A new App installation by a connected GitHub user becomes a Context without reconnecting
    Given a Realmroot owner has connected a GitHub account
    When that GitHub user installs the App on another account and GitHub reports the new installation
    Then the adapter verifies the delivery signature before changing installation context
    And adds the installation, its granted scopes, and its repository selection as a Context of that connection
    And records a resources-changed lifecycle event whose authority constraints include the new Context
    And replaying the same GitHub delivery does not apply the event twice
    But an installation made by a GitHub user without an active connection is ignored

  @journey:github-installation-resources @entrypoint:http
  Scenario: GitHub installation repository changes invalidate affected grants
    Given a Realmroot owner has connected a GitHub App installation
    When GitHub reports repositories added to or removed from the installation
    Then the adapter updates its provider-private repository membership immediately
    And equal-timestamp removal wins for the same repository while independent repository changes merge
    And subsequent token issuance excludes removed repositories
    And replaying the same GitHub delivery does not apply the event twice

  @journey:github-permission-translation @entrypoint:http
  Scenario: GitHub App permissions are exposed as Realmroot scopes
    Given the GitHub App installation grants metadata read and issues write
    When Realmroot completes the Provider connection
    Then the connection grants metadata:read, issues:read, and issues:write
    And provider permissions are absent from authorization details
    And authorization details identify the selected GitHub installation and its repository selection

  @journey:github-operation-permissions @entrypoint:http
  Scenario: GitHub operation permissions preserve alternatives and conjunctions
    Given GitHub documents each installation operation as permission alternatives containing required conjunctions
    When Realmroot discovers the GitHub service description
    Then each alternative is advertised as a separate OpenAPI security requirement
    And every permission in one conjunction is advertised together
    And every scope uses GitHub's native permission name without a provider prefix

  @journey:github-operation-authority @entrypoint:http
  Scenario: The adapter authorizes a published operation before using the installation
    Given an Agent token satisfies one or more permission alternatives for a GitHub REST operation
    When the Agent calls the original GitHub REST path through the adapter
    Then the adapter accepts the operation when any complete permission alternative is satisfied
    And rejects the operation before calling GitHub when none is satisfied
    And the short-lived GitHub credential uses the selected installation's approved permissions
    And the credential is never exposed to the Agent
    And slash-delimited Git reference names resolve to their documented operation

  @journey:github-workflow-file-authority @entrypoint:http
  Scenario: Workflow file writes require both GitHub permissions
    Given an Agent calls the GitHub repository contents endpoint
    When the target path is under .github/workflows
    Then the Agent must have contents:write and workflows:write
    And the short-lived GitHub installation credential requests both permissions
    But a write outside .github/workflows only requires contents:write

  @journey:github-transparent-proxy @entrypoint:http
  Scenario: An authorized Agent calls the original GitHub REST API
    Given the Agent presents a Realmroot DPoP access token for that installation
    And the token contains the GitHub permissions requested as Realmroot scopes
    When the Agent calls any GitHub REST path through the adapter
    Then query parameters do not change the DPoP target URI
    And the adapter authorizes the operation from the Agent scopes before calling GitHub
    And the adapter uses a short-lived credential for the selected installation without narrowing its permissions per operation
    And the adapter selects GitHub's API or upload origin for the original operation
    And the original method, path, query, body, status, and response headers are preserved
    And GitHub performs endpoint permission enforcement
    And the GitHub credential is never returned

  @journey:github-native-tool-discovery @entrypoint:http
  Scenario: GitHub advertises supported native tools
    When the Agent reads the GitHub Resource representation
    Then it advertises Git and GitHub CLI integrations with their supported executable names
    And each integration identifies the local broker protocol it requires
    And each integration names the authorization-detail field that selects the Context for a command's repository owner
    And each integration gives the URL where a controller installs the GitHub App on an account that is not yet a Context

  @journey:github-native-tool-scope-challenge @entrypoint:http
  Scenario: GitHub reports the authority required by a rejected native request
    Given a native GitHub request reaches a published operation
    And the selected Agent credential does not satisfy its permission requirements
    When the adapter rejects the request before calling GitHub
    Then the insufficient-scope challenge advertises each available permission alternative
    And it does not expose unavailable GitHub App permissions

  @journey:github-graphql-proxy @entrypoint:http
  Scenario: GitHub CLI sends GraphQL through approved Agent authority
    Given the Agent has an approved GitHub installation authority
    When GitHub CLI sends a GraphQL request through the adapter
    Then recognized GitHub CLI operations are authorized from the Agent scopes before calling GitHub
    And recognized operations use the selected installation's permissions without per-operation credential narrowing
    And opaque GraphQL requests remain constrained to the approved Agent scopes because their operation cannot be authorized structurally
    And the GraphQL request and response are preserved
    And unsupported createPullRequest, addComment, and mergePullRequest mutations use GitHub's installation-compatible REST operations
    And the GitHub credential is never returned

  @journey:github-cross-installation-boundary @entrypoint:http
  Scenario: GitHub operations stay inside one selected App installation
    Given an Agent selected a GitHub App installation
    When GitHub CLI tries to create a pull request in a repository outside that installation
    Then the adapter rejects the operation before requesting a write credential
    And explains that the target repository must belong to the selected App installation
    But it does not request broader user credentials or another OAuth application

  @journey:github-git-transport @entrypoint:http
  Scenario: Native Git uses the GitHub installation through the adapter
    Given the Agent has approved repository contents authority
    When Git performs Smart HTTP discovery, fetch, or push through the adapter
    Then the adapter authorizes the transport operation from the Agent scopes before calling GitHub
    And the adapter constrains the installation credential to that repository without narrowing its permissions
    And read transport requires contents read
    And write transport requires contents write and workflows write because the adapter cannot inspect the complete Git pack before forwarding it
    And the GitHub credential is never returned

  @journey:github-attributed-content @entrypoint:http
  Scenario: An authorized Agent writes attributed GitHub content
    Given the Agent has write authority for the selected GitHub installation
    And the selected repository belongs to the installation
    When the Agent writes user-visible GitHub content through any supported interface
    Then the adapter constrains the GitHub credential to that repository without narrowing its permissions
    And GitHub records the GitHub App as its native actor
    And every written body identifies the originating Realmroot Agent
    And the original GitHub response is returned unchanged

  @journey:github-reserved-attribution @entrypoint:http
  Scenario: An Agent cannot forge attribution
    Given the Agent has GitHub write authority
    When a written body contains a Realmroot attribution marker
    Then the adapter rejects the request before calling GitHub

  @journey:github-attributed-body-edit @entrypoint:http
  Scenario: An Agent edits a body that carries its own attribution
    Given the Agent created a GitHub item whose body ends with the Agent's attribution footer
    When the Agent writes back the body it read, with its own changes above the footer
    Then the adapter replaces that trailing footer with the Agent's current attribution before calling GitHub
    And the body carries exactly one attribution footer
    But a footer that names another Agent, or a marker anywhere else in the body, is still rejected

  @journey:provider-isolation @entrypoint:architecture
  Scenario: Provider adapters remain independently maintainable
    Given each Provider implementation owns its routes, storage, permission translation, and transformations
    When a new Provider adapter is added or an existing Provider is repaired
    Then no other Provider implementation needs to change
    And Provider implementations cannot import one another
