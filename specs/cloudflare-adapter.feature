Feature: Cloudflare OAuth REST adapter
  Realmroot Agents use the Adapter as a standard external authorization server without receiving Cloudflare credentials.

  @journey:cloudflare-contract @entrypoint:http
  Scenario: Realmroot discovers the fail-closed Cloudflare REST contract
    Given the adapter pins an official Cloudflare OpenAPI commit and authenticated OAuth scope catalog
    When Realmroot reads the Cloudflare protected-resource metadata and service description
    Then every published operation declares at least one catalog-backed OAuth scope
    And every operation without provable OAuth authority is explicitly excluded
    And no unmatched path is forwarded

  @journey:cloudflare-token-exchange @entrypoint:http
  Scenario: The Adapter issues an external proof-bound Agent token
    Given the controller authorizes Cloudflare through the Adapter OAuth server
    And Cloudflare consent selects the accounts available to its provider credential
    When the Agent invokes a published Cloudflare operation
    Then Realmroot exchanges subject and actor tokens with the Adapter through RFC 8693
    And the Adapter issues the final DPoP token without Realmroot re-signing it
    And the Adapter token and stored Cloudflare credential scopes must authorize the operation
    And account and zone identifiers remain ordinary Cloudflare API parameters

  @journey:cloudflare-transparent-rest @entrypoint:http
  Scenario: An authorized operation is transparently forwarded to Cloudflare
    Given the Agent and Provider grants satisfy one published scope alternative
    When the Agent sends a Cloudflare REST request through the Adapter
    Then the method, path, query, body, conditional headers, idempotency key, and content type are preserved
    And inbound credentials, cookies, forwarding headers, and hop-by-hop headers are removed
    And the upstream origin is fixed to the Cloudflare v4 API
    And the status, body, ETag, pagination, rate-limit, and CF-Ray response data are preserved
    And no write request is automatically retried

  @journey:cloudflare-native-tool-discovery @entrypoint:http
  Scenario: Cloudflare advertises Wrangler and cf execution
    When the Agent reads the Cloudflare Resource representation
    Then it advertises Wrangler and cf integrations with their supported executable names
    And the integration identifies the local API-base broker protocol it requires
    And Wrangler-required Cloudflare routes missing from the official schema are explicitly pinned and scoped
    And Wrangler can inspect, deploy, and delete a Worker through the broker
    And Wrangler can create, update, inspect, and delete a Worker Preview through the broker
    And Wrangler can read and change an R2 bucket's configuration, custom domains, and objects through the broker
    And Wrangler can change a Worker's Preview base config through the broker

  @journey:cloudflare-native-tool-scope-challenge @entrypoint:http
  Scenario: Cloudflare reports the authority required by a rejected native request
    Given a Wrangler request reaches a published Cloudflare operation
    And the selected Agent credential satisfies none of its scope alternatives
    When the adapter rejects the request before Cloudflare forwarding
    Then the insufficient-scope challenge advertises every operation scope alternative

  @journey:cloudflare-wrangler-token-verification @entrypoint:http
  Scenario: Wrangler verifies its process-local credential before an operation
    Given the Agent has at least one approved Cloudflare scope
    When Wrangler calls the Cloudflare token verification endpoint through the adapter
    Then the adapter authenticates the Agent proof-bound credential
    And returns a Wrangler-compatible active credential response without exposing the Provider credential
    And Wrangler can resolve the Agent-facing user and approved Cloudflare accounts without a personal API token
    And personal membership roles are omitted because the command runs as the Agent rather than the controller

  @journey:cloudflare-wrangler-account-resolution @entrypoint:http
  Scenario: Wrangler resolves the approved account without a configured account ID
    Given the Agent has approved Cloudflare account read authority
    And neither CLOUDFLARE_ACCOUNT_ID nor a configured account_id is set
    When Wrangler looks up the memberships of its credential through the adapter
    Then each Cloudflare account the Provider credential can read is returned as an accepted membership
    And personal membership roles and permissions are omitted
    And without account read authority the adapter answers with an insufficient-scope challenge for it

  @journey:cloudflare-connectivity-directory @entrypoint:http
  Scenario: The Adapter publishes Connectivity Directory scopes for Workers VPC bindings
    Given the Agent holds connectivity-directory.read, connectivity-directory.bind, or connectivity-directory.admin authority
    When the Agent reads Connectivity Directory services through the Adapter
    Then the Adapter forwards the read with the matching Provider grant
    And the published Connectivity Directory routes advertise only admin authority for writes
    And a request whose Agent or Provider grant lacks the required scope is refused before Cloudflare forwarding

  @journey:cloudflare-d1-analytics @entrypoint:http
  Scenario: The Adapter publishes an account-scoped read-only D1 analytics operation
    Given the Agent holds account-analytics.read authority
    When the Agent sends the D1 usage GraphQL query through the Adapter
    Then the Adapter forwards the query to the fixed Cloudflare GraphQL origin with the read grant
    And a mutation or a query outside the D1 analytics datasets is refused as unpublished
    And no arbitrary GraphQL document is transparently proxied

  @journey:cloudflare-account-analytics @entrypoint:http
  Scenario: The Adapter publishes account-scoped read-only R2, Durable Object, and Workers analytics queries
    Given the Agent holds account-analytics.read authority
    When the Agent sends a read-only GraphQL query selecting allowlisted R2, Durable Object, or Workers analytics datasets under viewer.accounts
    Then the Adapter forwards the query to the fixed Cloudflare GraphQL origin with the read grant
    And any dataset outside the allowlist, any mixed allowed-and-disallowed selection, any fragment smuggling, or any mutation is refused as unpublished
    And an Agent or Provider grant without account-analytics.read is rejected before Cloudflare forwarding

  @journey:cloudflare-audit-privacy @entrypoint:http
  Scenario: Cloudflare transport audit excludes credentials and business payloads
    When a Cloudflare operation completes
    Then the audit records the Agent, operation ID, path template, selected scope, status, request ID, CF-Ray, and duration
    But it does not record tokens, authorization headers, query values, or body content
