# ResolveX

ResolveX is an incident-management REST API built with Spring Boot, PostgreSQL,
Flyway, Docker, Testcontainers, and OpenAPI. It currently supports incident
creation, retrieval, updates, deletion, filtering, sorting, pagination, and
grouping.

This document is the proposed security architecture for authentication,
authorization, user ownership, and incident assignment. It is a design record,
not a claim that these capabilities are already implemented.

## 1. Decision Summary

ResolveX should initially use the following design:

- Stateless HTTP authentication using short-lived, signed JSON Web Tokens
  (JWTs).
- PostgreSQL as the source of truth for user accounts, roles, incident creators,
  and incident assignees.
- Role-based access control (RBAC) with one fixed role per user: `ADMIN`,
  `AGENT`, or `VIEWER`.
- Object-level authorization for incidents: an AGENT may update only an incident
  assigned to them, while an ADMIN can manage every incident.
- Administrator-only user provisioning for the first release. Public
  registration is not appropriate for an internal incident-management system.
- A nullable incident assignee, because a newly reported incident may be
  unassigned.
- No user-group, team, dynamic-role, permission, or refresh-token tables in the
  first release. An append-only `audit_events` table records changes and
  sign-in attempts (section 6.4). Their need will be reassessed after the core
  workflow is in use.

This design gives a secure, understandable foundation without prematurely
introducing a complex identity-and-access-management system.

## 2. Architecture

### 2.1 Stateless API architecture

ResolveX will be stateless with respect to login sessions. A successful login
returns an access token. The client sends that token with every protected API
request:

```http
Authorization: Bearer <access-token>
```

The application validates the token on every request and does not keep an HTTP
session in application memory. PostgreSQL still stores durable business data,
including users, password hashes, roles, incidents, and assignment references.
Stateless means only that the server does not store a per-login web session.

```text
Untrusted client                  ResolveX API                   PostgreSQL
       |                                |                              |
       | POST /auth/login               |                              |
       | email + password               |--- find active user -------->|
       |                                |<-- user + password hash ------|
       |                                |    verify password             |
       |<--- short-lived JWT -----------|                              |
       |                                                               |
       | GET /incidents/{id}            |                              |
       | Bearer JWT                     |                              |
       |------------------------------->| validate signature + expiry   |
       |                                | load current user/role ------>|
       |                                | object-level access check     |
       |<--- permitted response --------|                              |
```

This fits a REST API and Docker deployment: any healthy ResolveX application
container can process a request without requiring session affinity or shared
server-memory state.

### 2.2 Authentication versus authorization

Authentication answers **who is making the request?** A user provides an email
and password at login. The API finds the account, compares the supplied password
with the stored password hash, and issues a signed token if they match.

Authorization answers **may this authenticated user perform this action on this
resource?** It has two layers:

1. **Role-level authorization:** Is the user's role permitted to call this type
   of endpoint?
2. **Object-level authorization:** For a specific incident, is the user the
   assignee or an administrator? This prevents an AGENT from changing another
   AGENT's assigned incident merely by guessing its ID.

Both checks are necessary. Role-only authorization is not sufficient once
incidents are assigned to particular users. OWASP identifies missing object-level
authorization as a major API risk; it must be tested for every endpoint that
accepts an incident or user identifier. [OWASP API Security guidance](https://devguide.owasp.org/en/07-training-education/07-api-top-ten/)
and [OWASP's BOLA testing guide](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization/)
cover this risk.

## 3. Assets, Threats, and Trust Boundaries

### 3.1 Assets to protect

| Asset | Why it matters | Protection direction |
| --- | --- | --- |
| Passwords and password hashes | Account takeover if exposed or weakly stored | Slow password hashing, never return or log values |
| JWT signing key | Forged tokens if exposed | Environment secret manager, rotation procedure, never Git |
| JWT access token | Bearer credential; theft allows impersonation until expiry | HTTPS, short expiry, client-side storage policy |
| User accounts and roles | Role changes can grant administrative power | ADMIN-only provisioning and authorization checks |
| Incident content and assignments | May contain sensitive operational information | Authenticated access and object-level checks |
| Database credentials | Database compromise if leaked | `.env` ignored by Git; production secret store |
| Audit and security events | Needed to investigate misuse | Append-only or protected event records in a later phase |

### 3.2 Primary threats and mitigations

| Threat | Example | Primary mitigation |
| --- | --- | --- |
| Credential stuffing or password guessing | Repeated login attempts | Rate limiting, generic failures, strong password policy |
| Password database exposure | A database backup is leaked | BCrypt password hashes and least-privileged DB account |
| Token theft | Token is copied from browser storage or logs | HTTPS, short expiry, do not log tokens, secure client storage |
| Token forgery | Attacker attempts to sign an ADMIN token | Strong signing key and strict signature/algorithm validation |
| Vertical privilege escalation | AGENT calls an ADMIN-only endpoint | Deny-by-default route rules and role tests |
| Horizontal privilege escalation | AGENT updates another AGENT's incident | Assignment-aware object-level authorization |
| User enumeration | Login reveals whether an email exists | Identical generic failure responses |
| Secret exposure | JWT or DB secret is committed to Git | `.env` ignored, `.env.example` contains placeholders only |
| SQL injection | Filter or login input alters a query | JPA parameter binding, DTO validation, no dynamic SQL concatenation |
| Accidental data exposure | API response includes a password hash | Separate response DTOs; never expose entity directly |

NIST recommends throttling failed authentications and secure, salted password
verification storage. [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)
also emphasizes rate limiting as a defence against online guessing. OWASP
recommends slow password-hashing algorithms such as Argon2id, bcrypt, or PBKDF2;
BCrypt is appropriate for this Spring application because it is supported by
Spring Security. [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

### 3.3 Trust boundaries

```text
[Browser / API client] -- untrusted input and bearer credential --> [ResolveX API]
                                                                    |
                                                                    | trusted database connection
                                                                    v
                                                               [PostgreSQL]

[Docker/.env or production secret store] -- secrets --> [ResolveX API]
```

- **Client to API:** Treat every header, path variable, query parameter, request
  body, and JWT as untrusted until validated. TLS/HTTPS is mandatory outside
  local development.
- **API to PostgreSQL:** Only the application database user can cross this
  boundary. End users must never connect directly to PostgreSQL.
- **Secrets to API:** The JWT signing key and database password are trusted only
  when injected through deployment configuration. They must not appear in source
  control, API responses, logs, or Swagger examples.
- **Role to action:** A valid token crosses the identity boundary, but each
  endpoint still has to cross the role and object-access boundaries explicitly.

## 4. Authentication Design

### 4.1 Account lifecycle

The first release should use controlled, administrator-only provisioning:

1. A deployment bootstrap process creates the first ADMIN account securely:
   with `BOOTSTRAP_ADMIN_ENABLED=true` and no enabled ADMIN yet, the application
   creates one from the `BOOTSTRAP_ADMIN_*` settings. The password must pass the
   same rules as any new password (section 4.2.1), and the application refuses
   to start if it is still a placeholder such as the `.env.example` value. Turn
   bootstrap off again once the first ADMIN exists.
2. An ADMIN creates, enables, disables, and assigns a role to later users.
3. A user signs in through `POST /auth/login` with email and password.
4. ResolveX issues an access token only for an enabled user whose password
   matches.
5. Disabling a user blocks future logins immediately. Per-request account-state
   checks also make a disabled account's previously issued token ineffective.
6. Disabling a user, or moving them to VIEWER, returns their open incidents
   (New, Work In Progress, Solution Proposed) to the unassigned queue in the same
   change, so no work sits with an account nobody can act through. Each release
   is audited as `INCIDENT_ASSIGNED` by the ADMIN, with the reason
   (`ASSIGNEE_DISABLED` or `ASSIGNEE_ROLE_CANNOT_HOLD_INCIDENTS`). Closed and
   Cancelled incidents keep their assignee as a record of who handled them.
   An assignment cannot slip in while an account is being disabled: assigning,
   claiming, or an agent creating an incident holds a shared lock on the
   assignee's row and re-checks the account, and disabling takes the same row
   first. Whichever runs second sees the other's result, so an incident never
   ends up with an account that is disabled.

Public `POST /auth/register` should not be included initially. An incident tool
typically has an identified workforce and should not allow anonymous internet
users to create accounts. Registration can be introduced later if ResolveX
becomes a customer-facing product, with email verification and abuse controls.

### 4.2 Password handling

- Store only `password_hash`, never a plain password or reversible encryption.
- Use Spring Security's `BCryptPasswordEncoder`; each hash includes a salt.
- Do not write passwords, password hashes, authorization headers, or tokens to
  application logs.
- Use a minimum password length policy, reject known-compromised/common
  passwords when provisioning, and permit password manager paste support.
- Do not use arbitrary composition rules such as "one uppercase, one symbol" as
  the only strength control. NIST focuses on password length, blocklists, and
  throttling rather than routine composition rules. [NIST implementation FAQ](https://pages.nist.gov/800-63-4-Implementation-Resources/faqs/index.html)
- Return the same response for unknown email, wrong password, or disabled login
  if disclosure of account existence is a concern: `401 Invalid email or password`.
- Rate-limit login attempts by account and IP address. The exact production
  implementation can live at an API gateway, reverse proxy, or application
  layer; it must be in place before public exposure.

### 4.2.1 Changing and resetting passwords

- `PUT /users/me/password` (any signed-in user) takes `currentPassword` and
  `newPassword`. The new password follows the provisioning rules (15+
  characters, at most 72 bytes) and must differ from the current one. The
  response is a sign-in response with a new access token.
- A wrong current password returns 400 and is audited as
  `PASSWORD_CHANGE_FAILED`. It counts towards the same per-account lockout as a
  failed sign-in (5 per 15 minutes by default), so a stolen token cannot be used
  to guess the password any faster than the sign-in form allows.
- `PUT /users/{id}/password` (ADMIN) sets a new password for another user and
  returns 204. It also clears that account's failed sign-in count. ADMINs use
  the self-service endpoint for their own account, and the reserved Historical
  Import account cannot be reset (both 409).
- Wherever a password is set (account creation, self-service change, ADMIN
  reset), `PasswordScreen` also refuses passwords that are easy to guess despite
  their length (400, with the reason): ones in a bundled list of leaked
  passwords (about 11,000 entries of 15+ characters from SecLists, see
  `src/main/resources/security/breached-passwords.NOTICE.txt`); repetitive or
  sequential ones (a repeated chunk, or a run such as `12345678` or `qwerty`
  making up half the password); and ones containing the service name or the
  user's email name. The list is bundled, so no part of a password leaves the
  server. Sign-in is not affected, so existing passwords keep working.
- Every change or reset (`PASSWORD_CHANGED`, `PASSWORD_RESET` in the audit log,
  never with the password) signs the account out everywhere. Each user has a
  `session_version` (migration V13) that is copied into every access token as
  the `sv` claim; a change raises it, and the JWT filter rejects tokens that
  carry an older value (401, audited as `TOKEN_REJECTED` with reason
  `SESSION_ENDED`). A counter is used rather than comparing timestamps because
  token issue times only have one-second precision.

### 4.3 Login API

Proposed public endpoint:

```http
POST /auth/login
Content-Type: application/json

{
  "email": "agent@resolvex.example",
  "password": "user-supplied-secret"
}
```

Successful response shape:

```json
{
  "accessToken": "<JWT>",
  "tokenType": "Bearer",
  "expiresInSeconds": 1800,
  "user": {
    "id": 42,
    "name": "Asha Patel",
    "email": "agent@resolvex.example",
    "role": "AGENT"
  }
}
```

The response does not return `password_hash`, internal security flags, or any
token secret.

### 4.4 JWT design and lifecycle

For the initial single-service deployment, use a strongly random HMAC SHA-256
signing secret supplied by environment configuration. The secret must have at
least 256 bits of randomness. Asymmetric keys (for example, RS256) are useful
later if independent services need to validate tokens without holding the signing
private key; they are unnecessary complexity for the first ResolveX release.

Minimal token claims:

```json
{
  "iss": "resolvex-api",
  "sub": "42",
  "email": "agent@resolvex.example",
  "role": "AGENT",
  "iat": 0,
  "exp": 0,
  "jti": "unique-token-id"
}
```

| Claim | Purpose |
| --- | --- |
| `iss` | Identifies ResolveX as issuer; validation rejects another issuer. |
| `sub` | Stable user ID, not a mutable email address. |
| `email` | Helpful display/identity claim; not authoritative over database state. |
| `role` | Initial authorization hint; current database role remains authoritative. |
| `iat` | Issued-at time for diagnostics and lifecycle checks. |
| `exp` | Hard token expiry. Initial recommendation: 30 minutes. |
| `jti` | Unique ID for future revocation/auditing support. |

Validation must reject a token with a missing or invalid signature, unsupported
algorithm, wrong issuer, expired timestamp, malformed claims, or unknown user.
For each protected request, ResolveX should load the active user and use the
current database role rather than blindly trusting a role embedded in an older
token. This is one small database lookup per protected request, but it makes
role changes and account disabling effective immediately.

Initial scope: **access token only**, 30-minute expiry, no refresh-token
endpoint. This keeps HTTP requests stateless while accepting that logout is
effectively handled by client-side token removal and short expiry. Later, if
long-lived browser sessions are a product need, add rotated refresh tokens stored
as hashed records in a dedicated `refresh_tokens` table. That would introduce
intentional server-side token lifecycle state, but the API itself remains free of
HTTP sessions.

For a browser frontend, do not store JWTs in `localStorage` or `sessionStorage`.
OWASP warns that script running in the origin can read those stores. Prefer an
`HttpOnly`, `Secure`, appropriately `SameSite` cookie or a backend-for-frontend
pattern, and design CSRF protection accordingly. [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## 5. Authorization and RBAC

### 5.1 Initial roles

The proposed roles cover the major operational responsibilities of a small
incident-management team:

| Role | Purpose | What it must not do |
| --- | --- | --- |
| `ADMIN` | Platform administrator and incident supervisor. Manages users and all incidents. Keep to a small number of accounts. | Should not bypass audit logging or database controls. |
| `INCIDENT_MANAGER` | Incident supervisor. Updates any incident, assigns, reassigns, or unassigns incidents, and cancels or reopens them. | Must not manage users or roles, or delete incidents. |
| `AGENT` | Operational responder. Creates incidents (assigned to them automatically), works on incidents assigned to them, and claims unassigned ones. | Must not manage users, change roles, delete incidents, update another agent's incident, or reassign incidents to other users. |
| `VIEWER` | Stakeholder, requester, or observer. Can read incident data. | Must not create, update, assign, delete, or manage users. |

This model applies the least-privilege and deny-by-default principles recommended
by OWASP. New endpoints must be denied unless an explicit rule grants access.
[OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

### 5.2 Permission matrix

`Own/assigned` means the AGENT is the current `assigned_to_user_id`; updating an
unassigned incident assigns it to the AGENT (a claim). `Any` means the role can
act on every incident. Assignment changes use `PUT /incidents/{id}/assignee`.

Duplicate, mistaken, or test incidents are retired by setting the status to
`Cancelled`, which keeps the record and its history. Permanent deletion is an
ADMIN-only purge for data that must not be kept (for example, a secret pasted
into an incident). The audit log records who purged the incident and when, plus
its non-free-text fields; titles and descriptions are never stored in the audit
log, so a purge removes them completely.

| Capability | ADMIN | INCIDENT_MANAGER | AGENT | VIEWER |
| --- | --- | --- | --- | --- |
| Sign in | Yes | Yes | Yes | Yes |
| List and read incidents | Any | Any | Any | Any |
| Create an incident | Yes (unassigned) | Yes (unassigned) | Yes (assigned to self) | No |
| Update incident content/status/priority | Any | Any | Own/assigned or unassigned (claims it) | No |
| Assign or reassign an incident | Any, to an enabled ADMIN/INCIDENT_MANAGER/AGENT | Same as ADMIN | Claim unassigned; release own | No |
| Cancel an incident, or change a cancelled one | Any | Any | No | No |
| Permanently delete (purge) an incident | Any; audited | No | No | No |
| Create users | Yes | No | No | No |
| Enable/disable users | Yes | No | No | No |
| Change user roles | Yes | No | No | No |
| View user directory | Yes (full) | Assignable users only (`GET /users/assignable`) | No | No |

The recommended rule is that any authenticated role can view all incidents. If
incident data later becomes tenant-, team-, or confidentiality-scoped, this rule
must change to a membership or group-based visibility check.

### 5.3 Are these roles enough?

Yes, for the initial product scope. They separate platform administration,
incident response, and read-only access without role overlap. Adding roles now
without concrete duties makes policies difficult to review and test.

`INCIDENT_MANAGER` (originally listed here as `MANAGER`) was added because
assignment otherwise required full ADMIN rights, which would multiply privileged
accounts. It mirrors the incident-supervisor tier found in ServiceNow, PagerDuty,
and Opsgenie.

Potential later roles, only when a real workflow demands them:

| Candidate role | When it becomes justified |
| --- | --- |
| `REQUESTER` | External users must create and view only incidents they submitted. |
| `AUDITOR` | Compliance staff need read-only access to incidents and audit events. |
| `TEAM_LEAD` | Several teams need local assignment authority without global ADMIN power. |

Do not create these roles until their exact permissions and responsible business
owner are known.

### 5.4 RBAC database approach: fixed roles now, flexible RBAC later

For three stable roles, a `role` enum column on `users` is the correct first
implementation. It is simple, database-constrained, easy to query, and prevents
ambiguous multi-role combinations. This is still RBAC: the role grants the
application-defined permissions.

Do **not** add `roles`, `permissions`, `user_roles`, and `role_permissions`
tables now. They are appropriate only when administrators must configure
permissions dynamically, a user needs several independent roles, or permission
sets vary by tenant/team. At that point, migrate deliberately to:

```text
roles(id, code, name, description)
permissions(id, code, description)
user_roles(user_id, role_id)
role_permissions(role_id, permission_id)
```

Until that need exists, the four-table model increases migration, query, testing,
and administration complexity without providing a product benefit.

## 6. Users, Ownership, and Assignment Data Model

### 6.1 New `users` table: first-release schema

The table should be created by a new versioned Flyway migration, for example
`V4__add_users_and_incident_assignment.sql` once implementation begins.

```sql
CREATE TABLE users (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    email VARCHAR(320) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_role
        CHECK (role IN ('ADMIN', 'AGENT', 'VIEWER'))
);

CREATE INDEX idx_users_role ON users (role);
CREATE INDEX idx_users_enabled ON users (enabled);
```

| Field | Purpose and rules |
| --- | --- |
| `id` | Internal immutable primary key. Use this for foreign keys and JWT `sub`. |
| `name` | Display name. Required, not an authorization identifier. |
| `email` | Login identifier. Required and unique; normalize consistently before storage and lookup. |
| `password_hash` | BCrypt output only. Never exposed by a response DTO or log. |
| `role` | One fixed RBAC role: `ADMIN`, `AGENT`, or `VIEWER`. |
| `enabled` | Allows an ADMIN to suspend access without deleting historical ownership. |
| `created_at` | Account creation time. |
| `updated_at` | Last account modification time. |

All timestamps (`users`, `incidents`, `audit_events`) are stored as
`TIMESTAMPTZ` and mapped to `java.time.Instant`, so they name an absolute moment
whatever zone the server or database runs in. The API returns them in UTC, for
example `2026-12-04T18:14:53.694324Z`. Migration V11 converted the original
`TIMESTAMP` columns, reading their existing values as UTC.

The API never converts times to other zones. Clients convert them to the
viewer's own time zone for display; in a browser, `new Date(value).toLocaleString()`
does this.

Use a `UserResponse` DTO that omits `password_hash`. Keep a separate
`CreateUserRequest` and `UpdateUserRequest`; neither entity nor request should
be returned directly from a controller.

### 6.2 Changes required to `incidents`

Creating users without associating them to incidents would lose accountability
and make assignment-aware authorization impossible. The migration-safe sequence
adds two initially nullable foreign-key columns, backfills the creator, then
makes the creator mandatory:

```sql
ALTER TABLE incidents
    ADD COLUMN created_by_user_id BIGINT NULL,
    ADD COLUMN assigned_to_user_id BIGINT NULL;

-- After every existing incident has a valid creator:
ALTER TABLE incidents
    ALTER COLUMN created_by_user_id SET NOT NULL,
    ADD CONSTRAINT fk_incidents_created_by_user
        FOREIGN KEY (created_by_user_id) REFERENCES users(id),
    ADD CONSTRAINT fk_incidents_assigned_to_user
        FOREIGN KEY (assigned_to_user_id) REFERENCES users(id);

CREATE INDEX idx_incidents_created_by_user_id
    ON incidents (created_by_user_id);

CREATE INDEX idx_incidents_assigned_to_user_id
    ON incidents (assigned_to_user_id);
```

| Incident field | Required? | Purpose |
| --- | --- | --- |
| `created_by_user_id` | Yes for every new incident | Records the authenticated user who created it; never accept this from a client body. |
| `assigned_to_user_id` | No | Current responsible AGENT. It starts as `NULL` when unassigned. Only ADMIN can assign or reassign in the first-release policy. |

The authenticated principal, not a request field, supplies `created_by_user_id`.
An ADMIN-only assignment endpoint or assignment attribute in an ADMIN-restricted
update request supplies `assigned_to_user_id`.

### 6.3 Migration treatment for existing incidents

The current database already has incidents. A migration cannot add a `NOT NULL`
creator reference until a valid user exists to own older records. The safe
sequence is:

1. Create `users` and insert a controlled bootstrap ADMIN.
2. Add `created_by_user_id` as temporarily nullable and `assigned_to_user_id` as
   nullable.
3. Backfill existing incidents' creator with the bootstrap ADMIN, or preferably
   a clearly labelled historical-import account such as `system@resolvex.local`.
4. Verify no incident has a null creator.
5. Alter `created_by_user_id` to `NOT NULL`.
6. Add foreign keys and indexes.

The final migration should be written only after the bootstrap strategy is
agreed, because production migration code must never invent or expose a real
administrator password. Bootstrap credentials should be supplied securely at
deployment or created through a one-time administrator command.

### 6.4 Audit log

Every change, sign-in attempt, and refused request is recorded in the
append-only `audit_events` table (migration V7), so investigators can establish
who did what, to which record, and when, and who tried what they were not
allowed to.

```text
audit_events
  id
  occurred_at      -> TIMESTAMPTZ, when the action happened
  actor_user_id    -> who; null for the system or an unauthenticated caller
  actor_email      -> who, as it was at the time
  action           -> INCIDENT_CREATED | INCIDENT_UPDATED | INCIDENT_ASSIGNED |
                      INCIDENT_DELETED | USER_CREATED | USER_UPDATED |
                      LOGIN_SUCCEEDED | LOGIN_FAILED | LOGIN_THROTTLED |
                      ACCESS_DENIED | TOKEN_REJECTED
  entity_type      -> INCIDENT | USER | REQUEST
  entity_id        -> which record (no foreign key, so history outlives deletes)
  changes          -> JSONB {"field": {"from": old, "to": new}} for updates
  details          -> JSONB record on create/delete (free text redacted);
                      reason on failed login; method, path, and reason
                      on refused requests
  client_ip        -> connecting address
```

Rules:

- Changes are recorded in the same transaction as the change itself. If the
  audit row cannot be written, the change rolls back; rejected or failed
  operations leave no entry. Updates that change nothing are not recorded.
- Deleting an incident records its final status, priority, category, creator,
  and assignee, so a purge remains traceable.
- Login attempts are recorded in their own transaction, so failures are kept.
  The caller always sees the generic "Invalid email or password"; only the
  audit log records the reason (`UNKNOWN_EMAIL`, `ACCOUNT_DISABLED`,
  `INVALID_PASSWORD`).
- Refused requests are recorded in their own transaction:
  - `ACCESS_DENIED`: an authenticated caller got 403, whether from a route rule
    or an object-level check such as an agent editing another agent's incident.
    The actor is the caller; details hold the method and path.
  - `TOKEN_REJECTED`: a bearer token was presented and rejected (401). Details
    hold the reason (`MISSING_TOKEN`, `MALFORMED`, `BAD_SIGNATURE`, `EXPIRED`,
    `WRONG_ISSUER`, `INVALID_CLAIMS`, `ACCOUNT_UNAVAILABLE`) and, only when the
    signature verified, the token's subject as `subjectUserId`. The token is
    never stored.
  - Requests with no credentials at all are not recorded; they are routine.
  - Writes are capped at 10 per source (user for 403s, client address for
    tokens) and 300 overall per minute
    (`app.rejected-request-audit.*`). Requests over the cap are refused as
    usual, and the suppression is logged once. Each recorded rejection is also
    logged as a `WARN` line with control characters stripped.
- Only allow-listed fields are recorded. Passwords, password hashes, and tokens
  never reach the audit log.
- Free text (incident title and description) is recorded only as
  `{"redacted": true, "length": n}`. People paste secrets and personal data into
  free text, and audit rows cannot be edited, so storing the text would make it
  impossible to remove. The log still shows who changed it and when. Migration V9
  converted rows written before this rule.
- The database rejects `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_events`
  through triggers. There is no write API.
- `GET /audit-events` is ADMIN-only and filters by `entityType`, `entityId`,
  `actorUserId`, `action`, and a `from`/`to` time range, newest first.

Production follow-ups:

- ~~Run the application with a database role that has only `INSERT` and
  `SELECT` on `audit_events`.~~ Done; see section 10.2.
- ~~Behind a reverse proxy, configure `server.forward-headers-strategy` so
  `client_ip` reflects the real client.~~ Done; see section 10.1.
- Decide a retention period (for example, at least one year) and archive
  older events rather than deleting them ad hoc.

## 7. Groups and Teams

A group is a collection of users, usually representing a team such as Network,
Database, or Platform Operations. Groups typically require membership and perhaps
group-scoped permissions:

```text
groups(id, name, description, enabled, created_at, updated_at)
user_groups(user_id, group_id, joined_at)
```

An incident could then carry `assigned_group_id`, and an authorization rule might
allow any member of that group to work on it.

### Decision: defer groups

Groups are **not necessary now** because the confirmed first-release workflow
has individual AGENT assignment, a small fixed role set, and no requirement that
several users jointly own a queue. Adding groups prematurely raises unresolved
questions:

- Can a user be in several groups?
- Can an AGENT from any group view every incident or only their group's?
- Does a group lead assign work?
- What happens when an incident is moved between groups?
- Is assignment to a person, group, or both required?

Add groups later when at least one real business rule needs them, such as
team-specific queues, group-level incident visibility, or assignment to an
on-call team. When added, groups should be an authorization boundary, not merely
a display label. At that time, introduce `groups`, `user_groups`, and optionally
`incidents.assigned_group_id`, plus membership-aware authorization tests.

## 8. Spring Security Component Design

The implementation should keep security responsibilities separated:

```text
config/
  SecurityConfig
    - Stateless configuration
    - Public-route allowlist
    - Deny-by-default authorization rules
    - Password encoder bean

security/
  JwtService
    - Creates signed tokens
    - Validates signature, algorithm, issuer, and expiry
  JwtAuthenticationFilter
    - Reads Authorization: Bearer header
    - Establishes authenticated principal after validation
  AuthenticatedUser
    - Current user ID, email, role, and enabled state

entity/
  User
  UserRole

repository/
  UserRepository

service/
  AuthenticationService
    - Login and password verification
  UserService
    - ADMIN-controlled user management
  IncidentAuthorizationService
    - Role and assignment checks for an incident

controller/
  AuthController
  UserController
  IncidentController
```

`SecurityConfig` handles broad HTTP rules. `IncidentAuthorizationService` handles
the business-specific check that an AGENT is assigned to a particular incident.
Keeping this logic out of the controller makes it reusable and straightforward to
test.

## 9. Route Policy

| Route or route family | Authentication | Authorization |
| --- | --- | --- |
| `POST /auth/login` | Public | Public, rate limited |
| `GET /health` | Public | Public health indicator only; no secrets |
| `/swagger-ui/**`, `/v3/api-docs/**` | Public in development | Consider restricting in production |
| `GET /incidents`, `GET /incidents/{id}` | Required | ADMIN, AGENT, VIEWER |
| `POST /incidents` | Required | ADMIN, AGENT; creator comes from token |
| `PUT /incidents/{id}` | Required | ADMIN, or assigned AGENT only |
| Assignment/reassignment endpoint | Required | ADMIN only initially |
| `DELETE /incidents/{id}` | Required | ADMIN only |
| `/users/**` | Required | ADMIN only, except a future safe `GET /users/me` |

The current controller supports both `/incident` and `/incidents`; security rules
must cover both aliases until the legacy route is removed.

Use `401 Unauthorized` when authentication is missing, malformed, invalid, or
expired. Use `403 Forbidden` when authentication is valid but the current user
lacks the role or assignment required by the action. Error responses must not
include token contents, secrets, password information, or implementation stack
traces.

Bearer tokens are ignored on public routes (sign-in, health, API docs, the error
page), which are listed once in `PublicEndpoints` and used by both the route rules
and the token filter. A client still sending an expired or invalid token can
therefore sign in again instead of getting `401`; the same token is still
rejected on every protected route.

### 9.1 Concurrent edits: ETag and If-Match

Every incident has a `version` that goes up by one on each change (`@Version`,
migration V12). Responses that return a single incident carry it as the `ETag`
header, for example `ETag: "3"`, and every incident in a response has a
`version` field, list results included.

- `PUT /incidents/{id}` requires `If-Match` with the version the client last
  read. Without the header the API returns `428 Precondition Required`. If the
  incident has changed since, it returns `412 Precondition Failed` and changes
  nothing; the client reloads the incident and tries again. This stops a full
  edit from silently undoing a change the editor never saw.
- `PUT /incidents/{id}/assignee` and `DELETE /incidents/{id}` accept `If-Match`
  but do not require it: when it is sent it is checked in the same way.
- Only a single version is accepted, written `"3"` or `3`. `*`, weak tags
  (`W/"3"`) and lists are rejected with 400, because they would skip the check.
- `GET /incidents/{id}` with `If-None-Match: "3"` returns `304 Not Modified`
  while the incident is still at version 3.
- Writes lock the incident's row before checking the version, so the check
  cannot race. If some other write path ever changes a row between reading and
  writing it, Hibernate's version check fails and the API returns `409 Conflict`.

A browser frontend on another origin must be allowed to read `ETag` (CORS
`Access-Control-Expose-Headers: ETag`) once CORS is configured.

## 10. Configuration, Docker, and Operational Security

Add environment variables to `.env.example` only as safe placeholders:

```dotenv
JWT_SECRET=replace-with-a-cryptographically-random-32-byte-or-longer-secret
JWT_ISSUER=resolvex-api
JWT_EXPIRATION_MINUTES=30
```

Docker Compose will pass them to the `app` service, and Spring configuration will
bind them to configuration such as `app.jwt.secret`, `app.jwt.issuer`, and
`app.jwt.expiration-minutes`.

Requirements:

- `.env` remains ignored by Git. Commit `.env.example`, never a real secret.
- Use different secrets per environment. Do not reuse local credentials in test
  or production.
- Rotate the JWT secret through a controlled deployment procedure. Rotating a
  single secret invalidates existing access tokens; planned key rotation can
  support a temporary previous key if uptime demands it.
- Use HTTPS behind a reverse proxy or load balancer in every non-local
  deployment. Bearer tokens and passwords must never cross public networks over
  plain HTTP.
- Do not expose PostgreSQL's port publicly in a production network unless there
  is a tightly controlled operational requirement. Docker Compose publishes it
  on `127.0.0.1` only, for local tools.
- Run the application database user with only the rights ResolveX needs; it
  must not be a PostgreSQL superuser (section 10.2).

### 10.1 Network layout and reverse proxy

```text
client --HTTPS--> nginx (8443; 8080 redirects) --edge--> app:8083 --backend (internal)--> postgres:5432
```

- **Only nginx publishes ports.** The application and PostgreSQL publish none, so they
  are reachable only through nginx and from inside Docker. The `backend` network is
  `internal`, so PostgreSQL has no route outside Docker at all.
- **TLS** terminates at nginx (TLS 1.2/1.3). Locally it uses a self-signed
  certificate created by `sh docker/nginx/generate-dev-cert.sh` (git-ignored);
  elsewhere, mount a real certificate into `docker/nginx/certs`. The local
  certificate is server-only (`CA:FALSE`) and valid only for `localhost` and
  `127.0.0.1`, so it is safe to trust on a development machine. To remove the
  browser warning on Windows, run once in PowerShell:
  `Import-Certificate -FilePath docker\nginx\certs\server.crt -CertStoreLocation Cert:\CurrentUser\Root`
  (Firefox also needs `security.enterprise_roots.enabled` set to `true`).
- **Client address:** nginx overwrites `X-Forwarded-For` with the address it observed,
  and the application trusts forwarded headers only from nginx's fixed address
  (`SERVER_TOMCAT_REMOTEIP_INTERNAL_PROXIES`). Login throttling and the audit log
  therefore use the real client address, and clients cannot spoof it. On Docker
  Desktop every host connection arrives from Docker's gateway address, so locally all
  clients share one address; on a Linux host nginx sees real client addresses.
- **Host in generated links:** nginx drops any `X-Forwarded-Host`,
  `X-Forwarded-Prefix` or `Forwarded` header a client sends, so the host in
  `Location` headers and the OpenAPI server URL comes from `Host` alone and a
  client cannot make the application build links to another site.
- **Edge protection:** a coarse per-address limit on `/auth/login` (2 requests/s,
  burst 10) and on the API (30/s, burst 60) in front of the application's own sign-in
  throttling; 64 KB request bodies; short client timeouts; `server_tokens off`.
- **Security headers** are set once, by nginx: `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy: frame-ancestors
  'none'`, and HSTS when `HSTS_HEADER_VALUE` is set (leave it empty for `localhost`).
- **Database tools:** PostgreSQL is not published by default. To use pgAdmin or `psql`
  from this machine, add the override, which publishes it on `127.0.0.1` only:
  `docker compose -f docker-compose.yml -f docker-compose.db-tools.yml up -d`.

The API and Swagger UI are at `https://localhost:8443` (for example,
`https://localhost:8443/swagger-ui.html`).

### 10.2 Database accounts

ResolveX uses three PostgreSQL accounts, each with only the rights it needs:

| Account | Used by | Rights |
| --- | --- | --- |
| `POSTGRES_USER` (superuser) | Administrators only | Everything. Never given to the application container. |
| `DB_MIGRATION_USER` (`resolvex_migrator`) | Flyway, while migrating | Owns the schema and all tables. Not a superuser. |
| `DB_APP_USER` (`resolvex_app`) | The running application | Read/write `incidents` and `users`; only `INSERT` and `SELECT` on `audit_events`; no access to `flyway_schema_history`; cannot create or alter tables. |

Because the application account does not own `audit_events`, it can neither
modify audit rows (no privilege) nor disable the append-only triggers (only the
owner can). `DatabaseRolesTests` verifies this against the real setup script.

`docker/postgres/init/10-create-app-roles.sh` creates both accounts. The postgres
image runs it automatically on a fresh data volume. For an existing volume, add
the `DB_*` settings to `.env` (see `.env.example`), then run it once and restart
the application; the script is idempotent and transfers existing tables to the
migration owner:

```bash
docker compose up -d postgres
docker compose exec postgres sh /docker-entrypoint-initdb.d/10-create-app-roles.sh
docker compose up -d --build app
```

(In Git Bash on Windows, prefix the `exec` command with `MSYS_NO_PATHCONV=1`.)

On a managed database (for example, a cloud PostgreSQL service), a DBA creates
the same two accounts with the same grants, and the application is configured
through `SPRING_FLYWAY_USER`/`SPRING_FLYWAY_PASSWORD` and
`SPRING_DATASOURCE_USERNAME`/`SPRING_DATASOURCE_PASSWORD`. Running the
application outside Docker with only `POSTGRES_USER` set still works for local
development, but uses a single account.

## 11. Implementation Plan

### Phase 1: foundation

1. Add Spring Security and a maintained JWT library.
2. Add JWT configuration and safe `.env.example` placeholders.
3. Add user entity, `UserRole`, repository, DTOs, and a Flyway migration.
4. Create the first administrator through a controlled bootstrap procedure.
5. Add creator and assignee foreign keys to incidents using the safe backfill
   sequence described above.

### Phase 2: sign-in and route protection

1. Implement BCrypt password handling and `POST /auth/login`.
2. Implement token creation and strict validation.
3. Configure stateless Spring Security and public route allowlist.
4. Require authentication for all incident routes.
5. Add role-level route authorization.

### Phase 3: ownership and administration

1. Populate `created_by_user_id` from the authenticated user on incident create.
2. Add ADMIN-only assignment/reassignment behaviour.
3. Enforce assigned-AGENT-only incident updates.
4. Add ADMIN-only user creation, role changes, and enable/disable operations.
5. Document bearer authentication in OpenAPI/Swagger.

### Phase 4: hardening and operations

1. Add login rate limiting and monitoring.
2. ~~Add security-event and assignment-history audit logging.~~ Done (section 6.4).
3. Add refresh-token rotation only if long-lived sessions are a confirmed need.
4. Reassess groups/teams when team-level ownership is introduced.
5. Consider MFA for ADMIN users and high-risk deployments.

## 12. Verification Strategy

Extend the existing Testcontainers PostgreSQL integration suite with these tests:

- Correct password produces a valid access token.
- Unknown email, incorrect password, and disabled account fail safely.
- Requests with no token, malformed token, expired token, wrong issuer, and bad
  signature receive `401`.
- A VIEWER can read incidents but cannot create, update, assign, delete, or
  manage users.
- An AGENT can create an incident and update only an incident assigned to them.
- An AGENT cannot update another AGENT's incident by changing the path ID.
- An ADMIN can create users, manage roles, assign any incident, and delete an
  incident.
- A user disabled after token issuance cannot continue using that token.
- Incident creation records the authenticated creator, ignoring any forged
  creator ID in a request body.
- User and incident response DTOs never contain password hashes or token secrets.

Testing object-level authorization is mandatory: it is the safety net against
the common API error of checking a role but not whether the caller is entitled to
the particular record.

### 12.1 Continuous integration and scanning

- **CI** (`.github/workflows/ci.yml`) runs `./mvnw verify`, the whole test suite
  including the PostgreSQL tests through Testcontainers, and checks that the
  Docker image builds, on every push to `master` and every pull request. Test
  reports are kept as an artifact for a week when a run fails.
- **CodeQL** (`.github/workflows/codeql.yml`) scans the Java code with the
  `security-extended` queries on pushes, pull requests, and weekly. Findings
  appear under the repository's Security tab, Code scanning.
- **Dependabot** (`.github/dependabot.yml`) opens weekly pull requests for Maven
  dependencies (Spring Boot updates grouped into one), GitHub Actions, and the
  Docker images in `Dockerfile` and `docker-compose.yml`; CI tests each one.
  The two `Dockerfile` base images are pinned by digest (`tag@sha256:...`), so
  every build uses exactly the recorded image; when the publisher rebuilds the
  tag, for example with a Java security patch, Dependabot proposes the new
  digest. The build stage runs the Maven wrapper (`./mvnw`), as CI does, so the
  image and CI always use the same Maven version. Dependabot does not propose a
  different Java version for those images (the
  application targets Java 21, so that change is made by hand), nor a new
  PostgreSQL major version, which needs a dump and restore or `pg_upgrade`.
  nginx and PostgreSQL are not pinned; `docker compose pull` fetches their
  latest patch releases.
- Workflow actions are pinned to commit SHAs, because a tag can be moved to
  different code; Dependabot updates the pins.

Two repository settings complete this (Settings, Code security): enable
**Dependabot alerts** and **Dependabot security updates**, so known
vulnerabilities raise pull requests straight away rather than at the weekly run;
and leave CodeQL's **default setup** off, because this repository uses the
workflow above (advanced setup) and the two cannot run together.

## 13. Deferred Decisions

These features are intentionally deferred, not forgotten:

| Deferred feature | Revisit when |
| --- | --- |
| User groups and team queues | Incidents are routed to multiple operational teams. |
| Dynamic roles and permissions tables | Permissions must be configured without a code deployment or users need multiple roles. |
| Refresh tokens and logout revocation | Product requires sessions longer than the short access-token lifetime. |
| MFA | ADMIN accounts, compliance obligations, or risk profile require stronger assurance. |
| Self-registration and email verification | ResolveX becomes external/customer-facing. |
| Multi-tenancy | One ResolveX deployment serves independent organizations. |

The next implementation decision is to confirm this first-release policy:
**ADMIN-only user provisioning, three fixed roles, ADMIN-only assignment,
AGENT-only work on assigned incidents, and no groups yet.**
