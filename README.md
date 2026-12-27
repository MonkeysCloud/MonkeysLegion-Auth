# MonkeysLegion Auth v2

Multi-guard, attribute-first authentication and authorization for the MonkeysLegion framework. Ground-up rebuild for PHP 8.4 with property hooks, typed constants, and zero hard dependencies.

## Features

| Feature | Status |
|---|---|
| **Multi-Guard System** | JWT, Session, API Key, WebAuthn/Passkey, Composite (try multiple in order) |
| **Attribute-First Auth** | `#[Guard]`, `#[Authenticated]`, `#[Authorize]`, `#[RequiresRole]`, `#[RequiresPermission]`, `#[RateLimit]`, `#[Passkey]` |
| **JWT Service** | HS256/RS256, token families, refresh rotation attack detection |
| **Session Guard** | Session fixation prevention, token version validation, remember-me |
| **Policy Gate** | `allows()`, `denies()`, `authorize()`, `inspect()` with deny reasons |
| **RBAC** | Hierarchical roles, wildcard permissions, super-admin, decoupled via `RoleRepositoryInterface` |
| **Password Hasher** | NIST SP 800-63B policy engine, Argon2ID/bcrypt, auto-rehash |
| **Rate Limiting** | Per-route, per-user, configurable via attributes |
| **Two-Factor Auth** | TOTP (RFC 6238), backup/recovery codes |
| **PSR-15 Middleware** | Authentication, Authorization, Rate Limiting — all attribute-aware |
| **PHP 8.4 Native** | Property hooks, typed constants, `readonly` DTOs |

## Requirements

- **PHP 8.4** or higher
- `firebase/php-jwt` ^7.0
- `psr/http-message` ^2.0

## Installation

```bash
composer require monkeyscloud/monkeyslegion-auth:dev-2.0.0
```

## Architecture

```
src/
├── Attribute/          # #[Guard], #[Authenticated], #[Authorize], #[RequiresRole], #[RequiresPermission], #[RateLimit]
├── Contract/           # GuardInterface, StatefulGuardInterface, AuthenticatableInterface, SessionInterface, UserProviderInterface, ...
├── DTO/                # AuthResult, TokenPair, OAuthUser, PasswordPolicy
├── Event/              # AuthEvent, LoginSucceeded, LoginFailed, Logout, TokenRefreshed, ...
├── Exception/          # AuthException hierarchy with HTTP status codes and logging context
├── Guard/              # JwtGuard, SessionGuard, ApiKeyGuard, CompositeGuard, AuthManager
├── Middleware/          # AuthenticationMiddleware, AuthorizationMiddleware, RateLimitMiddleware
├── Policy/             # Gate (ability-based access control)
├── RBAC/               # RbacService, RoleRepositoryInterface, InMemoryRoleRepository
├── RateLimit/          # InMemoryRateLimiter
├── Service/            # AuthService, JwtService, PasswordHasher
├── Storage/            # InMemoryTokenStorage, InMemoryUserProvider, InMemorySession
├── Trait/              # AuthenticatableTrait, HasRolesTrait, HasPermissionsTrait
└── TwoFactor/          # TotpProvider
```

## Quick Start

### JWT Guard (Stateless)

```php
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Auth\Service\JwtService;

$jwt   = new JwtService('your-secret-key-at-least-32-chars');
$guard = new JwtGuard($jwt, $userProvider);

$manager = new AuthManager(defaultGuard: 'jwt');
$manager->register('jwt', $guard);

// Authenticate a request
$user = $manager->guard()->authenticate($request);
```

### Session Guard (Stateful)

```php
use MonkeysLegion\Auth\Guard\SessionGuard;

$guard = new SessionGuard($session, $userProvider);

// Login (regenerates session ID to prevent fixation)
$guard->login($user);

// Authenticate from session
$user = $guard->authenticate($request);

// Logout
$guard->logout();
```

### WebAuthn / Passkey Guard

Integrates with [MonkeysLegion-WebAuthn](https://github.com/MonkeysCloud/MonkeysLegion-WebAuthn) for passwordless authentication:

```php
use MonkeysLegion\Auth\Guard\WebAuthnGuard;
use MonkeysLegion\Auth\Event\PasskeyAuthenticated;
use MonkeysLegion\Auth\Attribute\Passkey;
use MonkeysLegion\Http\Security\ClientIpResolver;

// 1. Register the guard
$manager->register('webauthn', new WebAuthnGuard($userProvider));

// 2. In your controller: verify the assertion, then set the request attribute
$credential = $webAuthnService->verifyAuthentication($assertionResponse);
$request = $request->withAttribute('webauthn.user_handle', $credential->userHandle);

// 3. The guard resolves the user from the verified attribute
$user = $manager->guard('webauthn')->authenticate($request);

// 4. Dispatch audit event
$dispatcher->dispatch(new PasskeyAuthenticated(
    userId: $user->getAuthIdentifier(),
    credentialId: base64_encode($credential->credentialId),
    ipAddress: ClientIpResolver::fromRequest($request),
));
```

Mark routes/controllers as requiring passkey authentication:

```php
#[Passkey]                                      // userVerification: 'preferred'
#[Passkey(userVerification: 'required')]        // high-assurance actions
public function transferFunds(): Response { ... }
```

### Attribute-Based Security

```php
use MonkeysLegion\Auth\Attribute\Authenticated;
use MonkeysLegion\Auth\Attribute\RequiresRole;
use MonkeysLegion\Auth\Attribute\RequiresPermission;
use MonkeysLegion\Auth\Attribute\RateLimit;

#[Authenticated(guard: 'jwt')]
#[RequiresRole(['admin', 'editor'], mode: 'any')]
#[RateLimit(maxAttempts: 60, decaySeconds: 60)]
class ArticleController
{
    #[RequiresPermission('articles.publish')]
    public function publish(int $id): Response
    {
        // Only authenticated users with admin/editor role
        // and articles.publish permission can reach here
    }
}
```

### Client IP for rate limiting

Run HTTP `TrustedProxyMiddleware` before Auth's `RateLimitMiddleware` to share a
canonical `client_ip`. Only trusted middleware should publish this attribute. An
explicit unknown result (`null`) is not resolved again. Without an upstream
result, Auth uses the direct peer by default; the existing `trustedProxies`
option (IP addresses or CIDRs) opts in to `X-Forwarded-For` from those proxies.
Unknown IPs use the existing `rate:0.0.0.0` bucket. Custom keys are unchanged.

### Policy Gate

```php
use MonkeysLegion\Auth\Policy\Gate;

$gate = new Gate();
$gate->define('update-post', fn($user, $post) => $user->id === $post->authorId);

// Check
$gate->allows($user, 'update-post', $post);    // true/false
$gate->authorize($user, 'update-post', $post);  // throws UnauthorizedException

// Detailed deny reason
$result = $gate->inspect($user, 'update-post', $post);
$result->allowed;  // false
$result->reason;   // "Not authorized for: update-post"
```

### Password Hashing with Policy

```php
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\DTO\PasswordPolicy;

$hasher = new PasswordHasher(
    policy: new PasswordPolicy(
        minLength: 12,
        requireUppercase: true,
        requireNumbers: true,
        requireSymbols: true,
        rejectCommon: true,
    ),
);

$hash = $hasher->hash('MyStr0ng!Pass');
$hasher->verify('MyStr0ng!Pass', $hash); // true
$hasher->needsRehash($hash);             // false
```

#### Password generation hints

Use `PasswordPolicy::passwordRules()` on a **new password** input (signup, reset, or change) to help [supporting browsers and password managers](https://developer.apple.com/password-rules/) generate a suitable password. Use the same policy instance that enforces the password on the server, and escape the value as you would any HTML attribute:

```php
<input type="password" name="password" autocomplete="new-password"
       passwordrules="<?= htmlspecialchars($hasher->getPolicy()->passwordRules(), ENT_QUOTES, 'UTF-8') ?>">
```

The helper emits `minlength` and `maxlength` in the rule string for usable bounds, and a separate `required` rule for each enabled class (`upper`, `lower`, `digit`, `special`). A nonpositive minimum is omitted; a nonpositive maximum or reversed range suppresses both length hints without changing server validation. When requiring a class, the hint also allows all printable ASCII for generation rather than limiting the generator to the required classes.

These are generation **hints**, not validation. Browser support and counting can differ from PHP's `mb_strlen()` (for example, an emoji may take two UTF-16 code units but count as one character on the server). Browser `special` means printable ASCII other than letters and digits, including space. The server also accepts non-ASCII characters and nonprintable whitespace as symbols; the narrower browser hint does not restrict what users may submit. Common-password rejection cannot be represented in `passwordrules`. Always enforce the full policy on the server.

## Security Features

- **Token family tracking** — detects refresh token reuse attacks
- **CSPRNG token IDs** — `random_bytes(16)` for all token identifiers
- **Session fixation prevention** — session regenerated on every login
- **Token versioning** — increment version to invalidate all sessions/tokens globally
- **Timing-safe comparisons** — `hash_equals` for all credential/token checks
- **Account lockout** — configurable failed attempt limits
- **Audit trail** — all auth events include correlation IDs

## Shared auth state

The framework defaults to Redis outside `APP_ENV=local` or `testing`. In those two environments the default is process-local memory; set `auth.state.driver = "redis"` to exercise shared state there as well. Setting `memory` in any other environment is rejected. The framework resolves the backend when an auth state service is first used; Redis errors do not fall back to memory.

Use ext-redis and a Redis 6.2+ primary endpoint. Configure `redis.host`, `redis.port`, `redis.password`, `redis.database` and `redis.prefix` through the standard Redis client configuration. Use a stable `auth.state.prefix` (default `auth:`), identical across workers of one deployment and isolated from other deployments. Configure Redis with `noeviction` and durability appropriate for revocation and replay state; loss of acknowledged writes during restart or failover can lose those protections. Do not route reads to replicas. Keep Redis and application clocks synchronized.

The adapters share atomic 2FA challenge consumption, fixed-window counters, token metadata and revocation markers. They do not make the higher-level login failed-attempt sequence or refresh rotation a single atomic operation. User-wide JWT invalidation still depends on the user provider's token version. WebAuthn challenge storage is separate.

## Managed JWT device sessions

Opt in by constructing `AuthService` with `manageTokenFamilies: true` and a shared `RedisTokenStorage`. Use the same storage in `JwtGuard` and every service that accepts managed JWTs. `InMemoryTokenStorage` is for tests, not multi-worker deployments. Existing unmanaged credentials remain valid according to the existing policy and are not shown in the device inventory; require a fresh sign-in if migration policy calls for every client to be inventoried.

Use `listTokenFamilies($user)` and `revokeTokenFamily($user, $id)` only after authenticating the requester and obtaining their current user record. Never accept an owner ID from the request body. A family identifies a login, not a trusted hardware identity. User-Agent is untrusted display metadata. Managed refresh rotation is atomic. Revocation prevents new requests using both token types from that family; it does not cancel requests already in progress. This package provides no HTTP endpoints.

## Starter account actions (preview)

Apply `migrations/account-actions.sql` and instantiate `AccountActions` with the same exception-mode PDO connection used by the account repository. `issue()` returns a one-time opaque credential for `VerifyEmail` or `ResetPassword`; only its digest is stored. `consume()` deletes the credential and applies the callback in a single transaction. The callback must use that PDO connection, must not control the transaction, and must not perform external side effects. Schedule `pruneExpired()` for retention.

Bind the subject to the intended account and relevant email or credential version. Verify that version in the callback; for a password reset, update the password hash and revoke existing tokens or sessions as part of the approved flow. Keep issuance endpoints rate limited and their responses non-enumerating. Send tokens only through the intended private delivery channel and keep them out of logs. A GET link should display a confirmation page, not consume the token. This package does not expose routes, deliver email, or configure session revocation on its own.

## Testing

Run the Redis adapter integration tests against a disposable Redis instance with `ML_AUTH_TEST_REDIS_PORT` set (host defaults to `127.0.0.1`; override with `ML_AUTH_TEST_REDIS_HOST`). Without an explicit port or ext-redis, the Redis tests are skipped.

```bash
composer test
# 122 tests, 277 assertions
```

## License

MIT © [MonkeysCloud](https://monkeys.cloud)
