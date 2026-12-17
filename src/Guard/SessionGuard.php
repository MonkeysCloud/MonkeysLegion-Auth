<?php

declare(strict_types=1);

/**
 * MonkeysLegion Auth v2
 *
 * @package   MonkeysLegion\Auth
 * @author    MonkeysCloud <jorge@monkeys.cloud>
 * @license   MIT
 *
 * @requires  PHP 8.4
 */

namespace MonkeysLegion\Auth\Guard;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\StatefulGuardInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Contracts\ResetInterface;
use MonkeysLegion\Session\Contracts\SessionInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Session-based guard — stores authenticated user ID in the session.
 *
 * SECURITY:
 * - Regenerates session ID on login (prevents session fixation)
 * - Clears session on logout (prevents session replay)
 * - Validates token version for global invalidation
 * - Optional remember-me via cookie token
 *
 * Uses PHP 8.4: property hooks.
 */
final class SessionGuard implements StatefulGuardInterface, ResetInterface
{
    private const string SESSION_KEY  = '_ml_auth_id';
    private const string VERSION_KEY  = '_ml_auth_ver';
    private const string REMEMBER_KEY = '_ml_remember';

    private ?AuthenticatableInterface $_user = null;
    private bool $viaRememberCookie = false;
    private ?string $pendingRememberCookie = null;

    /** Currently authenticated user. */
    public ?AuthenticatableInterface $currentUser {
        get => $this->_user;
    }

    public function __construct(
        private readonly SessionInterface $session,
        private readonly UserProviderInterface $users,
        private readonly PasswordHasher $hasher = new PasswordHasher(),
    ) {}

    public function reset(): void
    {
        $this->_user = null;
        $this->viaRememberCookie = false;
        $this->pendingRememberCookie = null;
    }

    // ── GuardInterface ─────────────────────────────────────────

    public function name(): string
    {
        return 'session';
    }

    /**
     * Authenticate from the session or remember-me token.
     */
    public function authenticate(ServerRequestInterface $request): ?AuthenticatableInterface
    {
        // Already resolved this request
        if ($this->_user !== null) {
            return $this->_user;
        }

        // Try session first
        if ($this->session->has(self::SESSION_KEY)) {
            $userId = $this->session->get(self::SESSION_KEY);
            $user   = $this->users->findById($userId);

            if ($user !== null) {
                // Validate token version for global invalidation
                $storedVersion = (int) $this->session->get(self::VERSION_KEY, 0);
                if ($storedVersion >= $user->getTokenVersion()) {
                    $this->_user = $user;
                    return $user;
                }

                // Version mismatch — session invalidated globally
                $this->session->forget(self::SESSION_KEY);
                $this->session->forget(self::VERSION_KEY);
            }
        }

        // Try remember-me cookie (format: "userId|token")
        $cookies = $request->getCookieParams();
        $rememberValue = $cookies[self::REMEMBER_KEY] ?? null;

        if (is_string($rememberValue) && str_contains($rememberValue, '|')) {
            [$userId, $rememberToken] = explode('|', $rememberValue, 2);
            if ($userId === '' || preg_match('/\A[a-f0-9]{64}\z/', $rememberToken) !== 1) {
                return null;
            }
            $user = $this->users->findByRememberToken($userId, hash('sha256', $rememberToken));
            if ($user !== null) {
                $this->login($user, false);
                $this->viaRememberCookie = true;
                return $user;
            }
        }

        return null;
    }

    public function validate(array $credentials): bool
    {
        $email    = $credentials['email'] ?? null;
        $password = $credentials['password'] ?? null;

        if (!is_string($email) || !is_string($password)) {
            return false;
        }

        $user = $this->users->findByEmail($email);
        return $this->hasher->verifyLoginPassword($password, $user?->getAuthPassword());
    }

    public function user(): ?AuthenticatableInterface
    {
        return $this->_user;
    }

    public function id(): int|string|null
    {
        return $this->_user?->getAuthIdentifier();
    }

    public function check(): bool
    {
        return $this->_user !== null;
    }

    public function guest(): bool
    {
        return $this->_user === null;
    }

    // ── StatefulGuardInterface ──────────────────────────────────

    /**
     * Log a user in via the session.
     *
     * SECURITY: Regenerates session ID to prevent fixation attacks.
     * If $remember is true, generates a remember token and persists it.
     */
    public function login(AuthenticatableInterface $user, bool $remember = false): void
    {
        // The raw credential is handed to the cookie writer in memory only.
        $this->pendingRememberCookie = null;
        $this->viaRememberCookie = false;
        $this->session->forget(self::REMEMBER_KEY);
        $token = $remember ? bin2hex(random_bytes(32)) : null;
        if ($token !== null) {
            $this->users->updateRememberToken($user->getAuthIdentifier(), hash('sha256', $token));
        }

        // Regenerate session to prevent fixation
        $this->session->regenerate(true);

        $this->session->set(self::SESSION_KEY, $user->getAuthIdentifier());
        $this->session->set(self::VERSION_KEY, $user->getTokenVersion());
        $this->_user = $user;

        if ($token !== null) {
            $this->pendingRememberCookie = $user->getAuthIdentifier() . '|' . $token;
        }
    }

    /** Read once after login to set the `_ml_remember` cookie on the response. */
    public function pullRememberCookieValue(): ?string
    {
        $value = $this->pendingRememberCookie;
        $this->pendingRememberCookie = null;
        return $value;
    }

    /**
     * Log a user in by their identifier.
     */
    public function loginUsingId(int|string $id, bool $remember = false): ?AuthenticatableInterface
    {
        $user = $this->users->findById($id);
        if ($user === null) {
            return null;
        }

        $this->login($user, $remember);
        return $user;
    }

    /**
     * Log out — clear session and optionally the remember token.
     */
    public function logout(): void
    {
        // Clear remember token if user is logged in
        if ($this->_user !== null) {
            $this->users->updateRememberToken(
                $this->_user->getAuthIdentifier(),
                null,
            );
        }

        $this->session->forget(self::SESSION_KEY);
        $this->session->forget(self::VERSION_KEY);
        $this->session->forget(self::REMEMBER_KEY);
        $this->session->regenerate(true);

        $this->_user = null;
        $this->pendingRememberCookie = null;
        $this->viaRememberCookie = false;
    }

    /**
     * Whether the user was authenticated via remember-me cookie.
     */
    public function viaRemember(): bool
    {
        return $this->viaRememberCookie;
    }
}
