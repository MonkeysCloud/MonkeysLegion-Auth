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

namespace MonkeysLegion\Auth\Service;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Contract\TimeStepTwoFactorProviderInterface;
use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Contract\TwoFactorAuthenticatable;
use MonkeysLegion\Auth\Contract\TwoFactorProviderInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\DTO\AuthResult;
use MonkeysLegion\Auth\DTO\TokenFamily;
use MonkeysLegion\Auth\DTO\TokenPair;
use MonkeysLegion\Auth\Event\LoginFailed;
use MonkeysLegion\Auth\Event\LoginSucceeded;
use MonkeysLegion\Auth\Event\Logout;
use MonkeysLegion\Auth\Event\PasswordChanged;
use MonkeysLegion\Auth\Event\TokenRefreshed;
use MonkeysLegion\Auth\Event\UserRegistered;
use MonkeysLegion\Auth\Exception\AccountLockedException;
use MonkeysLegion\Auth\Exception\InvalidCredentialsException;
use MonkeysLegion\Auth\Exception\RateLimitExceededException;
use MonkeysLegion\Auth\Exception\TokenExpiredException;
use MonkeysLegion\Auth\Exception\TokenInvalidException;
use MonkeysLegion\Auth\Exception\TokenRevokedException;
use MonkeysLegion\Auth\Exception\TwoFactorInvalidException;
use MonkeysLegion\Auth\Exception\TwoFactorRequiredException;
use MonkeysLegion\Auth\Exception\UserAlreadyExistsException;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Core authentication service — guard-agnostic credential-based auth.
 *
 * SECURITY:
 * - Rate limiting on login/register to prevent brute-force
 * - Token versioning for global invalidation
 * - Refresh token family tracking detects reuse attacks
 * - 2FA challenge token has short TTL (5 min)
 *
 * Uses PHP 8.4: property hooks.
 */
final class AuthService
{
    private const int MAX_LOGIN_ATTEMPTS = 5;
    private const int MAX_IP_LOGIN_ATTEMPTS = 30;
    private const int MAX_2FA_ATTEMPTS = 5;
    private const int LOCKOUT_SECONDS = 900;
    private const int CHALLENGE_TOKEN_TTL = 300;
    private const int MAX_DEVICE_USER_AGENT_BYTES = 512;

    public function __construct(
        private readonly UserProviderInterface $users,
        private readonly PasswordHasher $hasher,
        private readonly JwtService $jwt,
        private readonly ?TokenStorageInterface $tokenStorage = null,
        private readonly ?RateLimiterInterface $rateLimiter = null,
        private readonly ?TwoFactorProviderInterface $twoFactor = null,
        private readonly ?EventDispatcherInterface $events = null,
        private readonly ?ChallengeReplayStoreInterface $challengeReplayStore = null,
        private readonly ?TotpReplayStoreInterface $totpReplayStore = null,
        private readonly bool $manageTokenFamilies = false,
    ) {
        if ($this->manageTokenFamilies) {
            $this->familyStorage();
        }
    }

    // ── Registration ───────────────────────────────────────────

    /**
     * Register a new user.
     *
     * @param array<string, mixed> $attributes Extra user attributes.
     * @throws UserAlreadyExistsException
     * @throws RateLimitExceededException
     */
    public function register(
        string $email,
        string $password,
        array $attributes = [],
        ?string $ipAddress = null,
    ): AuthenticatableInterface {
        $this->checkRateLimit("register:{$ipAddress}", 10, 3600);

        if ($this->users->findByEmail($email) !== null) {
            throw new UserAlreadyExistsException();
        }

        try {
            $user = $this->users->create(array_merge([
                'email'         => $email,
                'password_hash' => $this->hasher->hash($password),
            ], $attributes));

            $this->dispatch(new UserRegistered($user, $ipAddress));

            return $user;
        } catch (\PDOException $e) {
            // Race condition: user created between check and insert
            if ($e->getCode() === '23000' || (($e->errorInfo[1] ?? null) === 1062)) {
                throw new UserAlreadyExistsException();
            }
            throw $e;
        }
    }

    // ── Login ──────────────────────────────────────────────────

    /**
     * Authenticate with email and password.
     *
     * @throws InvalidCredentialsException
     * @throws AccountLockedException
     * @throws RateLimitExceededException
     */
    public function login(
        string $email,
        string $password,
        ?string $ipAddress = null,
        ?string $userAgent = null,
    ): AuthResult {
        // Pass a trusted client IP (after proxy validation), never a raw forwarding header.
        $packedIp = $ipAddress !== null ? inet_pton($ipAddress) : false;
        $ipKey = $packedIp !== false ? bin2hex($packedIp) : null;
        if ($ipKey !== null) {
            $this->checkRateLimit('login:ip:' . $ipKey, self::MAX_IP_LOGIN_ATTEMPTS, self::LOCKOUT_SECONDS);
        }
        $rateLimitKey = 'login:acct:' . hash('sha256', strtolower(trim($email))) . ':' . ($ipKey ?? 'unknown');
        $this->checkLoginRateLimit($rateLimitKey);

        $user = $this->users->findByEmail($email);
        $valid = $this->hasher->verifyLoginPassword($password, $user?->getAuthPassword());
        if (!$valid || $user === null) {
            $this->delayFailedLogin($rateLimitKey);
            $this->dispatch(new LoginFailed($email, 'Invalid credentials', $ipAddress, $userAgent));
            throw new InvalidCredentialsException();
        }

        // Rehash if needed (algorithm/cost upgrade)
        // SECURITY: Use hashWithoutPolicy to avoid rejecting valid legacy passwords
        if ($this->hasher->needsRehash($user->getAuthPassword())) {
            $this->users->updatePassword(
                $user->getAuthIdentifier(),
                $this->hasher->hashWithoutPolicy($password),
            );
        }

        // Clear rate limit on success
        $this->rateLimiter?->clear($rateLimitKey);

        // Check 2FA
        if ($user instanceof TwoFactorAuthenticatable && $user->hasTwoFactorEnabled()) {
            $challengeToken = $this->createChallengeToken($user);
            return AuthResult::requires2FA($challengeToken);
        }

        return $this->completeLogin($user, $ipAddress, $userAgent);
    }

    /**
     * Complete login after 2FA verification.
     *
     * @throws TwoFactorInvalidException
     * @throws TokenInvalidException
     * @throws RateLimitExceededException
     */
    public function verify2FA(
        string $challengeToken,
        string $code,
        ?string $ipAddress = null,
        ?string $userAgent = null,
    ): AuthResult {
        $claims = $this->jwt->decodeAs($challengeToken, JwtService::TYPE_2FA_CHALLENGE);
        $store = $this->replayStore();
        $user = $this->users->findById($claims['sub']);
        if (!$user instanceof TwoFactorAuthenticatable || !$user->hasTwoFactorEnabled()
            || ($claims['ver'] ?? null) !== $user->getTokenVersion()
        ) {
            throw new TokenInvalidException('Invalid challenge subject.');
        }

        $this->requireTwoFactorLimiter();
        // Scope the budget to the user, not the challenge or IP, and never
        // reset it when a new password challenge is issued.
        $this->checkRateLimit(
            '2fa:subject:' . hash('sha256', (string) $user->getAuthIdentifier()),
            self::MAX_2FA_ATTEMPTS,
            self::LOCKOUT_SECONDS,
        );

        $secret = $user->getTwoFactorSecret();
        $step = null;
        $stepStore = null;
        $validTotp = false;
        if ($secret !== null && $this->twoFactor instanceof TimeStepTwoFactorProviderInterface) {
            $stepStore = $this->requireTotpReplayStore();
            $step = $this->twoFactor->matchingStep($secret, $code);
            $validTotp = $step !== null;
        } elseif ($secret !== null && $this->twoFactor !== null) {
            $validTotp = $this->twoFactor->verify($secret, $code);
        }
        $recoveryHash = hash('sha256', strtoupper(trim($code)));
        $recoveryCodes = $validTotp ? [] : $user->getRecoveryCodes();
        if (!$validTotp && !array_any($recoveryCodes, static fn(string $hash): bool => hash_equals($hash, $recoveryHash))) {
            throw new TwoFactorInvalidException();
        }

        if (!$store->consume($claims['jti'], $this->jwt->expiryWithLeeway($claims['exp']))) {
            throw new TokenInvalidException('Challenge has already been consumed or has expired.');
        }

        if ($step !== null && $stepStore !== null && !$stepStore->advanceTotpStep($user->getAuthIdentifier(), $step)) {
            throw new TwoFactorInvalidException();
        }

        if (!$validTotp) {
            $user->setRecoveryCodes(array_values(array_filter(
                $recoveryCodes,
                static fn(string $hash): bool => !hash_equals($hash, $recoveryHash),
            )));
        }

        return $this->completeLogin($user, $ipAddress, $userAgent);
    }

    // ── Token Management ───────────────────────────────────────

    /**
     * Refresh an access token using a refresh token.
     *
     * SECURITY: Implements token family rotation — detects reuse attacks.
     *
     * @throws TokenExpiredException
     * @throws TokenRevokedException
     * @throws TokenInvalidException
     */
    public function refresh(string $refreshToken, ?string $ipAddress = null): TokenPair
    {
        $claims = $this->jwt->decodeAs($refreshToken, JwtService::TYPE_REFRESH);

        $tokenId = $claims['jti'];
        $userId = $claims['sub'];
        $user = $this->users->findById($userId);
        if ($user === null) {
            throw new TokenInvalidException('User not found.');
        }
        $version = $user->getTokenVersion();
        if (($claims['ver'] ?? 0) < $version) {
            throw new TokenRevokedException('Token version mismatch.');
        }

        $managedId = $claims['device_family'] ?? null;
        if ($managedId !== null) {
            $nextId = $this->jwt->generateTokenId();
            $now = time();
            $tokens = $this->buildTokenPair($userId, $version, $managedId, $nextId, $now, managed: true);
            if (($claims['ver'] ?? 0) !== $version || $this->tokenStorage?->isBlacklisted($tokenId)
                || !$this->familyStorage()->rotateFamily(
                    $userId, $version, $managedId, $tokenId, $nextId, $now, $this->familyExpiry($tokens),
                )
            ) {
                throw new TokenRevokedException('Device session is no longer active.');
            }
        } else {
            // Pre-existing and unmanaged credentials keep their original rotation behavior.
            if ($this->tokenStorage?->isBlacklisted($tokenId)) {
                $this->users->incrementTokenVersion($userId);
                $this->tokenStorage->removeAllForUser($userId);
                throw new TokenRevokedException('Token reuse detected.');
            }
            $this->tokenStorage?->blacklist($tokenId, $this->revocationTtl($claims['exp']));
            $familyId = $claims['family'] ?? null;
            $tokens = $this->buildTokenPair($userId, $version, is_string($familyId) ? $familyId : null, null, time());
        }

        $this->dispatch(new TokenRefreshed($user->getAuthIdentifier(), $ipAddress));

        return $tokens;
    }

    /**
     * Validate an access token and return claims.
     *
     * @return array<string, mixed>
     * @throws TokenExpiredException
     * @throws TokenRevokedException
     * @throws TokenInvalidException
     */
    public function validateAccessToken(string $token): array
    {
        $claims = $this->jwt->decodeAs($token, JwtService::TYPE_ACCESS);

        if ($this->tokenStorage?->isBlacklisted($claims['jti'])) {
            throw new TokenRevokedException();
        }

        $user = $this->users->findById($claims['sub']);
        $version = $claims['ver'] ?? 0;
        if ($user !== null && $version < $user->getTokenVersion()) {
            throw new TokenRevokedException('Token version mismatch.');
        }
        if (isset($claims['device_family']) && ($user === null || $version !== $user->getTokenVersion()
            || !$this->familyStorage()->isFamilyActive($claims['sub'], $version, $claims['device_family']))
        ) {
            throw new TokenRevokedException('Device session is no longer active.');
        }

        return $claims;
    }

    /**
     * Get user from an access token.
     */
    public function getUserFromToken(string $token): ?AuthenticatableInterface
    {
        try {
            $claims = $this->validateAccessToken($token);
            return $this->users->findById($claims['sub']);
        } catch (\Throwable) {
            return null;
        }
    }

    /** @return list<TokenFamily> Active device sessions for the authenticated account. */
    public function listTokenFamilies(AuthenticatableInterface $user): array
    {
        $families = $this->familyStorage()->listFamilies($user->getAuthIdentifier(), $user->getTokenVersion());
        usort($families, static fn(TokenFamily $a, TokenFamily $b): int =>
            ($b->lastRefreshedAt <=> $a->lastRefreshedAt) ?: strcmp($a->id, $b->id));
        return $families;
    }

    /** Revoke only this authenticated account's family. False for unknown, expired or foreign IDs. */
    public function revokeTokenFamily(AuthenticatableInterface $user, string $familyId): bool
    {
        return $this->familyStorage()->revokeFamily($user->getAuthIdentifier(), $user->getTokenVersion(), $familyId);
    }

    // ── Logout ─────────────────────────────────────────────────

    /**
     * Logout — revoke tokens.
     *
     * @param bool $allDevices If true, invalidate ALL tokens via version increment.
     */
    public function logout(
        string $accessToken,
        bool $allDevices = false,
        ?string $ipAddress = null,
    ): void {
        try {
            $claims = $this->jwt->decodeAs($accessToken, JwtService::TYPE_ACCESS, extraLeeway: 3600);
        } catch (TokenExpiredException | TokenInvalidException) {
            // Token already invalid — nothing to revoke.
            return;
        }

        $userId = $claims['sub'];
        if ($allDevices) {
            $this->users->incrementTokenVersion($userId);
            $this->tokenStorage?->removeAllForUser($userId);
        } elseif (isset($claims['device_family'])) {
            $this->familyStorage()->revokeFamily($userId, $claims['ver'] ?? 0, $claims['device_family']);
        } else {
            $this->tokenStorage?->blacklist($claims['jti'], $this->revocationTtl($claims['exp']));
        }

        $this->dispatch(new Logout($userId, $allDevices, $ipAddress));
    }

    // ── Password Management ────────────────────────────────────

    /**
     * Change user's password.
     *
     * SECURITY: Invalidates all tokens after password change.
     */
    public function changePassword(
        AuthenticatableInterface $user,
        string $currentPassword,
        string $newPassword,
        ?string $ipAddress = null,
    ): void {
        if (!$this->hasher->verify($currentPassword, $user->getAuthPassword())) {
            throw new InvalidCredentialsException('Current password is incorrect.');
        }

        $this->users->updatePassword(
            $user->getAuthIdentifier(),
            $this->hasher->hash($newPassword),
        );

        // Invalidate all tokens
        $this->users->incrementTokenVersion($user->getAuthIdentifier());
        $this->tokenStorage?->removeAllForUser($user->getAuthIdentifier());

        $this->dispatch(new PasswordChanged($user->getAuthIdentifier(), $ipAddress));
    }

    // ── Token Issuance ─────────────────────────────────────────

    /**
     * Issue a new token pair (access + refresh) for a user.
     */
    public function issueTokenPair(
        AuthenticatableInterface $user,
        ?string $familyId = null,
    ): TokenPair {
        if ($this->manageTokenFamilies) {
            if ($familyId !== null) {
                throw new \InvalidArgumentException('Managed device families must use a fresh generated ID.');
            }
            return $this->startDeviceFamily($user);
        }

        return $this->buildTokenPair($user->getAuthIdentifier(), $user->getTokenVersion(), $familyId, null, time());
    }

    private function startDeviceFamily(AuthenticatableInterface $user, ?string $userAgent = null): TokenPair
    {
        $now = time();
        $userId = $user->getAuthIdentifier();
        $version = $user->getTokenVersion();
        $familyId = $this->jwt->generateTokenId();
        $refreshId = $this->jwt->generateTokenId();
        $tokens = $this->buildTokenPair($userId, $version, $familyId, $refreshId, $now, managed: true);
        $userAgent = $userAgent === null ? null : substr($userAgent, 0, self::MAX_DEVICE_USER_AGENT_BYTES);
        // User-Agent is optional untrusted display metadata, not a device identity.
        if ($userAgent !== null && preg_match('//u', $userAgent) !== 1) {
            $userAgent = null;
        }
        $family = new TokenFamily($familyId, $now, $now, $this->familyExpiry($tokens), $userAgent);
        $this->familyStorage()->createFamily($userId, $version, $family, $refreshId);
        return $tokens;
    }

    private function buildTokenPair(
        int|string $userId,
        int $version,
        ?string $familyId,
        ?string $refreshId,
        int $now,
        bool $managed = false,
    ): TokenPair {
        $claims = ['sub' => $userId, 'ver' => $version];
        if ($managed) {
            $claims['device_family'] = $familyId;
            // Use the exact same timestamps for signing and the family expiry calculation.
            $claims['iat'] = $now;
        }
        $accessToken = $this->jwt->issueAccessToken($managed ? $claims + ['exp' => $now + $this->jwt->accessTtl] : $claims);
        $refreshClaims = $managed ? $claims + ['jti' => $refreshId, 'exp' => $now + $this->jwt->refreshTtl] : $claims;
        $refreshToken = $this->jwt->issueRefreshToken($refreshClaims, $familyId);

        return new TokenPair(
            accessToken: $accessToken,
            refreshToken: $refreshToken,
            accessExpiresAt: $now + $this->jwt->accessTtl,
            refreshExpiresAt: $now + $this->jwt->refreshTtl,
            familyId: $familyId,
        );
    }

    // ── Private Helpers ────────────────────────────────────────

    private function familyStorage(): TokenFamilyStorageInterface
    {
        return $this->tokenStorage instanceof TokenFamilyStorageInterface
            ? $this->tokenStorage
            : throw new \LogicException('Device sessions require a token family store.');
    }

    private function familyExpiry(TokenPair $tokens): int
    {
        return $this->jwt->expiryWithLeeway(max($tokens->accessExpiresAt, $tokens->refreshExpiresAt));
    }

    private function completeLogin(
        AuthenticatableInterface $user,
        ?string $ipAddress,
        ?string $userAgent,
    ): AuthResult {
        $tokens = $this->manageTokenFamilies ? $this->startDeviceFamily($user, $userAgent) : $this->issueTokenPair($user);

        // Preserve the legacy metadata contract for unmanaged credentials.
        if (!$this->manageTokenFamilies && $this->tokenStorage !== null) {
            $refreshTokenId = $this->jwt->getTokenId($tokens->refreshToken);
            if ($refreshTokenId !== null) {
                $this->tokenStorage->store($refreshTokenId, [
                    'user_id'    => $user->getAuthIdentifier(),
                    'ip'         => $ipAddress,
                    'user_agent' => $userAgent,
                    'created_at' => time(),
                ], $this->jwt->refreshTtl);
            }
        }

        $this->dispatch(new LoginSucceeded($user, $ipAddress, $userAgent));

        return AuthResult::success($user, $tokens, 'jwt');
    }

    private function createChallengeToken(AuthenticatableInterface $user): string
    {
        $this->replayStore();
        $this->requireTwoFactorLimiter();
        if ($this->twoFactor instanceof TimeStepTwoFactorProviderInterface) {
            $this->requireTotpReplayStore();
        }
        return $this->jwt->issueChallengeToken([
            'sub' => $user->getAuthIdentifier(),
            'ver' => $user->getTokenVersion(),
        ], self::CHALLENGE_TOKEN_TTL);
    }

    private function revocationTtl(int $expiresAt): int
    {
        return max(1, $this->jwt->expiryWithLeeway($expiresAt) - time());
    }

    private function replayStore(): ChallengeReplayStoreInterface
    {
        return $this->challengeReplayStore
            ?? throw new \LogicException('Two-factor authentication requires an atomic challenge replay store.');
    }

    private function requireTwoFactorLimiter(): void
    {
        if ($this->rateLimiter === null) {
            throw new \LogicException('Two-factor authentication requires an attempt limiter.');
        }
    }

    private function requireTotpReplayStore(): TotpReplayStoreInterface
    {
        $store = $this->totpReplayStore ?? $this->challengeReplayStore;
        return $store instanceof TotpReplayStoreInterface
            ? $store
            : throw new \LogicException('TOTP requires an atomic time-step replay store.');
    }

    private function checkRateLimit(string $key, int $maxAttempts, int $decaySeconds): void
    {
        if ($this->rateLimiter === null) {
            return;
        }

        if (!$this->rateLimiter->attempt($key, $maxAttempts, $decaySeconds)) {
            $retryAfter = $this->rateLimiter->availableIn($key);
            throw new RateLimitExceededException('Too many attempts.', $retryAfter);
        }
    }

    private function checkLoginRateLimit(string $key): void
    {
        if ($this->rateLimiter === null) {
            return;
        }

        if (!$this->rateLimiter->attempt($key, self::MAX_LOGIN_ATTEMPTS, self::LOCKOUT_SECONDS)) {
            $retryAfter = $this->rateLimiter->availableIn($key);
            throw new AccountLockedException(
                'Account temporarily locked due to too many failed attempts.',
                time() + $retryAfter,
            );
        }
    }

    private function delayFailedLogin(string $key): void
    {
        if ($this->rateLimiter === null) {
            return;
        }

        $attempts = self::MAX_LOGIN_ATTEMPTS - $this->rateLimiter->remaining($key, self::MAX_LOGIN_ATTEMPTS);
        if ($attempts > 1) {
            usleep(min(200_000, ($attempts - 1) * 50_000));
        }
    }

    private function dispatch(object $event): void
    {
        $this->events?->dispatch($event);
    }
}
