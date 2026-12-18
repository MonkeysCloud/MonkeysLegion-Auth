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

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use MonkeysLegion\Auth\Exception\TokenExpiredException;
use MonkeysLegion\Auth\Exception\TokenInvalidException;

/**
 * JWT token issuance and verification.
 *
 * SECURITY: Supports HS256 (symmetric) and RS256 (asymmetric).
 * Token IDs use CSPRNG for unpredictability.
 *
 * PERFORMANCE: Static Key object reused per instance.
 *
 * Uses PHP 8.4: property hooks.
 */
final class JwtService
{
    public const string TYPE_ACCESS = 'access';
    public const string TYPE_REFRESH = 'refresh';
    public const string TYPE_2FA_CHALLENGE = '2fa_challenge';

    private readonly Key $key;
    private readonly string | \OpenSSLAsymmetricKey $signingKey;

    // ── Property Hooks ─────────────────────────────────────────

    /** Access token TTL in seconds. */
    public int $accessTtl {
        get => $this->_accessTtl;
    }
    private int $_accessTtl;

    /** Refresh token TTL in seconds. */
    public int $refreshTtl {
        get => $this->_refreshTtl;
    }
    private int $_refreshTtl;

    public function __construct(
        #[\SensitiveParameter] string $secret,
        int $accessTtl = 1800,      // 30 minutes
        int $refreshTtl = 604800,   // 7 days
        private readonly int $leeway = 0,
        private readonly int $nbfSkew = 0,
        private readonly ?string $issuer = null,
        private readonly ?string $audience = null,
        private readonly string $algorithm = 'HS256',
    ) {
        if ($leeway < 0 || $issuer === '' || $audience === '') {
            throw new \InvalidArgumentException('Invalid JWT issuer, audience or leeway configuration.');
        }

        $minimumBytes = match ($algorithm) {
            'HS256' => 32,
            'HS384' => 48,
            'HS512' => 64,
            default => null,
        };
        if ($minimumBytes !== null) {
            self::validateHmacSecret($secret, $minimumBytes);
            $this->signingKey = $secret;
            $this->key = new Key($secret, $algorithm);
        } elseif (in_array($algorithm, ['RS256', 'RS384', 'RS512'], true)) {
            $privateKey = @openssl_pkey_get_private($secret);
            $details = $privateKey === false ? false : openssl_pkey_get_details($privateKey);
            if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048) {
                throw new \InvalidArgumentException('JWT signing requires an RSA private key of at least 2048 bits.');
            }
            $this->signingKey = $privateKey;
            $this->key = new Key($details['key'], $algorithm);
        } else {
            throw new \InvalidArgumentException('Unsupported JWT algorithm.');
        }

        $this->_accessTtl  = $accessTtl;
        $this->_refreshTtl = $refreshTtl;
    }

    public static function validateHmacSecret(#[\SensitiveParameter] string $secret, int $minimumBytes = 32): void
    {
        if (strlen($secret) < $minimumBytes || trim($secret) === ''
            || preg_match('/^(?:change[-_ ]?me|replace[-_ ]?me|your[-_ ]secret|example|placeholder|\$\{)/i', ltrim($secret))
        ) {
            throw new \InvalidArgumentException('Configure JWT_SECRET with at least ' . $minimumBytes . ' bytes of cryptographically random key material.');
        }
    }

    // ── Token Issuance ─────────────────────────────────────────

    /**
     * Issue an access token.
     *
     * @param array<string, mixed> $claims
     */
    public function issueAccessToken(array $claims): string
    {
        $claims['jti'] ??= $this->generateTokenId();
        $claims['type'] = self::TYPE_ACCESS;
        return $this->sign($claims, $this->_accessTtl);
    }

    /**
     * Issue a refresh token with a unique family ID.
     *
     * SECURITY: Token family tracking detects refresh token reuse attacks.
     *
     * @param array<string, mixed> $claims
     */
    public function issueRefreshToken(array $claims, ?string $familyId = null): string
    {
        $claims['jti']    ??= $this->generateTokenId();
        $claims['type']     = self::TYPE_REFRESH;
        $claims['family'] ??= $familyId ?? $this->generateTokenId();
        return $this->sign($claims, $this->_refreshTtl);
    }

    /** @param array<string, mixed> $claims */
    public function issueChallengeToken(array $claims, int $ttl): string
    {
        $claims['jti'] = $this->generateTokenId();
        $claims['type'] = self::TYPE_2FA_CHALLENGE;
        return $this->sign($claims, $ttl);
    }

    /**
     * Issue a token with custom TTL. Custom tokens are not credentials for the built-in flows.
     *
     * @param array<string, mixed> $claims
     */
    public function issue(array $claims, int $ttl): string
    {
        if ($this->isCredentialType($claims['type'] ?? null)) {
            throw new \InvalidArgumentException('Use a dedicated issuer for built-in credential types.');
        }

        return $this->sign($claims, $ttl);
    }

    /** @param array<string, mixed> $claims */
    private function sign(array $claims, int $ttl): string
    {
        $now = time();

        $payload = array_merge([
            'iat' => $now,
            'nbf' => $now - $this->nbfSkew,
            'exp' => $now + $ttl,
        ], $claims);

        if ($this->issuer !== null) {
            $payload['iss'] = $this->issuer;
        }

        $audience = $this->audienceFor($payload['type'] ?? null);
        if ($audience !== null) {
            $payload['aud'] = $audience;
        }

        return JWT::encode($payload, $this->signingKey, $this->algorithm);
    }

    // ── Token Verification ─────────────────────────────────────

    /**
     * Decode and verify a token.
     *
     * SECURITY: Always validates signature, expiry, and nbf.
     *
     * @return array<string, mixed>
     * @throws TokenExpiredException
     * @throws TokenInvalidException
     */
    public function decode(string $token): array
    {
        return $this->decodeInternal($token, $this->leeway);
    }

    /**
     * Decode with extra leeway — for refresh/revocation operations.
     *
     * @return array<string, mixed>
     * @throws TokenExpiredException
     * @throws TokenInvalidException
     */
    public function decodeWithLeeway(string $token, int $extraLeeway): array
    {
        return $this->decodeInternal($token, max($this->leeway, $extraLeeway));
    }

    /**
     * Verify a credential for a built-in authentication flow.
     *
     * @return array{sub: int|string, jti: non-empty-string, exp: int, ver?: int, device_family?: non-empty-string, ...<string, mixed>}
     */
    public function decodeAs(string $token, string $expectedType, int $extraLeeway = 0): array
    {
        $claims = $this->decodeWithLeeway($token, $extraLeeway);
        if (!$this->isCredentialType($expectedType)
            || ($claims['type'] ?? null) !== $expectedType
        ) {
            throw new TokenInvalidException('Unexpected token type.');
        }

        $subject = $claims['sub'] ?? null;
        if ((!is_int($subject) && (!is_string($subject) || $subject === ''))
            || !is_string($claims['jti'] ?? null) || $claims['jti'] === ''
            || (array_key_exists('ver', $claims) && (!is_int($claims['ver']) || $claims['ver'] < 0))
            || (array_key_exists('device_family', $claims)
                && (!is_string($claims['device_family']) || $claims['device_family'] === ''))
            || ($expectedType === self::TYPE_REFRESH && (!is_string($claims['family'] ?? null) || $claims['family'] === ''
                || (isset($claims['device_family']) && $claims['device_family'] !== $claims['family'])))
        ) {
            throw new TokenInvalidException('Invalid credential claims.');
        }

        /** @var array{sub: int|string, jti: non-empty-string, exp: int, ver?: int, device_family?: non-empty-string, ...<string, mixed>} $claims */
        return $claims;
    }

    /** Latest accepted expiry, including the configured clock skew allowance. */
    public function expiryWithLeeway(int $expiration): int
    {
        return $expiration + $this->leeway;
    }

    private function isCredentialType(mixed $type): bool
    {
        return in_array($type, [self::TYPE_ACCESS, self::TYPE_REFRESH, self::TYPE_2FA_CHALLENGE], true);
    }

    private function audienceFor(mixed $type): ?string
    {
        return $this->isCredentialType($type) ? ($this->audience ?? 'monkeyslegion') . ':' . $type : $this->audience;
    }

    /** @return array<string, mixed> */
    private function decodeInternal(string $token, int $leeway): array
    {
        try {
            $payload = JWT::decode($token, $this->key);
        } catch (BeforeValidException | ExpiredException $e) {
            // php-jwt attaches the payload to these exceptions only after
            // verifying the signature. Recheck all time claims against our clock.
            $payload = $e->getPayload();
        } catch (\Throwable) {
            throw new TokenInvalidException('Invalid token.');
        }

        $now = time();
        $exp = $payload->exp ?? null;
        if (!is_int($exp)
            || (property_exists($payload, 'nbf') && !is_int($payload->nbf))
            || (property_exists($payload, 'iat') && !is_int($payload->iat))
        ) {
            throw new TokenInvalidException('Invalid token timestamps.');
        }
        if (($payload->nbf ?? $payload->iat ?? $now) > $now + $leeway) {
            throw new TokenInvalidException('Token is not yet valid.');
        }
        if ($exp <= $now - $leeway) {
            throw new TokenExpiredException('Token has expired.', ['expired_at' => $exp]);
        }
        if ($this->issuer !== null && ($payload->iss ?? null) !== $this->issuer) {
            throw new TokenInvalidException('Unexpected token issuer.');
        }
        $expected = $this->audienceFor($payload->type ?? null);
        $aud = $payload->aud ?? null;
        if ($expected !== null && $aud !== $expected
            && !(is_array($aud) && array_is_list($aud)
                && array_all($aud, is_string(...)) && in_array($expected, $aud, true))
        ) {
            throw new TokenInvalidException('Unexpected token audience.');
        }

        return $this->objectToArray($payload);
    }

    // ── Token Introspection ────────────────────────────────────

    /**
     * Get token expiration without full verification.
     *
     * SECURITY: Does NOT verify signature — use for informational purposes only.
     */
    public function getExpiration(string $token): ?int
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        try {
            $payload = json_decode(
                base64_decode(strtr($parts[1], '-_', '+/')),
                true,
                512,
                JSON_THROW_ON_ERROR,
            );
            return $payload['exp'] ?? null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Check if a token is expired (without signature verification).
     */
    public function isExpired(string $token): bool
    {
        $exp = $this->getExpiration($token);
        return $exp === null || time() >= $exp;
    }

    /**
     * Extract the token ID (jti) claim.
     */
    public function getTokenId(string $token): ?string
    {
        try {
            $claims = $this->decodeWithLeeway($token, 86400 * 30);
            return $claims['jti'] ?? null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Generate a cryptographically secure token ID.
     *
     * SECURITY: Uses CSPRNG via random_bytes().
     */
    public function generateTokenId(): string
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * @return array<string, mixed>
     */
    private function objectToArray(object $obj): array
    {
        return json_decode(
            json_encode($obj),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
    }
}
