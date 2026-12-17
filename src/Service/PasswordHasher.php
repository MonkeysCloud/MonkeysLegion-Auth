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

use MonkeysLegion\Auth\DTO\PasswordPolicy;

/**
 * Password hashing service with configurable policy.
 *
 * SECURITY: Default algorithm is PASSWORD_ARGON2ID (most secure).
 * Falls back to PASSWORD_BCRYPT if argon2 is not available.
 *
 * PERFORMANCE: Cost/memory/threads tunable per deployment.
 */
final class PasswordHasher
{
    private string|int $algorithm;

    /** @var array<string, int|string> */
    private array $options;

    private readonly string $dummyHash;

    public function __construct(
        string|int|null $algorithm = null,
        private readonly PasswordPolicy $policy = new PasswordPolicy(),
        int $bcryptCost = 12,
        int $argonMemory = 65536,
        int $argonTime = 4,
        int $argonThreads = 1,
        ?string $dummyHash = null,
    ) {
        // Auto-detect best algorithm
        if ($algorithm !== null) {
            $this->algorithm = $algorithm;
        } elseif (defined('PASSWORD_ARGON2ID')) {
            $this->algorithm = PASSWORD_ARGON2ID;
        } else {
            $this->algorithm = PASSWORD_BCRYPT;
        }

        $this->options = match ($this->algorithm) {
            PASSWORD_BCRYPT => ['cost' => $bcryptCost],
            'argon2id', 'argon2i' => [
                'memory_cost' => $argonMemory,
                'time_cost'   => $argonTime,
                'threads'     => $argonThreads,
            ],
            default => [],
        };

        // Default hashes were precomputed from random, discarded passwords.
        $defaultDummy = match ($this->algorithm) {
            'argon2id' => '$argon2id$v=19$m=65536,t=4,p=1$bDZXc1ZpRENsVlFPLjNmZQ$OLGjqHtkL2E7mTLLk3z2zV6bH2MVHNYyb1B706Pr8XQ',
            'argon2i' => '$argon2i$v=19$m=65536,t=4,p=1$OHVIbjBtaktndzNTdFdzUg$i49SC9w5/LHmuqewMxhreICujJRXQL9kK49Zq2akiG0',
            default => '$2y$12$NbTnb4ipIDRpEMxNuVCPTeaPGUjOHQqrZZ6WeQON4rEWxzuI2mcJG',
        };
        if ($dummyHash !== null && $this->needsRehash($dummyHash)) {
            throw new \InvalidArgumentException('The dummy password hash must match the configured algorithm and cost.');
        }
        $this->dummyHash = $dummyHash ?? ($this->needsRehash($defaultDummy)
            ? $this->performHash(bin2hex(random_bytes(32)))
            : $defaultDummy);
    }

    /**
     * Hash a password.
     *
     * SECURITY: Validates against policy before hashing.
     *
     * @throws \InvalidArgumentException If password fails policy validation.
     */
    public function hash(string $password): string
    {
        $errors = $this->policy->validate($password);
        if ($errors !== []) {
            throw new \InvalidArgumentException(implode(' ', $errors));
        }

        return $this->performHash($password);
    }

    /**
     * Hash without policy validation (for transparent rehash on login).
     *
     * SECURITY: Only use when the password was already verified.
     */
    public function hashWithoutPolicy(string $password): string
    {
        return $this->performHash($password);
    }

    /**
     * Verify a password against a hash.
     */
    public function verify(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    /** Verify a login password, doing comparable work when there is no user. */
    public function verifyLoginPassword(#[\SensitiveParameter] string $password, ?string $userHash): bool
    {
        $matches = $this->verify($password, $userHash ?? $this->dummyHash);
        return $userHash !== null && $matches;
    }

    /**
     * Check if a hash needs rehashing (algorithm/cost upgrade).
     */
    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, $this->algorithm, $this->options);
    }

    /**
     * Get the current password policy.
     */
    public function getPolicy(): PasswordPolicy
    {
        return $this->policy;
    }

    /**
     * Validate a password against the policy (without hashing).
     *
     * @return list<string> Validation errors.
     */
    public function validatePolicy(string $password): array
    {
        return $this->policy->validate($password);
    }

    // ── Private ────────────────────────────────────────────────

    private function performHash(string $password): string
    {
        $hash = password_hash($password, $this->algorithm, $this->options);

        if ($hash === false) {
            throw new \RuntimeException('Password hashing failed.');
        }

        return $hash;
    }
}
