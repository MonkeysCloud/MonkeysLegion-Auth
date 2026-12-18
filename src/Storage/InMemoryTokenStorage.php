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

namespace MonkeysLegion\Auth\Storage;

use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\DTO\TokenFamily;

/**
 * In-memory token storage — for testing only.
 *
 * ⚠️ WARNING: NOT suitable for production use.
 * This implementation has NO persistence across processes or requests.
 * Use a Redis, database, or cache-backed implementation in production.
 *
 * @internal Use only in unit/integration tests.
 */
final class InMemoryTokenStorage implements TokenFamilyStorageInterface, ChallengeReplayStoreInterface, TotpReplayStoreInterface
{
    /** @var array<string, array{data: array<string, mixed>, expires_at: int}> */
    private array $tokens = [];

    /** @var array<string, int> Token ID → blacklist expiry */
    private array $blacklist = [];

    public function store(string $tokenId, array $data, int $ttl): void
    {
        $this->tokens[$tokenId] = [
            'data'       => $data,
            'expires_at' => time() + $ttl,
        ];
    }

    public function get(string $tokenId): ?array
    {
        if (!isset($this->tokens[$tokenId])) {
            return null;
        }

        if (time() >= $this->tokens[$tokenId]['expires_at']) {
            unset($this->tokens[$tokenId]);
            return null;
        }

        return $this->tokens[$tokenId]['data'];
    }

    public function blacklist(string $tokenId, int $ttl): void
    {
        $this->blacklist[$tokenId] = time() + $ttl;
    }

    public function isBlacklisted(string $tokenId): bool
    {
        if (!isset($this->blacklist[$tokenId])) {
            return false;
        }

        if (time() >= $this->blacklist[$tokenId]) {
            unset($this->blacklist[$tokenId]);
            return false;
        }

        return true;
    }

    /** @var array<string, int> */
    private array $consumedChallenges = [];

    public function consume(string $challengeId, int $expiresAt): bool
    {
        $now = time();
        $this->consumedChallenges = array_filter($this->consumedChallenges, static fn(int $expiry): bool => $expiry > $now);
        if ($expiresAt <= $now || isset($this->consumedChallenges[$challengeId])) {
            return false;
        }

        $this->consumedChallenges[$challengeId] = $expiresAt;
        return true;
    }

    /** @var array<int|string, int> */
    private array $lastTotpSteps = [];

    public function advanceTotpStep(int|string $userId, int $step): bool
    {
        if (isset($this->lastTotpSteps[$userId]) && $step <= $this->lastTotpSteps[$userId]) {
            return false;
        }

        $this->lastTotpSteps[$userId] = $step;
        return true;
    }

    /** @var array<int|string, array<string, array{version: int, family: TokenFamily, refresh: string}>> */
    private array $families = [];

    public function createFamily(int|string $userId, int $version, TokenFamily $family, string $refreshId): void
    {
        $this->pruneFamilies($userId);
        if ($family->expiresAt <= time() || count($this->families[$userId] ?? []) >= TokenFamilyStorageInterface::MAX_FAMILIES_PER_USER
            || isset($this->families[$userId][$family->id])) {
            throw new \RuntimeException('Cannot register token family.');
        }

        $this->families[$userId][$family->id] = [
            'version' => $version,
            'family' => $family,
            'refresh' => hash('sha256', $refreshId),
        ];
    }

    public function rotateFamily(
        int|string $userId,
        int $version,
        string $familyId,
        string $previousRefreshId,
        string $nextRefreshId,
        int $refreshedAt,
        int $expiresAt,
    ): bool {
        if (!$this->isFamilyActive($userId, $version, $familyId)) {
            return false;
        }
        $entry = $this->families[$userId][$familyId];
        if ($entry['refresh'] !== hash('sha256', $previousRefreshId)) {
            unset($this->families[$userId][$familyId]);
            return false;
        }

        $entry['refresh'] = hash('sha256', $nextRefreshId);
        $entry['family'] = $entry['family']->refreshed($refreshedAt, $expiresAt);
        $this->families[$userId][$familyId] = $entry;
        return true;
    }

    public function isFamilyActive(int|string $userId, int $version, string $familyId): bool
    {
        $entry = $this->families[$userId][$familyId] ?? null;
        return $entry !== null && $entry['version'] === $version && $entry['family']->expiresAt > time();
    }

    public function listFamilies(int|string $userId, int $version): array
    {
        $this->pruneFamilies($userId);
        $result = [];
        foreach ($this->families[$userId] ?? [] as $entry) {
            if ($entry['version'] === $version) {
                $result[] = $entry['family'];
            }
        }
        return $result;
    }

    public function revokeFamily(int|string $userId, int $version, string $familyId): bool
    {
        if (!$this->isFamilyActive($userId, $version, $familyId)) {
            return false;
        }
        unset($this->families[$userId][$familyId]);
        return true;
    }

    private function pruneFamilies(int|string $userId): void
    {
        $now = time();
        $this->families[$userId] = array_filter(
            $this->families[$userId] ?? [],
            static fn(array $entry): bool => $entry['family']->expiresAt > $now,
        );
    }

    public function removeAllForUser(int|string $userId): void
    {
        unset($this->families[$userId]);
        $this->tokens = array_filter(
            $this->tokens,
            fn(array $entry) => ($entry['data']['user_id'] ?? null) !== $userId,
        );
    }
}
