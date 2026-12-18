<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Contract;

use MonkeysLegion\Auth\DTO\TokenFamily;

/** Optional capability of TokenStorageInterface for stateful JWT device sessions. */
interface TokenFamilyStorageInterface extends TokenStorageInterface
{
    public const int MAX_FAMILIES_PER_USER = 100;

    /** Register a fresh, randomly generated family ID. Never overwrite an existing family. */
    public function createFamily(int|string $userId, int $version, TokenFamily $family, string $refreshId): void;

    /**
     * Atomically replace the current refresh ID and extend the family deadline. Return false
     * if inactive, or if the ID was already used; on mismatch revoke only this family.
     */
    public function rotateFamily(
        int|string $userId,
        int $version,
        string $familyId,
        string $previousRefreshId,
        string $nextRefreshId,
        int $refreshedAt,
        int $expiresAt,
    ): bool;

    public function isFamilyActive(int|string $userId, int $version, string $familyId): bool;

    /** @return list<TokenFamily> Active families for only this owner and version. */
    public function listFamilies(int|string $userId, int $version): array;

    /** Return false for an absent, expired or foreign family. */
    public function revokeFamily(int|string $userId, int $version, string $familyId): bool;
}
