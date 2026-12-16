<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Contract;

interface TotpReplayStoreInterface
{
    /**
     * Atomically advance the last accepted TOTP step for this user. Return
     * false for the same or an older step, and throw on storage failure.
     * Production implementations must share state across all auth workers.
     */
    public function advanceTotpStep(int|string $userId, int $step): bool;
}
