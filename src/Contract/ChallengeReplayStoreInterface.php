<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Contract;

interface ChallengeReplayStoreInterface
{
    /**
     * Atomically mark a challenge as consumed until the given Unix timestamp.
     * Return true only on the first successful consumption, and false if
     * already consumed or expired. Throw on storage failure. Production
     * implementations must share the same records across all workers.
     */
    public function consume(string $challengeId, int $expiresAt): bool;
}
