<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Storage;

use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;

final readonly class RedisChallengeReplayStore implements ChallengeReplayStoreInterface, TotpReplayStoreInterface
{
    public function __construct(private RedisAuthState $state) {}

    public function consume(string $challengeId, int $expiresAt): bool
    {
        return $this->state->integer(<<<'LUA'
            -- Check and expire against the same clock on every auth worker.
            if tonumber(redis.call('TIME')[1]) >= tonumber(ARGV[1]) then
                return 0
            end
            if redis.call('SET', KEYS[1], '1', 'NX', 'EXAT', ARGV[1]) then
                return 1
            end
            return 0
            LUA, [$this->state->key('2fa-replay', $challengeId)], [$expiresAt]) === 1;
    }

    public function advanceTotpStep(int|string $userId, int $step): bool
    {
        // Keep the high-water mark even after the acceptance window closes.
        return $this->state->integer(<<<'LUA'
            local last = redis.call('GET', KEYS[1])
            if last and tonumber(ARGV[1]) <= tonumber(last) then
                return 0
            end
            redis.call('SET', KEYS[1], ARGV[1])
            return 1
            LUA, [$this->state->key('2fa-totp-step', (string) $userId)], [$step]) === 1;
    }
}
