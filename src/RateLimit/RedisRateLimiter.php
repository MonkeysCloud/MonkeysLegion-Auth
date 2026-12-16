<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\RateLimit;

use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Storage\RedisAuthState;

/** Shared fixed-window rate limiter. */
final readonly class RedisRateLimiter implements RateLimiterInterface
{
    private const string HIT = <<<'LUA'
        local count = redis.call('GET', KEYS[1])
        if count and redis.call('PTTL', KEYS[1]) < 0 then
            return redis.error_reply('ERR auth rate counter has no expiry')
        end
        if ARGV[2] ~= '' and tonumber(count or '0') >= tonumber(ARGV[2]) then
            return 0
        end
        if not count then
            redis.call('SET', KEYS[1], '1', 'EX', ARGV[1])
            return 1
        end
        return redis.call('INCR', KEYS[1])
        LUA;

    public function __construct(private RedisAuthState $state) {}

    public function attempt(string $key, int $maxAttempts, int $decaySeconds): bool
    {
        return $this->record($key, $decaySeconds, $maxAttempts) > 0;
    }

    public function hit(string $key, int $decaySeconds): int
    {
        return $this->record($key, $decaySeconds, '');
    }

    public function remaining(string $key, int $maxAttempts): int
    {
        $hits = $this->state->integer(<<<'LUA'
            return tonumber(redis.call('GET', KEYS[1]) or '0')
            LUA, $this->keys($key));

        return max(0, $maxAttempts - $hits);
    }

    public function availableIn(string $key): int
    {
        $ttl = $this->state->integer(<<<'LUA'
            local ttl = redis.call('PTTL', KEYS[1])
            if ttl == -1 then
                return redis.error_reply('ERR auth rate counter has no expiry')
            end
            return ttl
            LUA, $this->keys($key));

        return $ttl < 0 ? 0 : (int) ceil($ttl / 1000);
    }

    public function clear(string $key): void
    {
        $this->state->integer("return redis.call('DEL', KEYS[1])", $this->keys($key));
    }

    private function record(string $key, int $decaySeconds, int|string $limit): int
    {
        if ($decaySeconds <= 0) {
            throw new \InvalidArgumentException('Redis rate limit window must be positive.');
        }

        return $this->state->integer(self::HIT, $this->keys($key), [$decaySeconds, $limit]);
    }

    /** @return list<string> */
    private function keys(string $key): array
    {
        return [$this->state->key('rate', $key)];
    }
}
