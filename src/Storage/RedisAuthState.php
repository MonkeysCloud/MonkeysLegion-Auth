<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Storage;

use Redis;
use RuntimeException;

/** Namespaces Redis auth state and rejects ambiguous/failed script replies. */
final readonly class RedisAuthState
{
    public function __construct(private Redis $redis, private string $prefix = 'auth:')
    {
        if ($prefix === '') {
            throw new \InvalidArgumentException('Redis auth state requires a non-empty namespace.');
        }
    }

    public function key(string $kind, string $id): string
    {
        return $this->prefix . $kind . ':' . hash('sha256', $id);
    }

    /** @param list<string> $keys @param list<int|string> $args */
    public function integer(string $script, array $keys, array $args = []): int
    {
        $result = $this->evaluate($script, $keys, $args);
        if (!is_int($result)) {
            throw new RuntimeException('Unexpected Redis auth state reply.');
        }

        return $result;
    }

    /** @param list<string> $keys @param list<int|string> $args */
    public function evaluate(string $script, array $keys, array $args = []): mixed
    {
        // Scripts use explicit integer/array replies even for a normal cache miss.
        // A false reply (e.g. NOPERM, OOM or a script error) is never a miss.
        $result = $this->redis->eval($script, [...$keys, ...$args], count($keys));
        if ($result === false) {
            throw new RuntimeException('Redis auth state operation failed.');
        }

        return $result;
    }
}
