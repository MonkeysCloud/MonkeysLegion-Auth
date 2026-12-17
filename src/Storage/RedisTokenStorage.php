<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Storage;

use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use RuntimeException;

/** Shared token metadata and revocations. All records are TTL-bounded. */
final readonly class RedisTokenStorage implements TokenStorageInterface
{
    public function __construct(private RedisAuthState $state) {}

    public function store(string $tokenId, array $data, int $ttl): void
    {
        self::validateTtl($ttl);
        $userId = $data['user_id'] ?? null;
        $keys = [$this->state->key('token', $tokenId)];
        if (is_int($userId) || is_string($userId)) {
            $keys[] = $this->userKey($userId);
        }

        $this->state->integer(<<<'LUA'
            local generation = ''
            if KEYS[2] then
                generation = redis.call('GET', KEYS[2])
                if not generation then
                    generation = ARGV[3]
                    redis.call('SET', KEYS[2], generation, 'EX', ARGV[2])
                elseif redis.call('PTTL', KEYS[2]) < tonumber(ARGV[2]) * 1000 then
                    redis.call('EXPIRE', KEYS[2], ARGV[2])
                end
            end
            redis.call('SET', KEYS[1], generation .. ':' .. ARGV[1], 'EX', ARGV[2])
            return 1
            LUA, $keys, [json_encode($data, JSON_THROW_ON_ERROR), $ttl, bin2hex(random_bytes(16))]);
    }

    public function get(string $tokenId): ?array
    {
        $record = $this->read($this->state->key('token', $tokenId));
        if ($record === null) {
            return null;
        }

        $fields = explode(':', $record, 2);
        if (count($fields) !== 2) {
            throw new RuntimeException('Invalid Redis auth token metadata.');
        }
        [$generation, $json] = $fields;
        $data = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($data)) {
            throw new RuntimeException('Invalid Redis auth token metadata.');
        }

        $userId = $data['user_id'] ?? null;
        if (is_int($userId) || is_string($userId)) {
            if ($generation === '' || $this->read($this->userKey($userId)) !== $generation) {
                return null;
            }
        }

        return $data;
    }

    public function blacklist(string $tokenId, int $ttl): void
    {
        self::validateTtl($ttl);
        $this->state->integer(<<<'LUA'
            local remaining = redis.call('PTTL', KEYS[1])
            if remaining == -2 or (remaining >= 0 and remaining < tonumber(ARGV[1]) * 1000) then
                redis.call('SET', KEYS[1], '1', 'EX', ARGV[1])
            end
            return 1
            LUA, [$this->state->key('revoked', $tokenId)], [$ttl]);
    }

    public function isBlacklisted(string $tokenId): bool
    {
        return $this->state->integer("return redis.call('EXISTS', KEYS[1])", [
            $this->state->key('revoked', $tokenId),
        ]) === 1;
    }

    public function removeAllForUser(int|string $userId): void
    {
        // Invalidates metadata in O(1), without scanning Redis or dropping revocations.
        // Old records expire naturally and cannot reappear when a new generation is created.
        $this->state->integer("return redis.call('DEL', KEYS[1])", [$this->userKey($userId)]);
    }

    private function read(string $key): ?string
    {
        $result = $this->state->evaluate(<<<'LUA'
            local value = redis.call('GET', KEYS[1])
            if not value then return {0} end
            return {1, value}
            LUA, [$key]);
        if ($result === [0]) {
            return null;
        }
        if (!is_array($result) || ($result[0] ?? null) !== 1 || !is_string($result[1] ?? null)) {
            throw new RuntimeException('Unexpected Redis auth state reply.');
        }

        return $result[1];
    }

    private function userKey(int|string $userId): string
    {
        return $this->state->key('token-user', (string) $userId);
    }

    private static function validateTtl(int $ttl): void
    {
        if ($ttl <= 0) {
            throw new \InvalidArgumentException('Redis auth token TTL must be positive.');
        }
    }
}
