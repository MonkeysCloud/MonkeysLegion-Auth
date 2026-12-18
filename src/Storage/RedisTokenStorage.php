<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Storage;

use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\DTO\TokenFamily;
use RuntimeException;

/** Shared token metadata and revocations. All records are TTL-bounded. */
final readonly class RedisTokenStorage implements TokenFamilyStorageInterface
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

    // One expiry index and one metadata hash per owner. Scripts never enumerate other owners.
    private const string FAMILY_HELPERS = <<<'LUA'
        local now = tonumber(redis.call('TIME')[1])
        local function remove(id)
            redis.call('ZREM', KEYS[1], id)
            redis.call('HDEL', KEYS[2], id)
        end
        local function prune()
            for _, id in ipairs(redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now)) do
                remove(id)
            end
        end
        local function active(id, version)
            local score = redis.call('ZSCORE', KEYS[1], id)
            if not score or tonumber(score) <= now then return nil end
            local entry = cjson.decode(redis.call('HGET', KEYS[2], id))
            if entry.version ~= version then return nil end
            return entry
        end
        local function save(id, entry)
            redis.call('HSET', KEYS[2], id, cjson.encode(entry))
            redis.call('ZADD', KEYS[1], entry.family.expires_at, id)
            local latest = redis.call('ZREVRANGE', KEYS[1], 0, 0, 'WITHSCORES')[2]
            redis.call('EXPIREAT', KEYS[1], latest)
            redis.call('EXPIREAT', KEYS[2], latest)
        end
        LUA;

    public function createFamily(int|string $userId, int $version, TokenFamily $family, string $refreshId): void
    {
        $stored = $this->state->integer(self::FAMILY_HELPERS . "\n" . <<<'LUA'
            local entry = cjson.decode(ARGV[2])
            prune()
            if entry.family.expires_at <= now or redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3])
                or redis.call('ZSCORE', KEYS[1], ARGV[1]) then return 0 end
            save(ARGV[1], entry)
            return 1
            LUA, $this->familyKeys($userId), [$family->id, json_encode([
                'version' => (string) $version,
                'family' => $family->toArray(),
                'refresh' => hash('sha256', $refreshId),
            ], JSON_THROW_ON_ERROR), TokenFamilyStorageInterface::MAX_FAMILIES_PER_USER]);
        if ($stored !== 1) {
            throw new RuntimeException('Cannot register token family.');
        }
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
        return $this->state->integer(self::FAMILY_HELPERS . "\n" . <<<'LUA'
            local entry = active(ARGV[1], ARGV[2])
            if not entry then return 0 end
            if entry.refresh ~= ARGV[3] then
                remove(ARGV[1])
                return 0
            end
            entry.refresh = ARGV[4]
            entry.family.last_refreshed_at = math.max(entry.family.last_refreshed_at, tonumber(ARGV[5]))
            entry.family.expires_at = math.max(entry.family.expires_at, tonumber(ARGV[6]))
            save(ARGV[1], entry)
            return 1
            LUA, $this->familyKeys($userId), [
                $familyId, $version, hash('sha256', $previousRefreshId), hash('sha256', $nextRefreshId),
                $refreshedAt, $expiresAt,
            ]) === 1;
    }

    public function isFamilyActive(int|string $userId, int $version, string $familyId): bool
    {
        return $this->state->integer(self::FAMILY_HELPERS . "\n" . <<<'LUA'
            if active(ARGV[1], ARGV[2]) then return 1 end
            return 0
            LUA, $this->familyKeys($userId), [$familyId, $version]) === 1;
    }

    public function listFamilies(int|string $userId, int $version): array
    {
        $rows = $this->state->evaluate(self::FAMILY_HELPERS . "\n" . <<<'LUA'
            prune()
            local result = {}
            for _, value in ipairs(redis.call('HVALS', KEYS[2])) do
                local entry = cjson.decode(value)
                if entry.version == ARGV[1] then
                    table.insert(result, cjson.encode(entry.family))
                end
            end
            return result
            LUA, $this->familyKeys($userId), [$version]);
        if (!is_array($rows) || !array_is_list($rows)) {
            throw new RuntimeException('Unexpected Redis auth state reply.');
        }

        $families = [];
        foreach ($rows as $row) {
            $data = is_string($row) ? json_decode($row, true, flags: JSON_THROW_ON_ERROR) : null;
            if (!is_array($data) || !is_string($data['id'] ?? null) || !is_int($data['created_at'] ?? null)
                || !is_int($data['last_refreshed_at'] ?? null) || !is_int($data['expires_at'] ?? null)
                || !array_key_exists('user_agent', $data) || ($data['user_agent'] !== null && !is_string($data['user_agent']))
            ) {
                throw new RuntimeException('Invalid Redis auth token family metadata.');
            }
            $families[] = new TokenFamily(
                $data['id'], $data['created_at'], $data['last_refreshed_at'], $data['expires_at'], $data['user_agent'],
            );
        }
        return $families;
    }

    public function revokeFamily(int|string $userId, int $version, string $familyId): bool
    {
        return $this->state->integer(self::FAMILY_HELPERS . "\n" . <<<'LUA'
            if not active(ARGV[1], ARGV[2]) then return 0 end
            remove(ARGV[1])
            return 1
            LUA, $this->familyKeys($userId), [$familyId, $version]) === 1;
    }

    /** @return list<string> */
    private function familyKeys(int|string $userId): array
    {
        return [
            $this->state->key('family-expiry', (string) $userId),
            $this->state->key('family-data', (string) $userId),
        ];
    }

    public function removeAllForUser(int|string $userId): void
    {
        // Old token metadata expires naturally and cannot reappear in a new generation.
        $this->state->integer("return redis.call('UNLINK', unpack(KEYS))", [
            $this->userKey($userId), ...$this->familyKeys($userId),
        ]);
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
