<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Integration;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\TwoFactorAuthenticatable;
use MonkeysLegion\Auth\Contract\TwoFactorProviderInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\DTO\TokenFamily;
use MonkeysLegion\Auth\Exception\TokenInvalidException;
use MonkeysLegion\Auth\Exception\TokenRevokedException;
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\RateLimit\RedisRateLimiter;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\RedisAuthState;
use MonkeysLegion\Auth\Storage\RedisChallengeReplayStore;
use MonkeysLegion\Auth\Storage\RedisTokenStorage;
use PHPUnit\Framework\TestCase;
use Redis;
use RuntimeException;

final class RedisAuthStateTest extends TestCase
{
    private Redis $first;
    private Redis $second;
    private RedisAuthState $state;
    private RedisAuthState $other;
    private string $prefix;

    protected function setUp(): void
    {
        $port = getenv('ML_AUTH_TEST_REDIS_PORT');
        if (!extension_loaded('redis') || $port === false || $port === '') {
            self::markTestSkipped('Requires ext-redis and ML_AUTH_TEST_REDIS_PORT.');
        }

        $this->prefix = 'test:' . bin2hex(random_bytes(12)) . ':';
        $this->first = $this->connect((int) $port);
        $this->second = $this->connect((int) $port);
        $this->state = new RedisAuthState($this->first, $this->prefix);
        $this->other = new RedisAuthState($this->second, $this->prefix);
    }

    public function testReplayConsumptionIsSharedAndExpiresAtTheAbsoluteDeadline(): void
    {
        $first = new RedisChallengeReplayStore($this->state);
        $second = new RedisChallengeReplayStore($this->other);
        $now = (int) $this->first->time()[0];
        $key = $this->state->key('2fa-replay', 'challenge');

        self::assertFalse($first->consume('stale', $now));
        self::assertSame(0, $this->first->exists($this->state->key('2fa-replay', 'stale')));
        self::assertTrue($first->consume('challenge', $now + 30));
        self::assertFalse($second->consume('challenge', $now + 60));
        $currentTime = $this->first->time();
        $deadlineMs = ($now + 30) * 1000;
        $currentMs = (int) $currentTime[0] * 1000 + intdiv((int) $currentTime[1], 1000);
        self::assertEqualsWithDelta($deadlineMs - $currentMs, $this->first->pttl($key), 250);

        $isolated = new RedisChallengeReplayStore(new RedisAuthState($this->second, $this->prefix . 'isolated:'));
        self::assertTrue($isolated->consume('challenge', $now + 30));
    }

    public function testTotpStepIsSharedAndMonotonic(): void
    {
        $first = new RedisChallengeReplayStore($this->state);
        $second = new RedisChallengeReplayStore($this->other);

        try {
            self::assertTrue($first->advanceTotpStep(1, 100));
            self::assertFalse($second->advanceTotpStep('1', 100));
            self::assertFalse($second->advanceTotpStep(1, 99));
            self::assertTrue($second->advanceTotpStep(1, 101));
            self::assertTrue($first->advanceTotpStep(2, 99));
        } finally {
            $this->first->del($this->state->key('2fa-totp-step', '1'), $this->state->key('2fa-totp-step', '2'));
        }
    }

    public function testSecondAuthServiceCannotCompleteAnAlreadyConsumedChallenge(): void
    {
        $jwt = new JwtService('test-secret-key-at-least-32-chars!!');
        $user = $this->createStubForIntersectionOfInterfaces([
            AuthenticatableInterface::class,
            TwoFactorAuthenticatable::class,
        ]);
        $user->method('getAuthIdentifier')->willReturn(1);
        $user->method('getTokenVersion')->willReturn(0);
        $user->method('hasTwoFactorEnabled')->willReturn(true);
        $user->method('getTwoFactorSecret')->willReturn('test-secret');
        $users = $this->createStub(UserProviderInterface::class);
        $users->method('findById')->willReturn($user);
        $factor = $this->createStub(TwoFactorProviderInterface::class);
        $factor->method('verify')->willReturn(true);
        $service = static fn(RedisAuthState $state) => new AuthService(
            $users,
            new PasswordHasher(),
            $jwt,
            tokenStorage: new RedisTokenStorage($state),
            rateLimiter: new RedisRateLimiter($state),
            twoFactor: $factor,
            challengeReplayStore: new RedisChallengeReplayStore($state),
        );
        $challenge = $jwt->issueChallengeToken(['sub' => 1, 'ver' => 0], 60);
        self::assertTrue($service($this->state)->verify2FA($challenge, '123456')->success);

        $this->expectException(TokenInvalidException::class);
        $service($this->other)->verify2FA($challenge, '123456');
    }

    public function testRateLimitBudgetAndResetAreShared(): void
    {
        $first = new RedisRateLimiter($this->state);
        $second = new RedisRateLimiter($this->other);
        self::assertSame(2, $first->remaining('login:test', 2));
        self::assertTrue($first->attempt('login:test', 2, 30));
        self::assertTrue($second->attempt('login:test', 2, 60));
        self::assertFalse($first->attempt('login:test', 2, 60));
        self::assertSame(0, $second->remaining('login:test', 2));
        self::assertGreaterThan(0, $second->availableIn('login:test'));
        self::assertLessThanOrEqual(30, $second->availableIn('login:test'));
        self::assertSame(3, $first->hit('login:test', 60));
        $second->clear('login:test');
        self::assertSame(0, $first->availableIn('login:test'));
        self::assertTrue($first->attempt('login:test', 2, 30));
    }

    public function testTokenStorageSharesMetadataAndRevocations(): void
    {
        $first = new RedisTokenStorage($this->state);
        $second = new RedisTokenStorage($this->other);
        $data = ['user_id' => 42, 'ip' => null];
        self::assertNull($second->get('missing'));
        self::assertFalse($second->isBlacklisted('old'));
        $first->store('old', $data, 60);
        $first->store('other-user', ['user_id' => 43], 60);
        $first->store('unowned', ['label' => 'sample'], 60);
        self::assertSame($data, $second->get('old'));
        self::assertGreaterThan(0, $this->first->ttl($this->state->key('token', 'old')));
        $first->blacklist('old', 60);
        $second->blacklist('old', 1);
        self::assertGreaterThan(1, $this->first->ttl($this->state->key('revoked', 'old')));

        $second->removeAllForUser('42');
        self::assertNull($first->get('old'));
        $first->store('new', $data, 60);
        self::assertSame($data, $second->get('new'));
        self::assertNull($second->get('old'));
        self::assertTrue($second->isBlacklisted('old'));
        self::assertSame(['user_id' => 43], $second->get('other-user'));
        self::assertSame(['label' => 'sample'], $second->get('unowned'));
    }

    public function testDeviceRevocationAndRotationAreSharedAcrossWorkers(): void
    {
        $first = new RedisTokenStorage($this->state);
        $second = new RedisTokenStorage($this->other);
        $jwt = new JwtService(bin2hex(random_bytes(32)));
        $user = $this->createStub(AuthenticatableInterface::class);
        $user->method('getAuthIdentifier')->willReturn(42);
        $users = $this->createStub(UserProviderInterface::class);
        $users->method('findById')->willReturnMap([[42, $user]]);
        $issuer = new AuthService($users, new PasswordHasher(), $jwt, $first, manageTokenFamilies: true);
        $manager = new AuthService($users, new PasswordHasher(), $jwt, $second, manageTokenFamilies: true);
        $guard = new JwtGuard($jwt, $users, $first);
        $device = $issuer->issueTokenPair($user);
        $other = $issuer->issueTokenPair($user);
        self::assertNotNull($device->familyId);
        self::assertTrue($guard->validate(['token' => $device->accessToken]));
        self::assertCount(2, $manager->listTokenFamilies($user));
        $rotated = $manager->refresh($device->refreshToken);
        self::assertSame($device->familyId, $rotated->familyId);
        self::assertTrue($guard->validate(['token' => $rotated->accessToken]));
        self::assertTrue($manager->revokeTokenFamily($user, $device->familyId));
        self::assertFalse($guard->validate(['token' => $rotated->accessToken]));
        self::assertFalse($guard->validate(['token' => $device->accessToken]));
        self::assertTrue($guard->validate(['token' => $other->accessToken]));
        self::assertSame([$other->familyId], array_column($issuer->listTokenFamilies($user), 'id'));

        $this->expectException(TokenRevokedException::class);
        $issuer->refresh($rotated->refreshToken);
    }

    public function testRedisDeviceIndexEnforcesOwnerVersionExpiryAndSingleUseRotation(): void
    {
        $first = new RedisTokenStorage($this->state);
        $second = new RedisTokenStorage($this->other);
        $now = (int) $this->first->time()[0];
        $family = new TokenFamily('family', $now - 10, $now - 10, $now + 60, 'Device');
        $first->createFamily(42, 2, $family, 'initial');
        $first->createFamily(43, 2, $family, 'foreign');
        self::assertFalse($second->revokeFamily(42, 1, $family->id));
        self::assertFalse($second->revokeFamily(44, 2, $family->id));
        self::assertSame([], $second->listFamilies(42, 1));
        self::assertTrue($second->rotateFamily('42', 2, $family->id, 'initial', 'next', $now, $now + 120));
        $listed = $first->listFamilies(42, 2)[0];
        self::assertSame($family->refreshed($now, $now + 120)->toArray(), $listed->toArray());
        self::assertFalse($first->rotateFamily(42, 2, $family->id, 'initial', 'second-writer', $now, $now + 120));
        self::assertFalse($second->isFamilyActive(42, 2, $family->id));
        self::assertFalse($second->rotateFamily(42, 2, $family->id, 'next', 'cannot-resurrect', $now, $now + 120));
        self::assertTrue($first->isFamilyActive(43, 2, $family->id));
        $second->removeAllForUser(43);
        self::assertSame([], $first->listFamilies(43, 2));

        $first->createFamily(42, 2, new TokenFamily('expired', $now, $now, $now + 60), 'unused');
        // Expire the member without sleeping; both the index and metadata must be pruned.
        $index = $this->state->key('family-expiry', '42');
        $this->first->zAdd($index, $now, 'expired');
        self::assertFalse($second->isFamilyActive(42, 2, 'expired'));
        self::assertFalse($second->revokeFamily(42, 2, 'expired'));
        self::assertSame([], $second->listFamilies(42, 2));
        self::assertSame(0, $this->first->exists($index, $this->state->key('family-data', '42')));
    }

    public function testRedisCommandErrorCannotBeTreatedAsMissingState(): void
    {
        $this->first->lPush($this->state->key('token', 'bad-record'), 'unexpected type');

        $this->expectException(RuntimeException::class);
        (new RedisTokenStorage($this->other))->get('bad-record');
    }

    public function testUnavailableRedisCannotConsumeAChallenge(): void
    {
        // A fresh Redis object may connect lazily to localhost on some ext-redis versions.
        // Use an explicitly disconnected client with a private, non-existent socket path.
        $missingSocket = sys_get_temp_dir() . '/ml-auth-' . bin2hex(random_bytes(8)) . '.sock';
        $redis = new Redis(['host' => $missingSocket, 'port' => 0, 'connectTimeout' => 0.1]);
        $store = new RedisChallengeReplayStore(new RedisAuthState($redis, $this->prefix));

        $this->expectException(RuntimeException::class);
        $store->consume('challenge', time() + 30);
    }

    private function connect(int $port): Redis
    {
        $redis = new Redis();
        self::assertTrue($redis->connect(getenv('ML_AUTH_TEST_REDIS_HOST') ?: '127.0.0.1', $port, 2));
        self::assertTrue($redis->setOption(Redis::OPT_PREFIX, 'client:'));
        return $redis;
    }
}
