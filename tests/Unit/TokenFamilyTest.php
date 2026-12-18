<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Unit;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Exception\TokenRevokedException;
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

final class TokenFamilyTest extends TestCase
{
    private JwtService $jwt;
    private AuthService $auth;
    private InMemoryTokenStorage $store;
    private UserProviderInterface $users;
    private AuthenticatableInterface $owner;
    private AuthenticatableInterface $other;
    private int $version = 0;

    protected function setUp(): void
    {
        $this->jwt = new JwtService(bin2hex(random_bytes(32)), accessTtl: 50, refreshTtl: 90, leeway: 20);
        $hasher = new PasswordHasher();
        $owner = $this->createStub(AuthenticatableInterface::class);
        $owner->method('getAuthIdentifier')->willReturn(1);
        $owner->method('getTokenVersion')->willReturnCallback(fn(): int => $this->version);
        $owner->method('getAuthPassword')->willReturn($hasher->hashWithoutPolicy('test-password'));
        $other = $this->createStub(AuthenticatableInterface::class);
        $other->method('getAuthIdentifier')->willReturn(2);
        $users = $this->createStub(UserProviderInterface::class);
        $users->method('findById')->willReturnMap([[1, $owner], [2, $other]]);
        $users->method('findByEmail')->willReturnMap([['owner@example.test', $owner]]);
        $this->owner = $owner;
        $this->other = $other;
        $this->users = $users;
        $this->store = new InMemoryTokenStorage();
        $this->auth = new AuthService($users, $hasher, $this->jwt, $this->store, manageTokenFamilies: true);
    }

    public function testListsOnlyOwnedDeviceMetadataAndRevokesAccessAndRefreshAcrossRotation(): void
    {
        $first = $this->auth->login('owner@example.test', 'test-password', '192.0.2.1', str_repeat('a', 513))->tokens;
        self::assertNotNull($first);
        $second = $this->auth->issueTokenPair($this->owner);
        $foreign = $this->auth->issueTokenPair($this->other);
        self::assertNotNull($first->familyId);
        self::assertNotNull($foreign->familyId);
        self::assertNotSame($first->familyId, $second->familyId);
        self::assertFalse($this->auth->revokeTokenFamily($this->owner, $foreign->familyId));
        self::assertFalse($this->auth->revokeTokenFamily($this->other, $first->familyId));
        self::assertFalse($this->auth->revokeTokenFamily($this->owner, 'unknown'));

        $rotated = $this->auth->refresh($first->refreshToken);
        self::assertSame($first->familyId, $rotated->familyId);
        self::assertSame($first->familyId, $this->jwt->decodeAs($rotated->accessToken, JwtService::TYPE_ACCESS)['device_family']);
        $families = array_column($this->auth->listTokenFamilies($this->owner), null, 'id');
        self::assertCount(2, $families);
        $metadata = $families[$first->familyId]->toArray();
        self::assertSame(['id', 'created_at', 'last_refreshed_at', 'expires_at', 'user_agent'], array_keys($metadata));
        self::assertSame(str_repeat('a', 512), $metadata['user_agent']);
        self::assertSame($rotated->refreshExpiresAt + 20, $metadata['expires_at']);
        self::assertSame([$foreign->familyId], array_column($this->auth->listTokenFamilies($this->other), 'id'));

        $guard = new JwtGuard($this->jwt, $this->users, $this->store);
        foreach ([$first->accessToken, $rotated->accessToken] as $token) {
            self::assertSame($this->owner, $guard->authenticate($this->bearer($token)));
            self::assertTrue($guard->validate(['token' => $token]));
        }
        self::assertTrue($this->auth->revokeTokenFamily($this->owner, $first->familyId));
        self::assertFalse($this->auth->revokeTokenFamily($this->owner, $first->familyId));
        self::assertSame([$second->familyId], array_column($this->auth->listTokenFamilies($this->owner), 'id'));
        foreach ([$first->accessToken, $rotated->accessToken] as $token) {
            self::assertNull($guard->authenticate($this->bearer($token)));
            self::assertFalse($guard->validate(['token' => $token]));
            self::assertNull($this->auth->getUserFromToken($token));
        }
        $this->assertRefreshRejected($first->refreshToken);
        $this->assertRefreshRejected($rotated->refreshToken);
        self::assertSame($this->owner, $guard->authenticate($this->bearer($second->accessToken)));
        self::assertSame($this->other, $guard->authenticate($this->bearer($foreign->accessToken)));
        self::assertSame($second->familyId, $this->auth->refresh($second->refreshToken)->familyId);
    }

    public function testManagedRefreshReuseOnlyRevokesItsOwnFamily(): void
    {
        $first = $this->auth->issueTokenPair($this->owner);
        $second = $this->auth->issueTokenPair($this->owner);
        $rotated = $this->auth->refresh($first->refreshToken);
        $this->assertRefreshRejected($first->refreshToken);
        $this->assertRefreshRejected($rotated->refreshToken);
        self::assertNull($this->auth->getUserFromToken($rotated->accessToken));
        self::assertSame($this->owner, $this->auth->getUserFromToken($second->accessToken));
        self::assertSame([$second->familyId], array_column($this->auth->listTokenFamilies($this->owner), 'id'));
    }

    public function testManagedCredentialsRequireSharedStateAndHonorLogoutAndVersionChanges(): void
    {
        $first = $this->auth->issueTokenPair($this->owner);
        $second = $this->auth->issueTokenPair($this->owner);
        $guardWithoutStorage = new JwtGuard($this->jwt, $this->users);
        self::assertNull($guardWithoutStorage->authenticate($this->bearer($first->accessToken)));
        self::assertFalse($guardWithoutStorage->validate(['token' => $first->accessToken]));
        $this->auth->logout($first->accessToken);
        $this->assertRefreshRejected($first->refreshToken);
        self::assertSame([$second->familyId], array_column($this->auth->listTokenFamilies($this->owner), 'id'));
        $this->version++;
        self::assertSame([], $this->auth->listTokenFamilies($this->owner));
        self::assertNull($this->auth->getUserFromToken($second->accessToken));
        $this->assertRefreshRejected($second->refreshToken);

        $legacy = $this->jwt->issueAccessToken(['sub' => 1, 'ver' => $this->version]);
        self::assertSame($this->owner, $guardWithoutStorage->authenticate($this->bearer($legacy)));
        self::assertSame($this->owner, $this->auth->getUserFromToken($legacy));
    }

    public function testOptInRequiresCapableStorage(): void
    {
        $this->expectException(\LogicException::class);
        new AuthService($this->users, new PasswordHasher(), $this->jwt, $this->createStub(TokenStorageInterface::class),
            manageTokenFamilies: true);
    }

    private function assertRefreshRejected(string $token): void
    {
        try {
            $this->auth->refresh($token);
            self::fail('Inactive family must not refresh.');
        } catch (TokenRevokedException) {
            self::assertTrue(true);
        }
    }

    private function bearer(string $token): ServerRequestInterface
    {
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getHeaderLine')->willReturnMap([['Authorization', 'Bearer ' . $token]]);
        return $request;
    }
}
