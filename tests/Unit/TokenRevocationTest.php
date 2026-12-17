<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Unit;

use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use PHPUnit\Framework\TestCase;

final class TokenRevocationTest extends TestCase
{
    public function testLogoutKeepsRevocationThroughJwtLeewayAndSurfacesWriteFailure(): void
    {
        $jwt = new JwtService('test-secret-key-at-least-32-chars!!', accessTtl: 60, leeway: 30);
        $token = $jwt->issueAccessToken(['sub' => 1]);
        $failure = new \RuntimeException('Auth storage unavailable');
        $storage = $this->createMock(TokenStorageInterface::class);
        $storage->expects(self::once())->method('blacklist')->with(
            $jwt->getTokenId($token),
            self::callback(static fn(int $ttl): bool => $ttl > 60 && $ttl <= 90),
        )->willThrowException($failure);
        $auth = new AuthService(
            $this->createStub(UserProviderInterface::class),
            new PasswordHasher(),
            $jwt,
            $storage,
        );

        $this->expectExceptionObject($failure);
        $auth->logout($token);
    }
}
