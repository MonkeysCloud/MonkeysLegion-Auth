<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Unit;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\TimeStepTwoFactorProviderInterface;
use MonkeysLegion\Auth\Contract\TwoFactorAuthenticatable;
use MonkeysLegion\Auth\Contract\TwoFactorProviderInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Exception\AccountLockedException;
use MonkeysLegion\Auth\Exception\InvalidCredentialsException;
use MonkeysLegion\Auth\Exception\RateLimitExceededException;
use MonkeysLegion\Auth\Exception\TokenInvalidException;
use MonkeysLegion\Auth\Exception\TokenRevokedException;
use MonkeysLegion\Auth\Exception\TwoFactorInvalidException;
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\RateLimit\InMemoryRateLimiter;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use MonkeysLegion\Auth\Storage\InMemoryUserProvider;
use MonkeysLegion\Auth\Tests\Fixtures\FakeUser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuthenticatedStateTest extends TestCase
{
    private JwtService $jwt;
    private PasswordHasher $hasher;

    protected function setUp(): void
    {
        $this->jwt = new JwtService('test-secret-key-at-least-32-chars!!');
        $this->hasher = new PasswordHasher(PASSWORD_BCRYPT, bcryptCost: 4);
    }

    public function testMatchingDummyPasswordNeverAuthenticatesUnknownUser(): void
    {
        $password = 'discarded dummy password';
        $dummyHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]);
        $hasher = new PasswordHasher(PASSWORD_BCRYPT, bcryptCost: 4, dummyHash: $dummyHash);
        self::assertTrue($hasher->verifyLoginPassword($password, $dummyHash));
        self::assertFalse($hasher->verifyLoginPassword($password, null));

        $service = new AuthService(new InMemoryUserProvider(), $hasher, $this->jwt);
        $this->expectException(InvalidCredentialsException::class);
        $service->login('missing@example.test', $password);
    }

    public function testAccountIpLimitSurvivesServiceRecreationAndDoesNotLockOtherIps(): void
    {
        $limiter = new InMemoryRateLimiter();
        $users = new InMemoryUserProvider();
        $users->addUser(new FakeUser(1, 'user@example.test', $this->hasher->hashWithoutPolicy('correct')));
        $service = fn() => new AuthService($users, $this->hasher, $this->jwt, rateLimiter: $limiter);
        for ($i = 0; $i < 5; $i++) {
            try {
                $service()->login('User@example.test', 'incorrect', '2001:db8::1');
                self::fail('Invalid credentials must not authenticate.');
            } catch (InvalidCredentialsException) {
            }
        }
        self::assertTrue($service()->login('user@example.test', 'correct', '2001:db8::2')->success);
        $this->expectException(AccountLockedException::class);
        $service()->login('user@example.test', 'correct', '2001:0db8:0:0:0:0:0:1');
    }

    public function testIpLimitAppliesAcrossDistinctAccounts(): void
    {
        $limiter = new InMemoryRateLimiter();
        $service = new AuthService(new InMemoryUserProvider(), $this->hasher, $this->jwt, rateLimiter: $limiter);
        for ($i = 0; $i < 30; $i++) {
            try {
                $service->login("user{$i}@example.test", 'incorrect', '192.0.2.1');
                self::fail('Invalid credentials must not authenticate.');
            } catch (InvalidCredentialsException) {
            }
        }
        $this->expectException(RateLimitExceededException::class);
        $service->login('other@example.test', 'incorrect', '192.0.2.1');
    }

    public function testSecondFactorBudgetSurvivesNewChallengesAndIsCheckedBeforeVerification(): void
    {
        $limiter = new InMemoryRateLimiter();
        $store = new InMemoryTokenStorage();
        $factor = $this->createMock(TwoFactorProviderInterface::class);
        $factor->expects(self::exactly(5))->method('verify')->willReturn(false);
        $users = $this->twoFactorUsers();
        $service = fn() => new AuthService($users, $this->hasher, $this->jwt,
            rateLimiter: $limiter, twoFactor: $factor, challengeReplayStore: $store);

        for ($i = 0; $i < 5; $i++) {
            try {
                $service()->verify2FA($this->challenge(), 'wrong', '192.0.2.1');
                self::fail('Invalid second factor must not authenticate.');
            } catch (TwoFactorInvalidException) {
            }
        }
        $login = $service()->login('user@example.test', 'correct', '192.0.2.2');
        self::assertTrue($login->requires2FA);
        self::assertNull($login->tokens);
        self::assertNotNull($login->challengeToken);
        $this->expectException(RateLimitExceededException::class);
        $service()->verify2FA($login->challengeToken, 'wrong', '192.0.2.2');
    }

    public function testTwoFactorFailsClosedWithoutAnAttemptLimiter(): void
    {
        $factor = $this->createMock(TwoFactorProviderInterface::class);
        $factor->expects(self::never())->method('verify');
        $service = new AuthService($this->twoFactorUsers(), $this->hasher, $this->jwt,
            twoFactor: $factor, challengeReplayStore: new InMemoryTokenStorage());

        $this->expectException(\LogicException::class);
        $service->verify2FA($this->challenge(), '123456');
    }

    public function testTotpFailsClosedWithoutAnAtomicStepStore(): void
    {
        $factor = $this->createMock(TimeStepTwoFactorProviderInterface::class);
        $factor->expects(self::never())->method('matchingStep');
        $store = $this->createMock(\MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface::class);
        $store->expects(self::never())->method('consume');
        $service = new AuthService($this->twoFactorUsers(), $this->hasher, $this->jwt,
            rateLimiter: new InMemoryRateLimiter(), twoFactor: $factor, challengeReplayStore: $store);

        $this->expectException(\LogicException::class);
        $service->verify2FA($this->challenge(), '123456');
    }

    public function testTotpAcceptsOnlyIncreasingStepsAcrossChallenges(): void
    {
        $factor = $this->createStub(TimeStepTwoFactorProviderInterface::class);
        $factor->method('matchingStep')->willReturnOnConsecutiveCalls(100, 100, 99, 101);
        $service = new AuthService($this->twoFactorUsers(), $this->hasher, $this->jwt,
            rateLimiter: new InMemoryRateLimiter(), twoFactor: $factor, challengeReplayStore: new InMemoryTokenStorage());

        self::assertTrue($service->verify2FA($this->challenge(), 'first')->success);
        foreach (['same', 'older'] as $code) {
            try {
                $service->verify2FA($this->challenge(), $code);
                self::fail('A non-increasing TOTP step must not authenticate.');
            } catch (TwoFactorInvalidException) {
            }
        }
        self::assertTrue($service->verify2FA($this->challenge(), 'newer')->success);
    }

    public static function wrongTokenTypes(): iterable
    {
        foreach (['access', 'refresh', '2fa_challenge', 'custom'] as $actual) {
            foreach (['access', 'refresh', '2fa_challenge'] as $expected) {
                if ($actual !== $expected) {
                    yield "$actual rejected as $expected" => [$actual, $expected];
                }
            }
        }
    }

    #[DataProvider('wrongTokenTypes')]
    public function testCredentialConsumersOnlyAcceptTheirTokenType(string $actual, string $expected): void
    {
        $claims = ['sub' => 1, 'ver' => 0];
        $token = match ($actual) {
            'access' => $this->jwt->issueAccessToken($claims),
            'refresh' => $this->jwt->issueRefreshToken($claims),
            '2fa_challenge' => $this->challenge(),
            'custom' => $this->jwt->issue($claims, 60),
        };
        $users = $this->createMock(UserProviderInterface::class);
        $users->expects(self::never())->method('findById');
        $auth = new AuthService($users, $this->hasher, $this->jwt);
        if ($expected === 'access') {
            self::assertFalse((new JwtGuard($this->jwt, $users))->validate(['token' => $token]));
        }
        $this->expectException(TokenInvalidException::class);
        match ($expected) {
            'access' => $auth->validateAccessToken($token),
            'refresh' => $auth->refresh($token),
            '2fa_challenge' => $auth->verify2FA($token, '123456'),
        };
    }

    public function testDetectedRefreshReuseInvalidatesTheRotatedCredential(): void
    {
        $version = 0;
        $user = $this->createStub(AuthenticatableInterface::class);
        $user->method('getAuthIdentifier')->willReturn(1);
        $user->method('getTokenVersion')->willReturnCallback(static function () use (&$version): int {
            return $version;
        });
        $users = $this->createMock(UserProviderInterface::class);
        $users->method('findById')->with(1)->willReturn($user);
        $users->expects(self::once())->method('incrementTokenVersion')->with(1)
            ->willReturnCallback(static function () use (&$version): void { $version++; });
        $auth = new AuthService($users, $this->hasher, $this->jwt, new InMemoryTokenStorage());
        $original = $auth->issueTokenPair($user, 'family');
        $rotated = $auth->refresh($original->refreshToken);
        self::assertNotSame($original->refreshToken, $rotated->refreshToken);
        self::assertSame('family', $rotated->familyId);
        try {
            $auth->refresh($original->refreshToken);
            self::fail('An already rotated refresh token must be rejected.');
        } catch (TokenRevokedException) {
            self::assertSame(1, $version);
        }
        $this->expectException(TokenRevokedException::class);
        $auth->refresh($rotated->refreshToken);
    }

    private function challenge(): string
    {
        return $this->jwt->issueChallengeToken(['sub' => 1, 'ver' => 0], 60);
    }

    private function twoFactorUsers(): UserProviderInterface
    {
        $user = $this->createStubForIntersectionOfInterfaces([
            AuthenticatableInterface::class, TwoFactorAuthenticatable::class,
        ]);
        $user->method('getAuthIdentifier')->willReturn(1);
        $user->method('getTokenVersion')->willReturn(0);
        $user->method('getAuthPassword')->willReturn($this->hasher->hashWithoutPolicy('correct'));
        $user->method('hasTwoFactorEnabled')->willReturn(true);
        $user->method('getTwoFactorSecret')->willReturn('test-secret');
        $user->method('getRecoveryCodes')->willReturn([]);
        $users = $this->createStub(UserProviderInterface::class);
        $users->method('findByEmail')->willReturn($user);
        $users->method('findById')->willReturn($user);
        return $users;
    }
}
