<?php
declare(strict_types=1);

namespace Tests\Unit\Security;

use MonkeysLegion\Auth\Security\PwnedPasswordChecker;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;

final class PwnedPasswordCheckerTest extends TestCase
{
    private const string PASSWORD_RANGE = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:50\r\n";

    #[Test]
    public function disabled_checker_always_returns_false(): void
    {
        $checker = new PwnedPasswordChecker(enabled: false, rangeFetcher: static fn () => self::fail('Unexpected lookup'));

        self::assertFalse($checker->isPwned('password123'));
        self::assertFalse($checker->isEnabled());
    }

    #[Test]
    public function is_enabled_returns_true_by_default(): void
    {
        self::assertTrue((new PwnedPasswordChecker())->isEnabled());
    }

    #[Test]
    public function mock_api_response_detects_pwned_password(): void
    {
        $checker = new PwnedPasswordChecker(rangeFetcher: static function (string $prefix): string {
            self::assertSame('5BAA6', $prefix);
            return self::PASSWORD_RANGE;
        });

        self::assertTrue($checker->isPwned('password'));
    }

    #[Test]
    public function mock_api_response_does_not_flag_safe_password(): void
    {
        $checker = new PwnedPasswordChecker(rangeFetcher: static fn () => self::PASSWORD_RANGE);

        self::assertFalse($checker->isPwned('unmatched-test-password'));
    }

    #[Test]
    public function api_failure_returns_false_fail_open(): void
    {
        $checker = new PwnedPasswordChecker(rangeFetcher: static fn () => null);

        self::assertFalse($checker->isPwned('password'));
    }

    #[Test]
    public function threshold_filters_low_count_breaches(): void
    {
        $checker = new PwnedPasswordChecker(threshold: 100, rangeFetcher: static fn () => self::PASSWORD_RANGE);

        self::assertFalse($checker->isPwned('password'));
    }

    #[Test]
    public function cache_prevents_repeated_api_calls(): void
    {
        $stored = null;
        $cache = $this->createMock(CacheInterface::class);
        $cache->expects(self::exactly(2))->method('get')->with('pwned:5BAA6', null)
            ->willReturnCallback(static function () use (&$stored): ?string { return $stored; });
        $cache->expects(self::once())->method('set')->with('pwned:5BAA6', self::PASSWORD_RANGE, 86400)
            ->willReturnCallback(static function (string $key, string $value) use (&$stored): bool {
                $stored = $value;
                return true;
            });
        $calls = 0;
        $checker = new PwnedPasswordChecker(cache: $cache, rangeFetcher: static function () use (&$calls): string {
            $calls++;
            return self::PASSWORD_RANGE;
        });

        self::assertTrue($checker->isPwned('password'));
        self::assertTrue($checker->isPwned('password'));
        self::assertSame(1, $calls);
    }
}
