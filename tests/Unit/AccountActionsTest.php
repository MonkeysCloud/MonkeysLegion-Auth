<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Unit;

use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Auth\Service\AccountActions;
use PDO;
use PHPUnit\Framework\TestCase;

final class AccountActionsTest extends TestCase
{
    private PDO $db;
    private AccountActions $actions;

    protected function setUp(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('PDO SQLite required.');
        }
        $this->db = new PDO('sqlite::memory:');
        $this->db->exec((string) file_get_contents(dirname(__DIR__, 2) . '/migrations/account-actions.sql'));
        $this->db->exec('CREATE TABLE changes (subject VARCHAR(255))');
        $this->actions = new AccountActions($this->db);
    }

    public function testTokenIsStoredAsDigestAndConsumedOnlyForItsPurpose(): void
    {
        $token = $this->actions->issue(AccountAction::VerifyEmail, 'account-123');
        self::assertSame(hash('sha256', $token), $this->db->query('SELECT digest FROM auth_account_actions')->fetchColumn());
        $apply = static function (PDO $db, string $id): void {
            $db->prepare('INSERT INTO changes VALUES (?)')->execute([$id]);
        };
        self::assertFalse($this->actions->consume(AccountAction::ResetPassword, $token, $apply));
        self::assertTrue($this->actions->consume(AccountAction::VerifyEmail, $token, $apply));
        self::assertFalse($this->actions->consume(AccountAction::VerifyEmail, $token, $apply));
        self::assertSame(['account-123'], $this->db->query('SELECT subject FROM changes')->fetchAll(PDO::FETCH_COLUMN));
    }

    public function testFailedEffectRollsBackBothTheEffectAndTokenConsumption(): void
    {
        $token = $this->actions->issue(AccountAction::ResetPassword, 'account-123');
        try {
            $this->actions->consume(AccountAction::ResetPassword, $token, static function (PDO $db, string $id): void {
                $db->prepare('INSERT INTO changes VALUES (?)')->execute([$id]);
                throw new \RuntimeException('fixture failure');
            });
            self::fail('Expected effect failure.');
        } catch (\RuntimeException $error) {
            self::assertSame('fixture failure', $error->getMessage());
        }
        self::assertSame(0, (int) $this->db->query('SELECT COUNT(*) FROM changes')->fetchColumn());
        self::assertTrue($this->actions->consume(AccountAction::ResetPassword, $token, static function (): void {}));
    }

    public function testExpiredTokensCannotBeConsumedAndArePruned(): void
    {
        $token = $this->actions->issue(AccountAction::ResetPassword, 'account-123');
        $this->db->exec('UPDATE auth_account_actions SET expires_at = 1');
        self::assertFalse($this->actions->consume(AccountAction::ResetPassword, $token, static fn (): never => self::fail()));
        self::assertSame(1, $this->actions->pruneExpired());
    }
}
