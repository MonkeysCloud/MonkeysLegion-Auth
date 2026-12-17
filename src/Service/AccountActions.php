<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Service;

use PDO;

/** One-time opaque credentials for starter-kit email verification and password reset. */
final readonly class AccountActions
{
    public function __construct(private PDO $db)
    {
        if ($db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \InvalidArgumentException('Account actions require PDO exception mode.');
        }
    }

    public function issue(AccountAction $action, string $subject, int $ttlSeconds = 1800): string
    {
        if ($subject === '' || strlen($subject) > 255 || $ttlSeconds < 1 || $ttlSeconds > 86400) {
            throw new \InvalidArgumentException('Invalid account action scope or lifetime.');
        }

        $token = bin2hex(random_bytes(32));
        $stmt = $this->db->prepare(
            'INSERT INTO auth_account_actions (digest, purpose, subject, expires_at) VALUES (?, ?, ?, ?)',
        );
        $stmt->execute([hash('sha256', $token), $action->value, $subject, time() + $ttlSeconds]);
        return $token;
    }

    /**
     * Consume the credential and apply its database effect in one transaction.
     * The callback must use this PDO connection and must not commit, roll back, or perform external effects.
     *
     * @param callable(PDO, string): void $apply
     */
    public function consume(AccountAction $action, #[\SensitiveParameter] string $token, callable $apply): bool
    {
        if (preg_match('/\A[a-f0-9]{64}\z/', $token) !== 1) {
            return false;
        }
        if ($this->db->inTransaction() || $this->db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Account actions require exception mode and their own transaction.');
        }

        $this->db->beginTransaction();
        try {
            $digest = hash('sha256', $token);
            $now = time();
            $lookup = $this->db->prepare(
                'SELECT subject FROM auth_account_actions WHERE digest = ? AND purpose = ? AND expires_at > ?',
            );
            $lookup->execute([$digest, $action->value, $now]);
            $subject = $lookup->fetchColumn();
            $lookup->closeCursor();
            if ($subject === false) {
                $this->db->rollBack();
                return false;
            }

            $claim = $this->db->prepare(
                'DELETE FROM auth_account_actions WHERE digest = ? AND purpose = ? AND expires_at > ?',
            );
            $claim->execute([$digest, $action->value, time()]);
            if ($claim->rowCount() !== 1) {
                $this->db->rollBack();
                return false;
            }
            $apply($this->db, (string) $subject);
            if (!$this->db->commit()) {
                throw new \RuntimeException('Could not commit the account action.');
            }
            return true;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $error;
        }
    }

    public function pruneExpired(): int
    {
        $stmt = $this->db->prepare('DELETE FROM auth_account_actions WHERE expires_at <= ?');
        $stmt->execute([time()]);
        return $stmt->rowCount();
    }
}
