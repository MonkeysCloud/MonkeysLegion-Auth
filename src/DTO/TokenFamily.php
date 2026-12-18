<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\DTO;

/** Public device-session metadata, not a credential. Times are Unix seconds. */
final readonly class TokenFamily
{
    public function __construct(
        public string $id,
        public int $createdAt,
        public int $lastRefreshedAt,
        public int $expiresAt,
        public ?string $userAgent = null,
    ) {}

    /** @return array{id: string, created_at: int, last_refreshed_at: int, expires_at: int, user_agent: ?string} */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'created_at' => $this->createdAt,
            'last_refreshed_at' => $this->lastRefreshedAt,
            'expires_at' => $this->expiresAt,
            'user_agent' => $this->userAgent,
        ];
    }

    public function refreshed(int $at, int $expiresAt): self
    {
        return new self($this->id, $this->createdAt, max($at, $this->lastRefreshedAt), max($expiresAt, $this->expiresAt), $this->userAgent);
    }
}
