<?php

/*
 * This file is part of the vinceamstoutz/symfony-security-auditor package.
 *
 * (c) Vincent Amstoutz <vincent.amstoutz.dev@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model;

/** @internal not part of the BC promise, see docs/versioning.md */
final readonly class PhpVersion
{
    private function __construct(
        private int $major,
        private int $minor,
        private int $patch,
    ) {}

    public static function of(int $major, int $minor = 0, int $patch = 0): self
    {
        return new self($major, $minor, $patch);
    }

    /**
     * Reads `8`, `8.1` or `8.1.27`, the missing parts being `0`. Returns null
     * for anything else.
     */
    public static function fromString(string $version): ?self
    {
        if (1 !== preg_match('/^\d+(?:\.\d+){0,2}$/D', $version)) {
            return null;
        }

        [$major, $minor, $patch] = [...array_map(intval(...), explode('.', $version)), 0, 0];

        return new self($major, $minor, $patch);
    }

    public function branch(): string
    {
        return \sprintf('%d.%d', $this->major, $this->minor);
    }

    public function nextMinor(): self
    {
        return new self($this->major, $this->minor + 1, 0);
    }

    public function nextMajor(): self
    {
        return new self($this->major + 1, 0, 0);
    }

    /**
     * @return int<-1, 1>
     */
    public function compare(self $other): int
    {
        return [$this->major, $this->minor, $this->patch] <=> [$other->major, $other->minor, $other->patch];
    }
}
