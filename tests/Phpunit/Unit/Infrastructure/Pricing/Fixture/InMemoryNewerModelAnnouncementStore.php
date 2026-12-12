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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Pricing\Fixture;

use Override;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelAnnouncementState;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelAnnouncementStoreInterface;

final class InMemoryNewerModelAnnouncementStore implements NewerModelAnnouncementStoreInterface
{
    public function __construct(
        public ?NewerModelAnnouncementState $newerModelAnnouncementState = null,
    ) {}

    #[Override]
    public function read(): ?NewerModelAnnouncementState
    {
        return $this->newerModelAnnouncementState;
    }

    #[Override]
    public function write(NewerModelAnnouncementState $newerModelAnnouncementState): bool
    {
        $this->newerModelAnnouncementState = $newerModelAnnouncementState;

        return true;
    }
}
