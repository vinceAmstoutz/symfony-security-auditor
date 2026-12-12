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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing;

/**
 * Keeps the newer-model announcements between runs.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
interface NewerModelAnnouncementStoreInterface
{
    public function read(): ?NewerModelAnnouncementState;

    /**
     * Returns false when the state could not be kept.
     */
    public function write(NewerModelAnnouncementState $newerModelAnnouncementState): bool;
}
