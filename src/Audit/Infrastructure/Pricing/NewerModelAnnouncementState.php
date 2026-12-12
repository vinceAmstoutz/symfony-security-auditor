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

use DateTimeImmutable;

/**
 * When newer models were last looked up and the ones already announced.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class NewerModelAnnouncementState
{
    /**
     * @param list<string> $announcedModels
     */
    public function __construct(
        public DateTimeImmutable $checkedAt,
        public array $announcedModels,
    ) {}
}
