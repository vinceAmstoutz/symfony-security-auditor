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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Progress;

use Override;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProgressEvent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ProgressReporterInterface;

/**
 * Leaves out the events that say what a finding is and where, for an output
 * others can read. The counts of findings still go through.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class FindingDetailsHidingProgressReporter implements ProgressReporterInterface
{
    private const array DETAILED_EVENTS = [
        ProgressEvent::AttackerFindingRecorded,
        ProgressEvent::BaselineFindingSkipped,
        ProgressEvent::ReviewFindingReviewed,
    ];

    public function __construct(private ProgressReporterInterface $progressReporter) {}

    #[Override]
    public function report(string $event, array $context = []): void
    {
        if (\in_array(ProgressEvent::tryFrom($event), self::DETAILED_EVENTS, true)) {
            return;
        }

        $this->progressReporter->report($event, $context);
    }
}
