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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Review;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AgentRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProgressEvent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\FindingReviewRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\RecoverableFindingRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\RejectedFindingRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ProgressReporterInterface;

/**
 * Records a finding's reviewer coverage entry and emits its
 * `review.finding.reviewed` progress event, so every review outcome advances
 * the progress counter exactly once.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ReviewerCoverageRecorder
{
    public static function record(
        Vulnerability $vulnerability,
        string $status,
        CoverageRecorderInterface $coverageRecorder,
        ProgressReporterInterface $progressReporter,
    ): void {
        self::recordEntry($vulnerability, $status, $coverageRecorder);

        if ('rejected' === $status && $coverageRecorder instanceof RejectedFindingRecorderInterface) {
            $coverageRecorder->recordRejectedFinding($vulnerability);
        }

        $progressReporter->report(ProgressEvent::ReviewFindingReviewed->value, [
            'accepted' => 'validated' === $status,
            'status' => $status,
            'type' => $vulnerability->type()->value,
            'file' => $vulnerability->filePath(),
            'line' => $vulnerability->lineStart(),
        ]);
    }

    /**
     * @param list<Vulnerability> $vulnerabilities
     */
    public static function recordEach(array $vulnerabilities, string $status, CoverageRecorderInterface $coverageRecorder, ProgressReporterInterface $progressReporter): void
    {
        foreach ($vulnerabilities as $vulnerability) {
            self::record($vulnerability, $status, $coverageRecorder, $progressReporter);
        }
    }

    /**
     * Keeps a reviewed finding recoverable, when the recorder keeps findings.
     */
    public static function recordReviewedFinding(Vulnerability $vulnerability, CoverageRecorderInterface $coverageRecorder): void
    {
        if ($coverageRecorder instanceof RecoverableFindingRecorderInterface) {
            $coverageRecorder->recordReviewedFinding($vulnerability);
        }
    }

    private static function recordEntry(Vulnerability $vulnerability, string $status, CoverageRecorderInterface $coverageRecorder): void
    {
        if ($coverageRecorder instanceof FindingReviewRecorderInterface) {
            $coverageRecorder->recordFindingReview($vulnerability, $status);

            return;
        }

        $coverageRecorder->recordCoverage(AgentRole::Reviewer->value, $vulnerability->filePath(), $status);
    }
}
