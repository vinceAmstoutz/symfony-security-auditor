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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunk;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AgentRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFile;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\FailureReasonRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\InconclusiveAnalysisRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\RecoverableFindingRecorderInterface;

/**
 * Records attacker coverage for every file in a chunk under a single status.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ChunkCoverageRecorder
{
    /**
     * @param list<ProjectFile> $chunk
     */
    public static function record(array $chunk, string $status, CoverageRecorderInterface $coverageRecorder): void
    {
        foreach ($chunk as $file) {
            $coverageRecorder->recordCoverage(AgentRole::Attacker->value, $file->relativePath(), $status);
        }
    }

    /**
     * Records every file in a chunk as errored, with the reason when the
     * recorder keeps one.
     *
     * @param list<ProjectFile> $chunk
     */
    public static function recordErrored(array $chunk, string $reason, CoverageRecorderInterface $coverageRecorder): void
    {
        self::record($chunk, 'errored', $coverageRecorder);

        if (!$coverageRecorder instanceof FailureReasonRecorderInterface) {
            return;
        }

        foreach ($chunk as $file) {
            $coverageRecorder->recordFailureReason(AgentRole::Attacker->value, $file->relativePath(), $reason);
        }
    }

    /**
     * Records every file in a chunk as analyzed and, when the recorder keeps
     * them, as inconclusive, so the answer is neither cached nor read as a
     * verdict.
     *
     * @param list<ProjectFile> $chunk
     */
    public static function recordInconclusive(array $chunk, CoverageRecorderInterface $coverageRecorder): void
    {
        self::record($chunk, 'analyzed', $coverageRecorder);

        if (!$coverageRecorder instanceof InconclusiveAnalysisRecorderInterface) {
            return;
        }

        foreach ($chunk as $file) {
            $coverageRecorder->recordInconclusiveAnalysis(AgentRole::Attacker->value, $file->relativePath());
        }
    }

    /**
     * Keeps the findings of a chunk recoverable, when the recorder keeps
     * findings.
     *
     * @param list<Vulnerability> $vulnerabilities
     */
    public static function recordFoundVulnerabilities(array $vulnerabilities, CoverageRecorderInterface $coverageRecorder): void
    {
        if (!$coverageRecorder instanceof RecoverableFindingRecorderInterface) {
            return;
        }

        foreach ($vulnerabilities as $vulnerability) {
            $coverageRecorder->recordFoundVulnerability($vulnerability);
        }
    }
}
