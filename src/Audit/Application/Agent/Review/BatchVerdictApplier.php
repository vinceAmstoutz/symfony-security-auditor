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

use Psr\Log\LoggerInterface;
use Throwable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullTriageMemoryRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ProgressReporterInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\TriageMemoryRecorderInterface;

/**
 * Applies a batch review outcome to its findings and their coverage entries,
 * matching verdicts by id. A finding with no verdict is recorded as errored,
 * never as rejected.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class BatchVerdictApplier
{
    public function __construct(
        private VerdictApplier $verdictApplier,
        private ReviewerVerdictCache $reviewerVerdictCache,
        private LoggerInterface $logger,
        private ProgressReporterInterface $progressReporter,
        private TriageMemoryRecorderInterface $triageMemoryRecorder = new NullTriageMemoryRecorder(),
    ) {}

    /**
     * Caches the verdict of each finding whose id is in `$codeContexts`. A
     * rejection given at the tool-call limit is left out of triage memory.
     *
     * @param list<Vulnerability>      $batch
     * @param array<int|string, mixed> $rawData
     * @param array<string, string>    $codeContexts
     *
     * @return list<Vulnerability>
     */
    public function applyBatchReview(array $batch, array $rawData, CoverageRecorderInterface $coverageRecorder, array $codeContexts = [], bool $atToolCap = false): array
    {
        $reviewsById = $this->indexReviewsById($rawData);

        $reviewed = [];
        foreach ($batch as $vulnerability) {
            $reviewed[] = $this->reviewVulnerability(
                $vulnerability,
                $reviewsById[$vulnerability->id()] ?? null,
                $coverageRecorder,
                $codeContexts,
                $atToolCap,
            );
        }

        return $reviewed;
    }

    /**
     * Returns the ids of the findings `$rawData` holds a verdict for.
     *
     * @param array<int|string, mixed> $rawData
     *
     * @return list<string>
     */
    public function reachedIds(array $rawData): array
    {
        return array_keys($this->indexReviewsById($rawData));
    }

    /**
     * @param array<int|string, mixed> $rawData
     *
     * @return array<string, array<string, mixed>>
     */
    private function indexReviewsById(array $rawData): array
    {
        $reviewsById = [];
        foreach ($this->asReviewList($rawData) as $entry) {
            if (!\is_array($entry)) {
                continue;
            }

            $entryId = $entry['id'] ?? null;
            if (\is_string($entryId)) {
                $reviewsById[$entryId] = $this->withStringKeys($entry);
            }
        }

        return $reviewsById;
    }

    /**
     * Reads a bare review object, which a batch of one may come back as, as a
     * one-entry list.
     *
     * @param array<int|string, mixed> $rawData
     *
     * @return list<mixed>
     */
    private function asReviewList(array $rawData): array
    {
        return [] !== $rawData && !array_is_list($rawData) ? [$rawData] : $rawData;
    }

    /**
     * @param array<int|string, mixed> $entry
     *
     * @return array<string, mixed>
     */
    private function withStringKeys(array $entry): array
    {
        $stringKeyed = [];
        foreach ($entry as $key => $value) {
            $stringKeyed[(string) $key] = $value;
        }

        return $stringKeyed;
    }

    /**
     * @param array<string, mixed>|null $review
     * @param array<string, string>     $codeContexts
     */
    private function reviewVulnerability(Vulnerability $vulnerability, ?array $review, CoverageRecorderInterface $coverageRecorder, array $codeContexts, bool $atToolCap): Vulnerability
    {
        if (null === $review || !$this->verdictApplier->hasVerdict($review)) {
            return $this->recordUnjudged($vulnerability, $coverageRecorder);
        }

        if (\array_key_exists($vulnerability->id(), $codeContexts)) {
            $this->reviewerVerdictCache->store($vulnerability, $codeContexts[$vulnerability->id()], $review);
        }

        $applied = $this->verdictApplier->apply($vulnerability, $review);
        ReviewerCoverageRecorder::record(
            $applied,
            $applied->isReviewerValidated() ? 'validated' : 'rejected',
            $coverageRecorder,
            $this->progressReporter,
        );
        ReviewerCoverageRecorder::recordReviewedFinding($applied, $coverageRecorder);

        if (!$atToolCap) {
            RejectionTriageRecorder::record($this->verdictApplier, $this->triageMemoryRecorder, $applied, $review);
        }

        return $applied;
    }

    private function recordUnjudged(Vulnerability $vulnerability, CoverageRecorderInterface $coverageRecorder): Vulnerability
    {
        $this->logger->warning('Reviewer batch answer held no verdict for the finding; it is recorded as errored and left out of the cache', [
            'vulnerability_id' => $vulnerability->id(),
        ]);

        return $this->recordErrored($vulnerability, $coverageRecorder);
    }

    private function recordErrored(Vulnerability $vulnerability, CoverageRecorderInterface $coverageRecorder): Vulnerability
    {
        $errored = $vulnerability->withReviewerValidation(false);
        ReviewerCoverageRecorder::record($vulnerability, 'errored', $coverageRecorder, $this->progressReporter);
        ReviewerCoverageRecorder::recordReviewedFinding($errored, $coverageRecorder);

        return $errored;
    }

    /**
     * Records the whole batch as errored, never as rejected, when an answer
     * that ended normally holds nothing.
     *
     * @param list<Vulnerability> $batch
     *
     * @return list<Vulnerability>
     */
    public function recordEmptyAnswer(array $batch, CoverageRecorderInterface $coverageRecorder): array
    {
        $this->logger->warning('Reviewer batch answer was empty; its findings are recorded as errored and left out of the cache', [
            'batch_size' => \count($batch),
        ]);

        return $this->markBatchErrored($batch, $coverageRecorder);
    }

    /**
     * @param list<Vulnerability> $batch
     *
     * @return list<Vulnerability>
     */
    public function markBatchErrored(array $batch, CoverageRecorderInterface $coverageRecorder): array
    {
        $errored = [];
        foreach ($batch as $vulnerability) {
            $errored[] = $this->recordErrored($vulnerability, $coverageRecorder);
        }

        return $errored;
    }

    /**
     * Marks the findings a budget or provider abort kept the reviewer from
     * reaching, without logging or caching anything.
     *
     * @param list<Vulnerability> $batch
     */
    public function markBatchUnreached(array $batch, string $status, CoverageRecorderInterface $coverageRecorder): void
    {
        foreach ($batch as $vulnerability) {
            ReviewerCoverageRecorder::record($vulnerability, $status, $coverageRecorder, $this->progressReporter);
        }
    }

    /**
     * Logs a failed batch call and marks every finding of the batch errored.
     *
     * @param list<Vulnerability> $batch
     *
     * @return list<Vulnerability>
     */
    public function recordBatchError(array $batch, Throwable $throwable, CoverageRecorderInterface $coverageRecorder): array
    {
        $this->logger->error('Reviewer batch LLM call failed', [
            'batch_size' => \count($batch),
            'error' => $throwable->getMessage(),
        ]);

        return $this->markBatchErrored($batch, $coverageRecorder);
    }
}
