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

use Psr\Log\LoggerInterface;
use Throwable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAnalysisRequest;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\RecordingToolClients;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\RecordVulnerabilityToolFactoryInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\RiskMarkerIndex;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\StatusTrackingCoverageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\VulnerabilityFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidToolRegistryException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMRequestTooLargeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProgressEvent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFile;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityHydrationResult;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMResponse;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ProgressReporterInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\Tool\ToolRegistry;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ToolBatchCapableLLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ToolLLMRequest;

/**
 * Analyzes cache-miss chunks concurrently through the tool-batch-capable
 * client, with the chunk order, coverage, caching and drop accounting of
 * `SequentialChunkAnalyzer`. Dispatches one `maxConcurrent`-sized window at a
 * time, so a failing window never discards the findings, cache stores or
 * coverage of an earlier one.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ConcurrentChunkAnalyzer
{
    private OversizedChunkRecovery $oversizedChunkRecovery;

    private RefusedRecordingRecorder $refusedRecordingRecorder;

    private ChunkOutcomeRecorder $chunkOutcomeRecorder;

    private ChunkAnswerHydrator $chunkAnswerHydrator;

    public function __construct(
        private ToolBatchCapableLLMClientInterface $toolBatchCapableLLMClient,
        private ChunkContextFactory $chunkContextFactory,
        private AttackerChunkCache $attackerChunkCache,
        private VulnerabilityFactory $vulnerabilityFactory,
        private LoggerInterface $logger,
        private ProgressReporterInterface $progressReporter,
        private int $maxToolIterations,
        private RecordVulnerabilityToolFactoryInterface $recordVulnerabilityToolFactory,
        private int $maxConcurrent,
        private RecordingToolClients $recordingToolClients,
    ) {
        $this->oversizedChunkRecovery = new OversizedChunkRecovery($logger, $attackerChunkCache, $vulnerabilityFactory);
        $this->refusedRecordingRecorder = new RefusedRecordingRecorder($logger);
        $this->chunkOutcomeRecorder = new ChunkOutcomeRecorder($attackerChunkCache, $logger);
        $this->chunkAnswerHydrator = new ChunkAnswerHydrator($attackerChunkCache, $vulnerabilityFactory, $logger);
    }

    /**
     * @param list<list<ProjectFile>> $chunks
     *
     * @return array{0: list<Vulnerability>, 1: array<string, int>}
     *
     * @throws BudgetExceededException
     * @throws LLMProviderException
     * @throws InvalidToolRegistryException
     */
    public function analyze(array $chunks, AttackerAnalysisRequest $attackerAnalysisRequest, CoverageRecorderInterface $coverageRecorder, RiskMarkerIndex $riskMarkerIndex, ?ToolRegistry $toolRegistry = null): array
    {
        $totalChunks = \count($chunks);
        $statusTrackingCoverageRecorder = new StatusTrackingCoverageRecorder($coverageRecorder);

        /** @var array<int, VulnerabilityHydrationResult> $cachedResults */
        $cachedResults = [];
        /** @var array<int, list<ProjectFile>> $pending */
        $pending = [];
        foreach ($chunks as $index => $chunk) {
            $this->reportChunkStarted($index, $totalChunks);

            $cached = $this->servedCachedResult($chunk, $this->chunkContextFactory->cacheCoordinates($chunk, $attackerAnalysisRequest, $riskMarkerIndex, $this->attackerChunkCache->isContextAware()), $attackerAnalysisRequest, $statusTrackingCoverageRecorder);
            if ($cached instanceof VulnerabilityHydrationResult) {
                $cachedResults[$index] = $cached;
                $this->recordFoundVulnerabilities($cached, $statusTrackingCoverageRecorder);

                continue;
            }

            $pending[$index] = $chunk;
        }

        $dispatchedResults = $this->dispatchInWindows($pending, new ChunkAnalysisScope($attackerAnalysisRequest, $riskMarkerIndex, $toolRegistry), $statusTrackingCoverageRecorder);

        return $this->aggregate($chunks, $cachedResults, $dispatchedResults, $statusTrackingCoverageRecorder);
    }

    private function reportChunkStarted(int $index, int $totalChunks): void
    {
        $this->progressReporter->report(ProgressEvent::AttackerChunkStarted->value, [
            'chunk' => $index + 1,
            'total_chunks' => $totalChunks,
        ]);
    }

    /**
     * @param list<ProjectFile> $chunk
     */
    private function servedCachedResult(array $chunk, ChunkCacheCoordinates $chunkCacheCoordinates, AttackerAnalysisRequest $attackerAnalysisRequest, CoverageRecorderInterface $coverageRecorder): ?VulnerabilityHydrationResult
    {
        if (!$chunkCacheCoordinates->cacheable) {
            return null;
        }

        $cached = $this->attackerChunkCache->get($chunk, $chunkCacheCoordinates->contextKey);
        if (null === $cached) {
            return null;
        }

        return $this->attackerChunkCache->served($chunk, $cached, $coverageRecorder, $attackerAnalysisRequest->knownFilesFor($chunk));
    }

    /**
     * @param list<ProjectFile> $chunk
     *
     * @throws InvalidToolRegistryException
     */
    private function buildPendingChunk(array $chunk, ChunkAnalysisScope $chunkAnalysisScope): PendingChunk
    {
        $chunkContext = $this->chunkContextFactory->create($chunk, $chunkAnalysisScope->attackerAnalysisRequest, $chunkAnalysisScope->riskMarkerIndex, $this->attackerChunkCache->isContextAware());

        return new PendingChunk(
            $chunk,
            $chunkContext,
            StructuredVulnerabilityCollectionSession::begin($this->recordVulnerabilityToolFactory, $this->logger, $chunkAnalysisScope->toolRegistry?->tools() ?? [], $chunkContext->knownFiles),
        );
    }

    /**
     * @param list<list<ProjectFile>>                  $chunks
     * @param array<int, VulnerabilityHydrationResult> $cachedResults
     * @param array<int, VulnerabilityHydrationResult> $dispatchedResults
     *
     * @return array{0: list<Vulnerability>, 1: array<string, int>}
     */
    private function aggregate(array $chunks, array $cachedResults, array $dispatchedResults, StatusTrackingCoverageRecorder $statusTrackingCoverageRecorder): array
    {
        $totalChunks = \count($chunks);
        $allVulnerabilities = [];
        $totalDropsByReason = [];
        $chunkResults = $cachedResults + $dispatchedResults;
        foreach (array_keys($chunks) as $index) {
            $chunkResult = $chunkResults[$index];
            ChunkFindingProgress::report($this->progressReporter, $chunkResult->vulnerabilities());
            $this->progressReporter->report(ProgressEvent::AttackerChunkCompleted->value, ChunkCompletionContext::of($index, $totalChunks, 0.0, $statusTrackingCoverageRecorder, $chunks[$index]));
            array_push($allVulnerabilities, ...$chunkResult->vulnerabilities());
            $totalDropsByReason = $this->mergeDrops($totalDropsByReason, $chunkResult->dropsByReason());
        }

        return [$allVulnerabilities, $totalDropsByReason];
    }

    /**
     * @param array<string, int> $totalDropsByReason
     * @param array<string, int> $dropsByReason
     *
     * @return array<string, int>
     */
    private function mergeDrops(array $totalDropsByReason, array $dropsByReason): array
    {
        foreach ($dropsByReason as $reason => $count) {
            $totalDropsByReason[$reason] = ($totalDropsByReason[$reason] ?? 0) + $count;
        }

        return $totalDropsByReason;
    }

    /**
     * Finalizes each window before dispatching the next.
     *
     * @param array<int, list<ProjectFile>> $pending
     *
     * @return array<int, VulnerabilityHydrationResult>
     *
     * @throws BudgetExceededException
     * @throws LLMProviderException
     * @throws InvalidToolRegistryException
     */
    private function dispatchInWindows(array $pending, ChunkAnalysisScope $chunkAnalysisScope, CoverageRecorderInterface $coverageRecorder): array
    {
        $windows = array_chunk($pending, max(1, $this->maxConcurrent), true);
        $results = [];

        foreach ($windows as $windowNumber => $chunks) {
            $window = array_map(fn (array $chunk): PendingChunk => $this->buildPendingChunk($chunk, $chunkAnalysisScope), $chunks);

            try {
                $results += $this->dispatchWindow($window, $chunkAnalysisScope, $coverageRecorder);
            } catch (BudgetExceededException $budgetExceededException) {
                $this->recordRemainingWindows($windows, $windowNumber + 1, 'aborted', $coverageRecorder);

                throw $budgetExceededException;
            } catch (LLMProviderException $llmProviderException) {
                $this->recordRemainingWindows($windows, $windowNumber + 1, 'errored', $coverageRecorder);

                throw $llmProviderException;
            } catch (Throwable $throwable) {
                $this->logger->warning('Concurrent attacker batch failed; its chunks are recorded as errored and the audit continues.', [
                    'error' => $throwable->getMessage(),
                ]);

                $results += $this->failWindow($window, 'errored', $coverageRecorder, ChunkFailureReason::fromThrowable($throwable));
            }
        }

        return $results;
    }

    /**
     * On a budget or provider abort, records only the chunks not finalized yet
     * as failed and leaves the later windows to the caller. A chunk whose split
     * raised the abort keeps what its halves recorded.
     *
     * @param array<int, PendingChunk> $window
     *
     * @return array<int, VulnerabilityHydrationResult>
     *
     * @throws BudgetExceededException
     * @throws LLMProviderException
     */
    private function dispatchWindow(array $window, ChunkAnalysisScope $chunkAnalysisScope, CoverageRecorderInterface $coverageRecorder): array
    {
        $results = [];
        $recordedByItsHalves = [];

        try {
            $responses = $this->toolBatchCapableLLMClient->completeBatchWithTools($this->requestsOf($window), $this->maxConcurrent, $this->maxToolIterations);
            $this->noteRecordingToolReach($window);

            $position = 0;
            foreach ($window as $index => $pendingChunk) {
                $recordedByItsHalves = [$index => $pendingChunk];
                $results[$index] = $this->finalizeOrRecordErrored($pendingChunk, $responses[$position], $chunkAnalysisScope, $coverageRecorder);
                ++$position;
            }
        } catch (BudgetExceededException $budgetExceededException) {
            $this->failWindow(array_diff_key($window, $results, $recordedByItsHalves), 'aborted', $coverageRecorder);

            throw $budgetExceededException;
        } catch (LLMProviderException $llmProviderException) {
            $this->failWindow(array_diff_key($window, $results, $recordedByItsHalves), 'errored', $coverageRecorder);

            throw $llmProviderException;
        }

        return $results;
    }

    /**
     * A client that offered the recording tool to one request of the window
     * offered it to all of them, though it may have built the schemas once.
     *
     * @param array<int, PendingChunk> $window
     */
    private function noteRecordingToolReach(array $window): void
    {
        foreach ($window as $pendingChunk) {
            $this->recordingToolClients->note($this->toolBatchCapableLLMClient, $pendingChunk->session->recordingToolReached());
        }
    }

    /**
     * @param array<int, PendingChunk> $window
     *
     * @return list<ToolLLMRequest>
     */
    private function requestsOf(array $window): array
    {
        return array_values(array_map(
            static fn (PendingChunk $pendingChunk): ToolLLMRequest => new ToolLLMRequest($pendingChunk->chunkContext->systemPrompt, $pendingChunk->chunkContext->userMessage, $pendingChunk->session->toolRegistry),
            $window,
        ));
    }

    /**
     * Splits a chunk the model could not take in whole. Records any other
     * failure to finalize (a cache-store I/O error) as errored on that chunk
     * alone, so its finalized siblings keep their results.
     *
     * @throws BudgetExceededException
     * @throws LLMProviderException
     */
    private function finalizeOrRecordErrored(PendingChunk $pendingChunk, LLMResponse $llmResponse, ChunkAnalysisScope $chunkAnalysisScope, CoverageRecorderInterface $coverageRecorder): VulnerabilityHydrationResult
    {
        try {
            return $llmResponse->isRequestTooLarge()
                ? $this->recoverOversizedChunk($pendingChunk, $llmResponse, $chunkAnalysisScope, $coverageRecorder)
                : $this->finalize($pendingChunk, $llmResponse, $coverageRecorder);
        } catch (BudgetExceededException|LLMProviderException $exception) {
            throw $exception;
        } catch (Throwable $throwable) {
            $this->logger->warning('Finalizing an attacker chunk result failed; the chunk is recorded as errored and its siblings in the same window are preserved.', [
                'error' => $throwable->getMessage(),
            ]);
            ChunkCoverageRecorder::recordErrored($pendingChunk->chunk, ChunkFailureReason::fromThrowable($throwable), $coverageRecorder);

            return $this->vulnerabilityFactory->fromList([]);
        }
    }

    /**
     * @throws BudgetExceededException
     * @throws LLMProviderException
     */
    private function recoverOversizedChunk(PendingChunk $pendingChunk, LLMResponse $llmResponse, ChunkAnalysisScope $chunkAnalysisScope, CoverageRecorderInterface $coverageRecorder): VulnerabilityHydrationResult
    {
        return $this->oversizedChunkRecovery->recover(
            $pendingChunk->chunk,
            $pendingChunk->chunkContext,
            new LLMRequestTooLargeException($llmResponse->content()),
            $coverageRecorder,
            fn (array $half, CoverageRecorderInterface $halfCoverageRecorder): VulnerabilityHydrationResult => $this->analyzeChunkAlone($half, $chunkAnalysisScope, $halfCoverageRecorder),
        );
    }

    /**
     * Serves a chunk carved out mid-pass from the cache when it can, else
     * dispatches it as a window of its own.
     *
     * @param list<ProjectFile> $chunk
     *
     * @throws BudgetExceededException
     * @throws LLMProviderException
     * @throws InvalidToolRegistryException
     */
    private function analyzeChunkAlone(array $chunk, ChunkAnalysisScope $chunkAnalysisScope, CoverageRecorderInterface $coverageRecorder): VulnerabilityHydrationResult
    {
        $cached = $this->servedCachedResult($chunk, $this->chunkContextFactory->cacheCoordinates($chunk, $chunkAnalysisScope->attackerAnalysisRequest, $chunkAnalysisScope->riskMarkerIndex, $this->attackerChunkCache->isContextAware()), $chunkAnalysisScope->attackerAnalysisRequest, $coverageRecorder);
        if ($cached instanceof VulnerabilityHydrationResult) {
            $this->recordFoundVulnerabilities($cached, $coverageRecorder);

            return $cached;
        }

        return $this->dispatchWindow([$this->buildPendingChunk($chunk, $chunkAnalysisScope)], $chunkAnalysisScope, $coverageRecorder)[0];
    }

    private function recordFoundVulnerabilities(VulnerabilityHydrationResult $vulnerabilityHydrationResult, CoverageRecorderInterface $coverageRecorder): void
    {
        foreach ($vulnerabilityHydrationResult->vulnerabilities() as $vulnerability) {
            $coverageRecorder->recordFoundVulnerability($vulnerability);
        }
    }

    /**
     * Records every window from `$fromWindowNumber` on as `$status`, leaving
     * finalized windows untouched.
     *
     * @param list<array<int, list<ProjectFile>>> $windows
     */
    private function recordRemainingWindows(array $windows, int $fromWindowNumber, string $status, CoverageRecorderInterface $coverageRecorder): void
    {
        foreach (\array_slice($windows, $fromWindowNumber) as $chunks) {
            foreach ($chunks as $chunk) {
                ChunkCoverageRecorder::record($chunk, $status, $coverageRecorder);
            }
        }
    }

    /**
     * Marks the window's chunks as `$status`, keeping the findings recorded
     * before the batch aborted.
     *
     * @param array<int, PendingChunk> $window
     * @param ?string                  $reason why the window ended `errored`, when worth showing
     *
     * @return array<int, VulnerabilityHydrationResult>
     */
    private function failWindow(array $window, string $status, CoverageRecorderInterface $coverageRecorder, ?string $reason = null): array
    {
        $results = [];
        foreach ($window as $index => $pendingChunk) {
            null === $reason
                ? ChunkCoverageRecorder::record($pendingChunk->chunk, $status, $coverageRecorder)
                : ChunkCoverageRecorder::recordErrored($pendingChunk->chunk, $reason, $coverageRecorder);
            $this->recordDrainedFindings($pendingChunk, $coverageRecorder);
            $results[$index] = $this->vulnerabilityFactory->fromList([]);
        }

        return $results;
    }

    /**
     * Keeps the findings recorded through `record_vulnerability` before the
     * window's batch call aborted. A window never dispatched drains empty.
     */
    private function recordDrainedFindings(PendingChunk $pendingChunk, CoverageRecorderInterface $coverageRecorder): void
    {
        $vulnerabilities = $this->vulnerabilityFactory->fromList($pendingChunk->session->drain(), $pendingChunk->chunkContext->knownFiles)->vulnerabilities();
        foreach ($vulnerabilities as $vulnerability) {
            $coverageRecorder->recordFoundVulnerability($vulnerability);
        }

        ChunkFindingProgress::report($this->progressReporter, $vulnerabilities);
    }

    private function finalize(PendingChunk $pendingChunk, LLMResponse $llmResponse, CoverageRecorderInterface $coverageRecorder): VulnerabilityHydrationResult
    {
        $vulnerabilityHydrationResult = $this->recordingToolClients->ignoresTools($this->toolBatchCapableLLMClient)
            ? $this->chunkAnswerHydrator->hydrateJsonAnswer($pendingChunk->chunk, $llmResponse, $pendingChunk->chunkContext, $coverageRecorder)
            : $this->hydrateRecorded($pendingChunk, $llmResponse, $coverageRecorder);
        $this->recordFoundVulnerabilities($vulnerabilityHydrationResult, $coverageRecorder);

        return $vulnerabilityHydrationResult;
    }

    private function hydrateRecorded(PendingChunk $pendingChunk, LLMResponse $llmResponse, CoverageRecorderInterface $coverageRecorder): VulnerabilityHydrationResult
    {
        $rawData = $pendingChunk->session->drain();
        $vulnerabilityHydrationResult = $this->vulnerabilityFactory->fromList($rawData, $pendingChunk->chunkContext->knownFiles);
        $this->recordOutcome($pendingChunk, $llmResponse, $rawData, $vulnerabilityHydrationResult, $coverageRecorder);

        return $vulnerabilityHydrationResult;
    }

    /**
     * Records a degraded answer (cut by the output limit, a content filter or
     * the tool-loop cap, or empty) as errored and uncached, keeping its
     * findings, so the next run retries the chunk.
     *
     * @param list<array<string, mixed>> $rawData
     */
    private function recordOutcome(PendingChunk $pendingChunk, LLMResponse $llmResponse, array $rawData, VulnerabilityHydrationResult $vulnerabilityHydrationResult, CoverageRecorderInterface $coverageRecorder): void
    {
        if ($llmResponse->isDegraded()) {
            $this->logger->warning('Attacker response was cut short; the chunk is recorded as errored and left out of the cache', [
                'stop_reason' => $llmResponse->stopReason(),
                'files' => array_map(static fn (ProjectFile $projectFile): string => $projectFile->relativePath(), $pendingChunk->chunk),
                'findings_kept' => \count($rawData),
            ]);
            ChunkCoverageRecorder::recordErrored($pendingChunk->chunk, ChunkFailureReason::fromStopReason($llmResponse->stopReason()), $coverageRecorder);

            return;
        }

        $refusedCalls = $pendingChunk->session->unsettledRefusals();
        if ($refusedCalls > 0) {
            $this->refusedRecordingRecorder->record($pendingChunk->chunk, \count($rawData), $refusedCalls, $coverageRecorder);

            return;
        }

        $this->chunkOutcomeRecorder->record($pendingChunk->chunk, $pendingChunk->chunkContext->answeredBy($llmResponse), $rawData, $vulnerabilityHydrationResult, $coverageRecorder);
    }
}
