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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Chunk;

use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunk\ChunkCoverageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidProjectFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFile;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Fixture\CoverageOnlyRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Fixture\RecordingCoverageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Fixture\ReviewerAgentHarness;

final class ChunkCoverageRecorderTest extends TestCase
{
    /**
     * @throws InvalidProjectFileException
     */
    public function test_an_errored_chunk_is_recorded_with_the_reason_for_each_of_its_files(): void
    {
        $recordingCoverageRecorder = new RecordingCoverageRecorder();

        ChunkCoverageRecorder::recordErrored([ProjectFile::create('src/A.php', 'src/A.php', '<?php'), ProjectFile::create('src/B.php', 'src/B.php', '<?php')], 'tool-call limit reached', $recordingCoverageRecorder);

        self::assertSame(
            [['stage' => 'attacker', 'filePath' => 'src/A.php', 'status' => 'errored'], ['stage' => 'attacker', 'filePath' => 'src/B.php', 'status' => 'errored']],
            $recordingCoverageRecorder->coverage,
        );
        self::assertSame(
            [['stage' => 'attacker', 'filePath' => 'src/A.php', 'reason' => 'tool-call limit reached'], ['stage' => 'attacker', 'filePath' => 'src/B.php', 'reason' => 'tool-call limit reached']],
            $recordingCoverageRecorder->failureReasons,
        );
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_an_errored_chunk_is_still_recorded_when_the_recorder_keeps_no_reasons(): void
    {
        $coverageRecorder = $this->createMock(CoverageRecorderInterface::class);
        $coverageRecorder->expects(self::once())->method('recordCoverage')->with('attacker', 'src/A.php', 'errored');

        ChunkCoverageRecorder::recordErrored([ProjectFile::create('src/A.php', 'src/A.php', '<?php')], 'tool-call limit reached', $coverageRecorder);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_a_chunk_judged_on_a_partial_look_is_recorded_analyzed_and_inconclusive_for_each_of_its_files(): void
    {
        $recordingCoverageRecorder = new RecordingCoverageRecorder();

        ChunkCoverageRecorder::recordInconclusive([ProjectFile::create('src/A.php', 'src/A.php', '<?php'), ProjectFile::create('src/B.php', 'src/B.php', '<?php')], $recordingCoverageRecorder);

        self::assertSame(
            [['stage' => 'attacker', 'filePath' => 'src/A.php', 'status' => 'analyzed'], ['stage' => 'attacker', 'filePath' => 'src/B.php', 'status' => 'analyzed']],
            $recordingCoverageRecorder->coverage,
        );
        self::assertSame([['stage' => 'attacker', 'filePath' => 'src/A.php'], ['stage' => 'attacker', 'filePath' => 'src/B.php']], $recordingCoverageRecorder->inconclusive);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_a_chunk_judged_on_a_partial_look_is_still_recorded_analyzed_when_the_recorder_keeps_no_partial_looks(): void
    {
        $coverageRecorder = $this->createMock(CoverageRecorderInterface::class);
        $coverageRecorder->expects(self::once())->method('recordCoverage')->with('attacker', 'src/A.php', 'analyzed');

        ChunkCoverageRecorder::recordInconclusive([ProjectFile::create('src/A.php', 'src/A.php', '<?php')], $coverageRecorder);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_the_findings_of_a_chunk_stay_recoverable_in_the_order_they_were_found(): void
    {
        $vulnerabilities = [ReviewerAgentHarness::vulnerabilityAt('src/A.php'), ReviewerAgentHarness::vulnerabilityAt('src/B.php')];
        $recordingCoverageRecorder = new RecordingCoverageRecorder();

        ChunkCoverageRecorder::recordFoundVulnerabilities($vulnerabilities, $recordingCoverageRecorder);

        self::assertSame($vulnerabilities, $recordingCoverageRecorder->found);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_recorder_that_keeps_no_finding_is_left_alone(): void
    {
        $coverageOnlyRecorder = new CoverageOnlyRecorder();

        ChunkCoverageRecorder::recordFoundVulnerabilities([ReviewerAgentHarness::vulnerabilityAt('src/A.php')], $coverageOnlyRecorder);

        self::assertSame([], $coverageOnlyRecorder->coverage);
    }
}
