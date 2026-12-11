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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Command;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunking\FileChunker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\CostCalculator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\EstimateAuditCostUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\ListScannedFilesUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\RunAuditUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\PipelineInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\AuditedProjectPathHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\ProjectFileScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\TokenEstimator\ResolvingTokenEstimator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelNoticeInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Progress\ProgressReporterHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Reviewer\ReviewerFeedbackHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Skill\AttackerSkillRegistry;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\JsonReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditExitCodeResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Baseline;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineProcessor;
use VinceAmstoutz\SymfonySecurityAuditor\Command\FindingTypeFilter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportWriter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\UnpricedModelBudgetGuard;

final class AuditCommandNewerModelNoticeTest extends TestCase
{
    private const string NOTICE = 'claude-opus-5-6 is a newer release of claude-opus-5.';

    private string $fixtureDir;

    #[Override]
    protected function setUp(): void
    {
        $this->fixtureDir = sys_get_temp_dir().'/audit_cmd_newer_model_'.uniqid('', true);
        mkdir($this->fixtureDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->fixtureDir);
    }

    public function test_an_interactive_run_names_a_newer_release_of_a_configured_model(): void
    {
        $commandTester = $this->makeCommandTester();
        $commandTester->execute(['project-path' => $this->fixtureDir], ['interactive' => true]);

        self::assertStringContainsString('[NEW] '.self::NOTICE, $commandTester->getDisplay());
    }

    public function test_a_run_nobody_watches_never_looks_newer_releases_up(): void
    {
        $newerModelNotice = $this->createMock(NewerModelNoticeInterface::class);
        $newerModelNotice->expects(self::never())->method('notices');

        $this->makeCommandTester($newerModelNotice)->execute(['project-path' => $this->fixtureDir], ['interactive' => false]);
    }

    #[DataProvider('machineReadableFormats')]
    public function test_a_machine_readable_run_never_looks_newer_releases_up(string $format): void
    {
        $newerModelNotice = $this->createMock(NewerModelNoticeInterface::class);
        $newerModelNotice->expects(self::never())->method('notices');

        $this->makeCommandTester($newerModelNotice)->execute(['project-path' => $this->fixtureDir, '--format' => $format], ['interactive' => true]);
    }

    /** @return iterable<string, array{string}> */
    public static function machineReadableFormats(): iterable
    {
        yield 'JSON' => ['json'];
        yield 'SARIF' => ['sarif'];
        yield 'JUnit' => ['junit'];
        yield 'GitHub annotations' => ['github'];
        yield 'GitHub pull-request comment' => ['github-comment'];
    }

    private function newerModelNotice(): NewerModelNoticeInterface
    {
        $newerModelNotice = self::createStub(NewerModelNoticeInterface::class);
        $newerModelNotice->method('notices')->willReturn([self::NOTICE]);

        return $newerModelNotice;
    }

    private function makeCommandTester(?NewerModelNoticeInterface $newerModelNotice = null): CommandTester
    {
        $pricingCatalog = __DIR__.'/../UseCase/Fixture/pricing-catalog.json';
        $modelsDevPricingProvider = new ModelsDevPricingProvider(new NullLogger(), $pricingCatalog);
        $projectFileScanner = new ProjectFileScanner(new NullLogger());

        return new CommandTester(new AuditCommand(
            new RunAuditUseCase(self::createStub(PipelineInterface::class), new NullLogger()),
            new ReportWriter([new JsonReportRenderer()], new Filesystem()),
            new AuditExitCodeResolver(),
            new AuditPresenter($modelsDevPricingProvider),
            new EstimateAuditCostUseCase($projectFileScanner, new ResolvingTokenEstimator(), new CostCalculator($modelsDevPricingProvider), new NullLogger(), new FileChunker(), new AttackerSkillRegistry(), 'stub', 1),
            new ListScannedFilesUseCase($projectFileScanner),
            new ProgressReporterHolder(new NullLogger()),
            new AuditedProjectPathHolder('/app'),
            new BaselineProcessor(new Baseline()),
            new UnpricedModelBudgetGuard($modelsDevPricingProvider, ['stub']),
            new ReviewerFeedbackHolder(),
            secretScrubbingEnabled: true,
            findingTypeFilter: new FindingTypeFilter([], []),
            newerModelNotice: $newerModelNotice ?? $this->newerModelNotice(),
        ));
    }
}
