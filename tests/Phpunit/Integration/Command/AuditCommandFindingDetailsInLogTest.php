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
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunking\FileChunker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\CostCalculator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\EstimateAuditCostUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\ListScannedFilesUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\RunAuditUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProgressEvent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\PipelineInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\AuditedProjectPathHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\ProjectFileScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\TokenEstimator\ResolvingTokenEstimator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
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

/**
 * The log of a workflow run is public on a public repository, even when the
 * report of the audit is kept in a file nobody else can read.
 */
final class AuditCommandFindingDetailsInLogTest extends TestCase
{
    private const string FINDING_LINE = '[HIGH] sql_injection — src/Repository/UserRepository.php:42';

    private string $fixtureDir;

    private string|false $githubActions;

    #[Override]
    protected function setUp(): void
    {
        $this->githubActions = getenv('GITHUB_ACTIONS');
        $this->fixtureDir = sys_get_temp_dir().'/audit_cmd_finding_details_'.uniqid('', true);
        mkdir($this->fixtureDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        putenv(false === $this->githubActions ? 'GITHUB_ACTIONS' : 'GITHUB_ACTIONS='.$this->githubActions);
        (new Filesystem())->remove($this->fixtureDir);
    }

    public function test_the_log_of_a_github_action_that_saves_its_report_says_nothing_of_what_the_findings_are(): void
    {
        putenv('GITHUB_ACTIONS=true');

        $display = $this->displayOfAnAudit(['--output' => $this->fixtureDir.'/report.json']);

        self::assertSame([false, true], [str_contains($display, 'UserRepository.php'), str_contains($display, 'Reviewing 1 finding(s)')], $display);
    }

    public function test_an_audit_outside_github_actions_names_each_finding_as_it_goes(): void
    {
        putenv('GITHUB_ACTIONS');

        self::assertStringContainsString(self::FINDING_LINE, $this->displayOfAnAudit(['--output' => $this->fixtureDir.'/report.json']));
    }

    public function test_a_github_action_that_prints_its_report_in_the_log_names_each_finding_as_it_goes(): void
    {
        putenv('GITHUB_ACTIONS=true');

        self::assertStringContainsString(self::FINDING_LINE, $this->displayOfAnAudit([]));
    }

    /** @param array<string, string> $options */
    private function displayOfAnAudit(array $options): string
    {
        $progressReporterHolder = new ProgressReporterHolder(new NullLogger());
        $pipeline = self::createStub(PipelineInterface::class);
        $pipeline->method('process')->willReturnCallback(static function () use ($progressReporterHolder): void {
            $progressReporterHolder->report(ProgressEvent::AttackerFindingRecorded->value, ['severity' => 'high', 'type' => 'sql_injection', 'file' => 'src/Repository/UserRepository.php', 'line' => 42]);
            $progressReporterHolder->report(ProgressEvent::ReviewStarted->value, ['findings' => 1]);
        });
        $modelsDevPricingProvider = new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/../UseCase/Fixture/pricing-catalog.json');
        $projectFileScanner = new ProjectFileScanner(new NullLogger());

        $auditCommand = new AuditCommand(
            new RunAuditUseCase($pipeline, new NullLogger()),
            new ReportWriter([new JsonReportRenderer()], new Filesystem()),
            new AuditExitCodeResolver(),
            new AuditPresenter($modelsDevPricingProvider),
            new EstimateAuditCostUseCase($projectFileScanner, new ResolvingTokenEstimator(), new CostCalculator($modelsDevPricingProvider), new NullLogger(), new FileChunker(), new AttackerSkillRegistry(), 'stub', 1),
            new ListScannedFilesUseCase($projectFileScanner),
            $progressReporterHolder,
            new AuditedProjectPathHolder('/app'),
            new BaselineProcessor(new Baseline()),
            new UnpricedModelBudgetGuard($modelsDevPricingProvider, ['stub']),
            new ReviewerFeedbackHolder(),
            secretScrubbingEnabled: true,
            findingTypeFilter: new FindingTypeFilter(),
        );

        $commandTester = new CommandTester($auditCommand);
        $commandTester->execute(['project-path' => $this->fixtureDir, ...$options]);

        return $commandTester->getDisplay();
    }
}
