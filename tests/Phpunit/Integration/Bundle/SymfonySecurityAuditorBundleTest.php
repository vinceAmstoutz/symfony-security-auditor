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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Bundle;

use Closure;
use Ergebnis\PHPUnit\SlowTestDetector\Attribute\MaximumDuration;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use ReflectionProperty;
use Symfony\AI\Platform\Bridge\Anthropic\ModelCatalog as AnthropicModelCatalog;
use Symfony\AI\Platform\PlatformInterface;
use Symfony\AI\Platform\PlatformOptions;
use Symfony\AI\Platform\Test\MockPlatformFactory;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Exception\InvalidTypeException;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DependencyInjection\Compiler\AutowirePass;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\ResolveClassPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\DependencyInjection\TypedReference;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Process\Process;
use Throwable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgentInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAnalysisSettings;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerLlmCollaborators;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AuditLoopSettings;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AuditOrchestrator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\EscalatingAttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerAgentInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\BudgetTracker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Exception\NegativeTokenCountException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\AuditPipeline;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\CandidateFindingSource;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\AuditStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\DependencyExpansionStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\MappingStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\ProjectProfileStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Telemetry\TokenUsageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\EstimateAuditCostUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\RunAuditUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\CustomAttackerSkill;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\ToolsScope;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditContextException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditCostException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMRequestTooLargeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditBudget;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditCost;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditReport;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFileType;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\AdvisoryDatabaseInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\AttackerCacheInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\AttackerPromptBuilderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\CodeSlicerInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullCodeSlicer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullStaticPreScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullTriageMemoryRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\RateLimiterInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ReviewerCacheInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ReviewerFeedbackProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ReviewerFeedbackSnapshotInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\SecretScrubberInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\StaticPreScannerInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\TriageMemoryRecorderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\AuditedProjectPathHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\ComposerAuditRunnerInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\DeferredAdvisoryDatabase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\InMemoryAdvisoryDatabase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\IsolatedComposerAuditRunner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\LockfileHashedAdvisoryCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\SymfonyProcessComposerAuditRunner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\FilesystemAttackerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\FilesystemReviewerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\FilesystemTriageMemoryStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\NullAttackerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\NullReviewerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\NonLocalPlatformEndpointException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\PricingPlatformPass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\GitTrackedIgnoredFiles;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\NullSecretScrubber;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\RegexSecretScrubber;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\AnthropicBridgeModels;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\InvalidRetryConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\MissingAiPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\NonTransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\TransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\ModelSetting;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RateLimit\NullRateLimiter;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RateLimit\TokenBucketRateLimiter;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Ollama\PulledModelNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevNewerModelFinder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ThrottledNewerModelNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\AttackerPromptBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Reviewer\CompositeReviewerFeedbackProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Reviewer\ReviewerFeedbackHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\ReviewerPromptBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Skill\AttackerSkillRegistry;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Skill\ConfiguredAttackerSkill;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ConsoleReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\HtmlReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\MarkdownReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ReportRendererInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\MemoizedStaticPreScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\NestingDepthGuard;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\PhpParserControllerAccessControlParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\PhpParserFormBindingParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\PhpParserVoterCapabilityParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\RegexCodeSlicer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\RegexStaticPreScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\SarifImportingPreScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\RunRefusedException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\OutputFormat;
use VinceAmstoutz\SymfonySecurityAuditor\Command\UnpricedModelBudgetGuardInterface;
use VinceAmstoutz\SymfonySecurityAuditor\SymfonySecurityAuditorBundle;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Fixture\ExpectsExceptionMessageTrait;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Bundle\Fixture\OptionsRecordingPlatform;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Bundle\Fixture\PassThroughLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Bundle\Fixture\UsageReportingLLMClient;

final class SymfonySecurityAuditorBundleTest extends TestCase
{
    use ExpectsExceptionMessageTrait;

    private string $tmpDir;

    private ?Kernel $bootedKernel = null;

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_boots_with_minimal_config_and_registers_audit_command(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(AuditCommand::class, $this->getPrivateService($kernel, AuditCommand::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_application_console_offers_no_audit_fix_command(): void
    {
        $application = new Application($this->boot(['model' => 'gpt-4o']));

        self::assertFalse($application->has('audit:fix'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_dependency_expansion_stage_between_mapping_and_audit(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        $auditPipeline = $this->getPrivateService($kernel, AuditPipeline::class);
        self::assertInstanceOf(AuditPipeline::class, $auditPipeline);

        $stageClasses = array_map(static fn (object $stage): string => $stage::class, $auditPipeline->stages());
        $mappingIndex = array_search(MappingStage::class, $stageClasses, true);
        $dependencyExpansionIndex = array_search(DependencyExpansionStage::class, $stageClasses, true);
        $auditIndex = array_search(AuditStage::class, $stageClasses, true);

        self::assertNotFalse($mappingIndex);
        self::assertNotFalse($dependencyExpansionIndex);
        self::assertNotFalse($auditIndex);
        self::assertGreaterThan($mappingIndex, $dependencyExpansionIndex);
        self::assertLessThan($auditIndex, $dependencyExpansionIndex);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_profiles_the_project_right_after_mapping_it(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        $auditPipeline = $this->getPrivateService($kernel, AuditPipeline::class);
        self::assertInstanceOf(AuditPipeline::class, $auditPipeline);

        $stageClasses = array_map(static fn (object $stage): string => $stage::class, $auditPipeline->stages());

        $mappingPosition = array_search(MappingStage::class, $stageClasses, true);
        self::assertIsInt($mappingPosition);
        self::assertSame([MappingStage::class, ProjectProfileStage::class], \array_slice($stageClasses, $mappingPosition, 2));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_registers_every_built_in_attacker_skill(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        $attackerSkillRegistry = $this->getPrivateService($kernel, AttackerSkillRegistry::class);
        self::assertInstanceOf(AttackerSkillRegistry::class, $attackerSkillRegistry);

        self::assertSame((new AttackerSkillRegistry())->render([], true), $attackerSkillRegistry->render([], true));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_boots_without_an_ai_platform_service(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o'], registerPlatform: false);

        self::assertInstanceOf(AuditCommand::class, $this->getPrivateService($kernel, AuditCommand::class));
    }

    /**
     * @throws LLMProviderException
     */
    #[DataProvider('platformsWithoutAJsonObjectModeCases')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_provider_json_mode_sends_no_response_format_to_a_platform_without_a_json_object_mode(string $servingPlatform, string $model): void
    {
        $kernel = $this->boot(['model' => $model, 'provider_json_mode' => true], registerPlatform: false, registerHostServices: $this->servedBy($servingPlatform));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertArrayNotHasKey('response_format', OptionsRecordingPlatform::$lastOptions);
        self::assertSame(4096, OptionsRecordingPlatform::$lastOptions[PlatformOptions::MAX_OUTPUT_TOKENS]);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_output_cap_the_configuration_sets_reaches_a_model_other_than_claude(): void
    {
        $kernel = $this->boot(['model' => 'gpt-5.6', 'max_output_tokens' => 8000], registerPlatform: false, registerHostServices: $this->servedBy('openai'));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertSame(8000, OptionsRecordingPlatform::$lastOptions[PlatformOptions::MAX_OUTPUT_TOKENS] ?? null);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_attacker_output_cap_the_configuration_sets_reaches_an_attacker_model_other_than_claude(): void
    {
        $kernel = $this->boot(['model' => 'gpt-5.6', 'attacker_max_output_tokens' => 8192], registerPlatform: false, registerHostServices: $this->servedBy('openai'));
        $llmClient = $this->getPrivateService($kernel, 'security_auditor.attacker_client');
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertSame(8192, OptionsRecordingPlatform::$lastOptions[PlatformOptions::MAX_OUTPUT_TOKENS] ?? null);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_reviewer_output_cap_the_configuration_sets_reaches_a_reviewer_model_other_than_claude(): void
    {
        $kernel = $this->boot(['model' => 'gpt-5.6', 'reviewer_max_output_tokens' => 2048], registerPlatform: false, registerHostServices: $this->servedBy('openai'));
        $llmClient = $this->getPrivateService($kernel, 'security_auditor.reviewer_client');
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertSame(2048, OptionsRecordingPlatform::$lastOptions[PlatformOptions::MAX_OUTPUT_TOKENS] ?? null);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_attacker_output_cap_the_configuration_sets_reaches_a_cheap_escalation_model_other_than_claude(): void
    {
        $kernel = $this->boot([
            'model' => 'claude-opus-5-5',
            'attacker_max_output_tokens' => 8192,
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-5.6-mini']],
        ], registerPlatform: false, registerHostServices: $this->servedBy('openai'));
        $llmClient = $this->getPrivateService($kernel, 'security_auditor.cheap_attacker_client');
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertSame(8192, OptionsRecordingPlatform::$lastOptions[PlatformOptions::MAX_OUTPUT_TOKENS] ?? null);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(8000)]
    public function test_the_auditor_runs_on_the_claude_code_cli_its_cli_agent_names(): void
    {
        $kernel = $this->boot(['model' => 'opus', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        self::assertSame('OK', $llmClient->complete('sys', 'usr')->content());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_cli_agent_dry_run_says_the_subscription_is_not_priced_per_call(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'codex', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $auditCommand = $this->getPrivateService($kernel, AuditCommand::class);
        self::assertInstanceOf(AuditCommand::class, $auditCommand);
        (new Filesystem())->dumpFile($this->tmpDir.'/project/src/Controller/HomeController.php', "<?php\n\nfinal class HomeController {}\n");
        $commandTester = new CommandTester($auditCommand);

        $commandTester->execute(['project-path' => $this->tmpDir.'/project', '--dry-run' => true], ['interactive' => false]);

        self::assertStringContainsString('Your subscription is not billed per call, so no cost is shown.', (string) preg_replace('/[\s!\/]+/', ' ', $commandTester->getDisplay()));
    }

    /**
     * @return iterable<string, array{class-string<ReportRendererInterface>}>
     */
    public static function costLabellingRenderers(): iterable
    {
        yield 'console' => [ConsoleReportRenderer::class];
        yield 'markdown' => [MarkdownReportRenderer::class];
        yield 'html' => [HtmlReportRenderer::class];
    }

    /**
     * @param class-string<ReportRendererInterface> $rendererClass
     *
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    #[DataProvider('costLabellingRenderers')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_cli_agent_report_says_it_is_not_priced_per_call(string $rendererClass): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'codex', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $reportRenderer = $this->getPrivateService($kernel, $rendererClass);
        self::assertInstanceOf(ReportRendererInterface::class, $reportRenderer);

        self::assertStringContainsString('not priced per call: billed to your ChatGPT subscription, or to an API key the CLI uses in its place', $reportRenderer->render(AuditReport::fromContext(AuditContext::forProject($this->tmpDir), AuditCost::of(100, 50, 0.0, 'gpt-6-luna'))));
    }

    /**
     * @throws RunRefusedException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_cli_agent_run_names_the_subscription_its_cli_bills(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $unpricedModelBudgetGuard = $this->getPrivateService($kernel, UnpricedModelBudgetGuardInterface::class);
        self::assertInstanceOf(UnpricedModelBudgetGuardInterface::class, $unpricedModelBudgetGuard);
        $input = new ArrayInput([]);
        $input->setInteractive(false);

        $bufferedOutput = new BufferedOutput();
        $unpricedModelBudgetGuard->permitsRun($input, new SymfonyStyle($input, $bufferedOutput));

        self::assertStringContainsString('Billing: your Claude subscription (pro plan)', (string) preg_replace('/\s+/', ' ', $bufferedOutput->fetch()));
    }

    /**
     * @throws RunRefusedException
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_cli_agent_report_names_the_plan_the_run_checked_it_bills(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $unpricedModelBudgetGuard = $this->getPrivateService($kernel, UnpricedModelBudgetGuardInterface::class);
        self::assertInstanceOf(UnpricedModelBudgetGuardInterface::class, $unpricedModelBudgetGuard);
        $htmlReportRenderer = $this->getPrivateService($kernel, HtmlReportRenderer::class);
        self::assertInstanceOf(HtmlReportRenderer::class, $htmlReportRenderer);
        $input = new ArrayInput([]);
        $input->setInteractive(false);

        $unpricedModelBudgetGuard->permitsRun($input, new SymfonyStyle($input, new BufferedOutput()));

        self::assertStringContainsString('<dd>billed to your Claude subscription (pro plan)</dd>', $htmlReportRenderer->render(AuditReport::fromContext(AuditContext::forProject($this->tmpDir), AuditCost::of(100, 50, 0.0, 'claude-opus-5-5'))));
    }

    /**
     * @throws RunRefusedException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_cli_agent_run_says_the_subscription_is_not_priced_per_call(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $unpricedModelBudgetGuard = $this->getPrivateService($kernel, UnpricedModelBudgetGuardInterface::class);
        self::assertInstanceOf(UnpricedModelBudgetGuardInterface::class, $unpricedModelBudgetGuard);
        $input = new ArrayInput([]);
        $input->setInteractive(false);

        $bufferedOutput = new BufferedOutput();
        $unpricedModelBudgetGuard->permitsRun($input, new SymfonyStyle($input, $bufferedOutput));

        self::assertStringContainsString(', not priced per call', (string) preg_replace('/[\s!]+/', ' ', $bufferedOutput->fetch()));
    }

    /**
     * @throws RunRefusedException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_budgeted_cli_agent_run_is_refused_naming_the_budget(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'audit' => ['budget' => ['max_cost_usd' => 5.0]], 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $unpricedModelBudgetGuard = $this->getPrivateService($kernel, UnpricedModelBudgetGuardInterface::class);
        self::assertInstanceOf(UnpricedModelBudgetGuardInterface::class, $unpricedModelBudgetGuard);
        $input = new ArrayInput([]);
        $input->setInteractive(false);

        $bufferedOutput = new BufferedOutput();
        $permitted = $unpricedModelBudgetGuard->permitsRun($input, new SymfonyStyle($input, $bufferedOutput));

        self::assertSame([false, true], [$permitted, str_contains((string) preg_replace('/[\s!]+/', ' ', $bufferedOutput->fetch()), 'A subscription is not priced per call, so the cost budget cannot hold.')]);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_claude_code_cli_its_cli_agent_names_runs_a_full_claude_model_id(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5-5', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        self::assertSame('OK', $llmClient->complete('sys', 'usr')->content());
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_claude_code_cli_its_cli_agent_names_runs_at_the_configured_effort(): void
    {
        $kernel = $this->boot(['model' => 'opus', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->argumentRecordingClaudeCli(), 'effort' => 'high']], registerPlatform: false);
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);
        $llmClient->complete('sys', 'usr');

        self::assertStringContainsString("--effort\0high\0", (string) file_get_contents($this->tmpDir.'/claude-arguments'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_audit_on_the_ollama_platform_of_the_application_names_the_models_its_server_has_not_pulled(): void
    {
        $kernel = $this->boot(['model' => 'qwen9'], registerPlatform: false, registerHostServices: $this->servedBy('ollama'));

        self::assertInstanceOf(PulledModelNotice::class, (new ReflectionProperty(AuditCommand::class, 'pulledModelNotice'))->getValue($this->getPrivateService($kernel, AuditCommand::class)));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_audit_names_no_newer_release_once_notify_new_models_is_off(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5', 'notify_new_models' => false]);

        self::assertNull((new ReflectionProperty(AuditCommand::class, 'newerModelNotice'))->getValue($this->getPrivateService($kernel, AuditCommand::class)));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_audit_names_newer_releases_of_the_configured_models_by_default(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5']);

        self::assertInstanceOf(ThrottledNewerModelNotice::class, (new ReflectionProperty(AuditCommand::class, 'newerModelNotice'))->getValue($this->getPrivateService($kernel, AuditCommand::class)));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_audit_names_only_newer_claude_models_the_bridge_runs(): void
    {
        $kernel = $this->boot(['model' => 'claude-opus-5']);
        $newerModelNotice = (new ReflectionProperty(AuditCommand::class, 'newerModelNotice'))->getValue($this->getPrivateService($kernel, AuditCommand::class));
        self::assertInstanceOf(ThrottledNewerModelNotice::class, $newerModelNotice);
        $newerModelFinder = (new ReflectionProperty(ThrottledNewerModelNotice::class, 'newerModelFinder'))->getValue($newerModelNotice);
        self::assertInstanceOf(ModelsDevNewerModelFinder::class, $newerModelFinder);

        self::assertInstanceOf(AnthropicBridgeModels::class, (new ReflectionProperty(ModelsDevNewerModelFinder::class, 'runnableModels'))->getValue($newerModelFinder));
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_calls_to_the_platform_of_the_application_are_streamed(): void
    {
        $kernel = $this->boot(['model' => 'claude-sonnet-4-5'], registerPlatform: false, registerHostServices: $this->servedBy('anthropic'));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        self::assertSame(['[]', true], [$llmClient->complete('sys', 'usr')->content(), OptionsRecordingPlatform::$lastOptions['stream'] ?? false]);
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_calls_to_a_cli_agent_are_not_streamed(): void
    {
        $kernel = $this->boot(['model' => 'opus', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false, registerHostServices: $this->servedBy('anthropic'));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        self::assertSame('OK', $llmClient->complete('sys', 'usr')->content());
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_auditor_leaves_the_platform_of_the_application_to_the_application_when_it_runs_on_a_cli(): void
    {
        $kernel = $this->boot(['model' => 'opus', 'cli_agent' => ['platform' => 'claudecode', 'cli_binary' => $this->fakeClaudeCli()]]);
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $platform = $this->getPrivateService($kernel, PlatformInterface::class);
        self::assertInstanceOf(PlatformInterface::class, $platform);

        self::assertSame(['OK', 'stub-response'], [$llmClient->complete('sys', 'usr')->content(), $platform->invoke('model', 'usr')->asText()]);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_offline_only_run_refuses_the_cli_agent_its_configuration_names(): void
    {
        $this->expectException(NonLocalPlatformEndpointException::class);
        $this->expectExceptionMessageContaining('privacy.offline_only is enabled, but "codex" runs a coding agent\'s CLI');

        $this->boot(['model' => 'opus', 'privacy' => ['offline_only' => true], 'cli_agent' => ['platform' => 'codex', 'cli_binary' => $this->fakeClaudeCli()]], registerPlatform: false);
    }

    public function test_the_auditor_asks_a_cli_for_json_answers_since_the_cli_cannot_carry_its_tools(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'opus', 'cli_agent' => ['platform' => 'codex']]);

        self::assertSame(
            [false, false, false, false],
            [
                $containerBuilder->getParameter('symfony_security_auditor.audit.tools_enabled'),
                $containerBuilder->getParameter('symfony_security_auditor.audit.structured_collection'),
                $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_tools_enabled'),
                $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_structured_collection'),
            ],
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function platformsWithoutAJsonObjectModeCases(): iterable
    {
        yield 'Anthropic' => ['anthropic', 'claude-sonnet-4-5'];
        yield 'Bedrock' => ['bedrock', 'anthropic.claude-sonnet-4-5-20250929-v1:0'];
    }

    /**
     * @throws LLMProviderException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_provider_json_mode_still_sends_a_json_object_response_format_to_a_claude_model_a_gateway_serves(): void
    {
        $kernel = $this->boot(['model' => 'anthropic/claude-sonnet-4.5', 'provider_json_mode' => true], registerPlatform: false, registerHostServices: $this->servedBy('openrouter'));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $llmClient->complete('sys', 'usr');

        self::assertSame(['type' => 'json_object'], OptionsRecordingPlatform::$lastOptions['response_format']);
    }

    public function test_bundle_registers_the_pass_publishing_the_platform_pricing_reads(): void
    {
        $containerBuilder = new ContainerBuilder();

        (new SymfonySecurityAuditorBundle())->build($containerBuilder);

        self::assertCount(1, array_filter(
            $containerBuilder->getCompilerPassConfig()->getBeforeOptimizationPasses(),
            static fn (CompilerPassInterface $compilerPass): bool => $compilerPass instanceof PricingPlatformPass,
        ));
    }

    public function test_bundle_default_model_is_claude_opus_5_5(): void
    {
        $containerBuilder = $this->loadParameters([]);

        self::assertSame('claude-opus-5-5', $containerBuilder->getParameter('symfony_security_auditor.attacker_model'));
        self::assertSame('claude-opus-5-5', $containerBuilder->getParameter('symfony_security_auditor.reviewer_model'));
    }

    public function test_bundle_default_model_is_one_the_anthropic_bridge_serves(): void
    {
        $defaultModel = $this->loadParameters([])->getParameter('symfony_security_auditor.attacker_model');

        self::assertIsString($defaultModel);
        self::assertNotSame('', $defaultModel);
        self::assertSame($defaultModel, (new AnthropicModelCatalog())->getModel($defaultModel)->getName());
    }

    public function test_bundle_uses_shared_model_for_both_agents_when_split_overrides_omitted(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'claude-opus']);

        self::assertSame('claude-opus', $containerBuilder->getParameter('symfony_security_auditor.attacker_model'));
        self::assertSame('claude-opus', $containerBuilder->getParameter('symfony_security_auditor.reviewer_model'));
    }

    public function test_bundle_honors_split_model_overrides(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'claude-haiku',
            'attacker_model' => 'claude-opus',
            'reviewer_model' => 'claude-sonnet',
        ]);

        self::assertSame('claude-opus', $containerBuilder->getParameter('symfony_security_auditor.attacker_model'));
        self::assertSame('claude-sonnet', $containerBuilder->getParameter('symfony_security_auditor.reviewer_model'));
    }

    public function test_bundle_defaults_max_output_tokens_to_4096_for_both_agents(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(4096, $containerBuilder->getParameter('symfony_security_auditor.attacker_max_output_tokens'));
        self::assertSame(4096, $containerBuilder->getParameter('symfony_security_auditor.reviewer_max_output_tokens'));
    }

    public function test_bundle_honors_split_max_output_tokens_overrides(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'attacker_max_output_tokens' => 8192,
            'reviewer_max_output_tokens' => 2048,
        ]);

        self::assertSame(8192, $containerBuilder->getParameter('symfony_security_auditor.attacker_max_output_tokens'));
        self::assertSame(2048, $containerBuilder->getParameter('symfony_security_auditor.reviewer_max_output_tokens'));
    }

    public function test_bundle_max_output_tokens_falls_back_to_shared_cap_when_overrides_omitted(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'max_output_tokens' => 6000,
        ]);

        self::assertSame(6000, $containerBuilder->getParameter('symfony_security_auditor.attacker_max_output_tokens'));
        self::assertSame(6000, $containerBuilder->getParameter('symfony_security_auditor.reviewer_max_output_tokens'));
    }

    public function test_the_budget_guard_checks_pricing_for_the_escalation_cheap_model_too(): void
    {
        $containerBuilder = $this->loadParameters([
            'attacker_model' => 'gpt-4o',
            'reviewer_model' => 'gpt-4o-mini',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-3.5-turbo']],
        ]);

        self::assertSame(
            ['gpt-4o', 'gpt-4o-mini', 'gpt-3.5-turbo'],
            $containerBuilder->getParameter('symfony_security_auditor.audit.models_requiring_pricing'),
        );
    }

    public function test_the_budget_guard_checks_only_the_distinct_configured_models_without_escalation(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(
            ['gpt-4o'],
            $containerBuilder->getParameter('symfony_security_auditor.audit.models_requiring_pricing'),
        );
    }

    /**
     * @return iterable<string, array{class-string}>
     */
    public static function astParsingParsers(): iterable
    {
        yield 'controller access control' => [PhpParserControllerAccessControlParser::class];
        yield 'form binding' => [PhpParserFormBindingParser::class];
        yield 'voter capability' => [PhpParserVoterCapabilityParser::class];
    }

    /**
     * @param class-string $parserClass
     */
    #[DataProvider('astParsingParsers')]
    public function test_bundle_hands_each_ast_parsing_parser_the_nesting_guard_that_logs_through_the_logger(string $parserClass): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);
        (new ResolveClassPass())->process($containerBuilder);
        (new AutowirePass(false))->process($containerBuilder);

        $guardArguments = $containerBuilder->getDefinition(NestingDepthGuard::class)->getArguments();
        self::assertCount(1, $guardArguments);
        self::assertInstanceOf(Reference::class, $guardArguments[0]);
        self::assertSame('logger', (string) $guardArguments[0]);
        $guardArgument = $containerBuilder->getDefinition($parserClass)->getArgument('nestingDepthGuard');
        self::assertInstanceOf(TypedReference::class, $guardArgument);
        self::assertSame(NestingDepthGuard::class, (string) $guardArgument);
    }

    public function test_bundle_defers_composer_audit_until_the_run_sets_the_audited_project_path(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(DeferredAdvisoryDatabase::class, (string) $containerBuilder->getAlias(AdvisoryDatabaseInterface::class));
        $definition = $containerBuilder->getDefinition(DeferredAdvisoryDatabase::class);
        $pathArgument = $definition->getArgument(1);
        self::assertInstanceOf(Reference::class, $pathArgument);
        self::assertSame(AuditedProjectPathHolder::class, (string) $pathArgument);
    }

    public function test_offline_only_replaces_the_advisory_feed_with_an_empty_local_one(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'privacy' => ['offline_only' => true]]);

        self::assertSame(InMemoryAdvisoryDatabase::class, (string) $containerBuilder->getAlias(AdvisoryDatabaseInterface::class));
    }

    /**
     * @param array<string, mixed> $bundleConfig
     */
    #[DataProvider('modelSettingsOfTheClients')]
    public function test_each_client_names_the_setting_its_model_comes_from(array $bundleConfig, string $clientId, ModelSetting $expectedModelSetting): void
    {
        $platformBinding = $this->loadParameters($bundleConfig)->getDefinition($clientId)->getArgument(0);

        self::assertInstanceOf(Definition::class, $platformBinding);
        self::assertSame($expectedModelSetting, $platformBinding->getArgument(5));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, ModelSetting}>
     */
    public static function modelSettingsOfTheClients(): iterable
    {
        $escalation = ['audit' => ['escalation' => ['enabled' => true]]];

        yield 'the attacker on model' => [['model' => 'm'], 'security_auditor.attacker_client', ModelSetting::Model];
        yield 'the attacker on attacker_model' => [['model' => 'm', 'attacker_model' => 'a'], 'security_auditor.attacker_client', ModelSetting::AttackerModel];
        yield 'the reviewer on model' => [['model' => 'm', 'attacker_model' => 'a'], 'security_auditor.reviewer_client', ModelSetting::Model];
        yield 'the reviewer on reviewer_model' => [['model' => 'm', 'reviewer_model' => 'r'], 'security_auditor.reviewer_client', ModelSetting::ReviewerModel];
        yield 'the cheap pass on cheap_model' => [['model' => 'm', 'reviewer_model' => 'r', 'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'c']]], 'security_auditor.cheap_attacker_client', ModelSetting::CheapModel];
        yield 'the cheap pass on reviewer_model' => [['model' => 'm', 'reviewer_model' => 'r', ...$escalation], 'security_auditor.cheap_attacker_client', ModelSetting::ReviewerModel];
        yield 'the cheap pass on model' => [['model' => 'm', ...$escalation], 'security_auditor.cheap_attacker_client', ModelSetting::Model];
    }

    public function test_bundle_does_not_register_escalation_services_by_default(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertFalse($containerBuilder->hasDefinition(EscalatingAttackerAgent::class));
        self::assertFalse($containerBuilder->hasDefinition('security_auditor.cheap_attacker'));
        self::assertFalse($containerBuilder->hasDefinition('security_auditor.cheap_attacker_client'));
    }

    public function test_bundle_registers_escalation_services_and_aliases_the_attacker_agent_when_enabled(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => [
                'escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini'],
                'tools_enabled' => false,
                'max_tool_iterations' => 7,
                'static_prescan' => ['lean_mode' => true],
                'structured_collection' => false,
                'attacker_max_concurrent' => 3,
            ],
        ]);

        self::assertTrue($containerBuilder->hasDefinition('security_auditor.cheap_attacker_client'));
        self::assertTrue($containerBuilder->hasDefinition('security_auditor.cheap_attacker'));
        self::assertTrue($containerBuilder->hasDefinition(EscalatingAttackerAgent::class));
        self::assertTrue($containerBuilder->hasAlias(AttackerAgentInterface::class));
        self::assertSame(EscalatingAttackerAgent::class, (string) $containerBuilder->getAlias(AttackerAgentInterface::class));
        $cheapAttackerDefinition = $containerBuilder->getDefinition('security_auditor.cheap_attacker');

        $cheapAttackerLlmCollaborators = $cheapAttackerDefinition->getArgument(0);
        self::assertInstanceOf(Definition::class, $cheapAttackerLlmCollaborators);
        self::assertSame(AttackerLlmCollaborators::class, $cheapAttackerLlmCollaborators->getClass());
        $cheapAttackerClientArgument = $cheapAttackerLlmCollaborators->getArgument(0);
        self::assertInstanceOf(Reference::class, $cheapAttackerClientArgument);
        self::assertSame('security_auditor.cheap_attacker_client', (string) $cheapAttackerClientArgument);

        $cheapAttackerAnalysisSettings = $cheapAttackerDefinition->getArgument(2);
        self::assertInstanceOf(Definition::class, $cheapAttackerAnalysisSettings);
        self::assertSame(AttackerAnalysisSettings::class, $cheapAttackerAnalysisSettings->getClass());
        self::assertSame(
            [false, 7, true, false, 3],
            $containerBuilder->getParameterBag()->resolveValue($cheapAttackerAnalysisSettings->getArguments()),
        );

        $escalatingAttackerFirstArgument = $containerBuilder->getDefinition(EscalatingAttackerAgent::class)->getArgument(0);
        self::assertInstanceOf(Reference::class, $escalatingAttackerFirstArgument);
        self::assertSame('security_auditor.cheap_attacker', (string) $escalatingAttackerFirstArgument);
    }

    public function test_bundle_gives_the_cost_estimate_the_prompt_builder_and_the_mapping_stage_of_a_real_run(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        $arguments = $containerBuilder->getDefinition(EstimateAuditCostUseCase::class)->getArguments();

        self::assertEquals(new Reference(AttackerPromptBuilderInterface::class), $arguments[16]);
        self::assertEquals(new Reference(MappingStage::class), $arguments[17]);
    }

    public function test_bundle_wires_escalation_attacker_agent_from_the_same_argument_shape_as_the_primary_one(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']],
        ]);

        $primaryArguments = $containerBuilder->getDefinition(AttackerAgent::class)->getArguments();
        $escalationArguments = $containerBuilder->getDefinition('security_auditor.cheap_attacker')->getArguments();

        self::assertCount(4, $primaryArguments);
        self::assertCount(4, $escalationArguments);

        self::assertInstanceOf(Definition::class, $primaryArguments[0]);
        self::assertInstanceOf(Definition::class, $escalationArguments[0]);
        self::assertSame($primaryArguments[0]->getClass(), $escalationArguments[0]->getClass());
        self::assertEquals(
            \array_slice($primaryArguments[0]->getArguments(), 1),
            \array_slice($escalationArguments[0]->getArguments(), 1),
        );

        self::assertInstanceOf(Definition::class, $primaryArguments[1]);
        self::assertInstanceOf(Definition::class, $escalationArguments[1]);
        self::assertSame($primaryArguments[1]->getClass(), $escalationArguments[1]->getClass());
        self::assertEquals(
            \array_slice($primaryArguments[1]->getArguments(), 1),
            \array_slice($escalationArguments[1]->getArguments(), 1),
        );
        self::assertEquals($primaryArguments[2], $escalationArguments[2]);
        self::assertEquals($primaryArguments[3], $escalationArguments[3]);
    }

    public function test_bundle_gives_the_cheap_attacker_its_own_cache_so_cheap_results_never_reach_the_primary_attacker(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']],
        ]);

        $cheapCacheDefinition = $containerBuilder->getDefinition('security_auditor.cheap_attacker_cache');
        self::assertSame(FilesystemAttackerCache::class, $cheapCacheDefinition->getClass());
        self::assertSame(
            '%symfony_security_auditor.cache.cheap_attacker_key_salt%',
            $cheapCacheDefinition->getArgument(3),
        );

        $cheapScanCollaborators = $containerBuilder->getDefinition('security_auditor.cheap_attacker')->getArgument(1);
        self::assertInstanceOf(Definition::class, $cheapScanCollaborators);
        $cheapCacheReference = $cheapScanCollaborators->getArgument(0);
        self::assertInstanceOf(Reference::class, $cheapCacheReference);
        self::assertSame('security_auditor.cheap_attacker_cache', (string) $cheapCacheReference);
    }

    public function test_bundle_aliases_the_cheap_attacker_cache_to_the_null_cache_when_caching_is_disabled(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']],
            'cache' => ['enabled' => false],
        ]);

        self::assertTrue($containerBuilder->hasAlias('security_auditor.cheap_attacker_cache'));
        self::assertSame(NullAttackerCache::class, (string) $containerBuilder->getAlias('security_auditor.cheap_attacker_cache'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_escalating_attacker_agent_when_escalation_enabled(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']],
        ]);

        self::assertInstanceOf(EscalatingAttackerAgent::class, $this->getPrivateService($kernel, AttackerAgentInterface::class));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_max_output_tokens_below_one(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'max_output_tokens' => 0]);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_empty_model(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => '']);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_empty_attacker_model(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'attacker_model' => '']);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_empty_reviewer_model(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'reviewer_model' => '']);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_empty_escalation_cheap_model(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => '']]]);
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('modelKeysSetToANumber')]
    public function test_bundle_refuses_a_model_key_set_to_a_number_with_a_configuration_error_naming_it(array $config, string $path): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageContaining(\sprintf('Invalid type for path "%s". Expected "string", but got "int".', $path));

        $this->loadParameters([...['model' => 'gpt-4o'], ...$config]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function modelKeysSetToANumber(): iterable
    {
        yield 'model' => [['model' => 5], 'symfony_security_auditor.model'];
        yield 'attacker_model' => [['attacker_model' => 5], 'symfony_security_auditor.attacker_model'];
        yield 'reviewer_model' => [['reviewer_model' => 5], 'symfony_security_auditor.reviewer_model'];
        yield 'audit.escalation.cheap_model' => [['audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 5]]], 'symfony_security_auditor.audit.escalation.cheap_model'];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('textKeysSetToNoText')]
    public function test_bundle_refuses_a_text_key_set_to_no_text_with_a_configuration_error_naming_it(array $config, string $path, string $type): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageContaining(\sprintf('Invalid type for path "%s". Expected "string", but got "%s".', $path, $type));

        $this->loadParameters([...['model' => 'gpt-4o'], ...$config]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function textKeysSetToNoText(): iterable
    {
        yield 'cache.dir set to null' => [['cache' => ['dir' => null]], 'symfony_security_auditor.cache.dir', 'null'];
        yield 'audit.baseline set to a switch' => [['audit' => ['baseline' => true]], 'symfony_security_auditor.audit.baseline', 'bool'];
        yield 'audit.output set to a number' => [['audit' => ['output' => 5]], 'symfony_security_auditor.audit.output', 'int'];
        yield 'audit.report_path_prefix set to a number' => [['audit' => ['report_path_prefix' => 123]], 'symfony_security_auditor.audit.report_path_prefix', 'int'];
        yield 'the instructions of a custom skill set to a number' => [['audit' => ['custom_skills' => ['pricing' => ['file_type' => 'controller', 'instructions' => 5]]]], 'symfony_security_auditor.audit.custom_skills.pricing.instructions', 'int'];
    }

    public function test_bundle_accepts_a_null_attacker_model_falling_back_to_model(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'attacker_model' => null]);

        self::assertSame('gpt-4o', $containerBuilder->getParameter('symfony_security_auditor.attacker_model'));
    }

    public function test_bundle_defaults_structured_collection_to_true_so_provider_validates_findings(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.structured_collection'));
    }

    public function test_bundle_propagates_structured_collection_opt_out_to_parameter(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['structured_collection' => false],
        ]);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.structured_collection'));
    }

    public function test_bundle_defaults_reviewer_structured_collection_to_true(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_structured_collection'));
    }

    public function test_bundle_propagates_reviewer_structured_collection_opt_out_to_parameter(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_structured_collection' => false],
        ]);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_structured_collection'));
    }

    public function test_bundle_defaults_stable_system_prompt_to_true(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.stable_system_prompt'));
    }

    public function test_bundle_propagates_stable_system_prompt_opt_in_to_parameter(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['stable_system_prompt' => true],
        ]);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.stable_system_prompt'));
    }

    public function test_bundle_propagates_scan_config_to_parameters(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'scan' => [
                'included_paths' => ['src', 'app'],
                'respect_gitignore' => false,
                'max_file_size_kb' => 1024,
            ],
        ]);

        self::assertSame(['src', 'app'], $containerBuilder->getParameter('symfony_security_auditor.scan.included_paths'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.scan.respect_gitignore'));
        self::assertSame(1024, $containerBuilder->getParameter('symfony_security_auditor.scan.max_file_size_kb'));
    }

    public function test_bundle_lists_no_tracked_ignored_files_by_default(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.scan.respect_gitignore'));
        self::assertFalse($containerBuilder->hasDefinition(GitTrackedIgnoredFiles::class));
    }

    #[DataProvider('trackedIgnoredSettings')]
    public function test_bundle_lists_the_tracked_ignored_files_only_when_gitignore_is_respected_and_they_are_asked_for(bool $respectGitignore, bool $includeTrackedIgnored, bool $listed): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'scan' => ['respect_gitignore' => $respectGitignore, 'include_tracked_ignored' => $includeTrackedIgnored],
        ]);

        self::assertSame($listed, $containerBuilder->hasDefinition(GitTrackedIgnoredFiles::class));
    }

    /** @return iterable<string, array{bool, bool, bool}> */
    public static function trackedIgnoredSettings(): iterable
    {
        yield 'gitignore respected and the tracked files asked for' => [true, true, true];
        yield 'gitignore respected, the tracked files not asked for' => [true, false, false];
        yield 'gitignore not respected, the tracked files asked for' => [false, true, false];
        yield 'gitignore not respected, the tracked files not asked for' => [false, false, false];
    }

    public function test_bundle_rejects_a_tracked_ignored_files_opt_in_that_is_not_a_boolean(): void
    {
        $this->expectException(InvalidTypeException::class);

        $this->loadParameters(['model' => 'gpt-4o', 'scan' => ['include_tracked_ignored' => 'yes']]);
    }

    /**
     * @param array<string, bool> $scan
     */
    #[DataProvider('dotfilesSettings')]
    public function test_bundle_registers_the_dot_files_opt_in(array $scan, bool $includeDotfiles): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'scan' => $scan]);

        self::assertSame($includeDotfiles, $containerBuilder->getParameter('symfony_security_auditor.scan.include_dotfiles'));
    }

    /** @return iterable<string, array{array<string, bool>, bool}> */
    public static function dotfilesSettings(): iterable
    {
        yield 'left out by default' => [[], false];
        yield 'asked for' => [['include_dotfiles' => true], true];
    }

    public function test_bundle_defaults_scan_included_paths_to_symfony_skeleton(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(
            ['src', 'config', 'templates', 'public/index.php', '.env', '.env.local', '.env.dev', '.env.test', '.env.prod', '.env.dist'],
            $containerBuilder->getParameter('symfony_security_auditor.scan.included_paths'),
        );
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_configured_scan_included_paths_scope_the_show_scanned_listing_end_to_end(): void
    {
        mkdir($this->tmpDir.'/src/Controller/Admin', 0o777, true);
        mkdir($this->tmpDir.'/src/Service', 0o777, true);
        file_put_contents($this->tmpDir.'/src/Controller/HomeController.php', '<?php class HomeController {}');
        file_put_contents($this->tmpDir.'/src/Controller/Admin/DashboardController.php', '<?php class DashboardController {}');
        file_put_contents($this->tmpDir.'/src/Service/PaymentService.php', '<?php class PaymentService {}');

        $kernel = $this->boot(['model' => 'gpt-4o', 'scan' => ['included_paths' => ['src/Controller']]]);
        $auditCommand = $this->getPrivateService($kernel, AuditCommand::class);
        self::assertInstanceOf(AuditCommand::class, $auditCommand);

        $commandTester = new CommandTester($auditCommand);
        $exitCode = $commandTester->execute([
            'project-path' => $this->tmpDir,
            '--show-scanned' => true,
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $display = $commandTester->getDisplay();
        self::assertStringContainsString('src/Controller/HomeController.php', $display);
        self::assertStringContainsString('src/Controller/Admin/DashboardController.php', $display);
        self::assertStringNotContainsString('PaymentService.php', $display);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_file_git_tracks_although_gitignore_matches_it_stays_out_of_the_scan_by_default_end_to_end(): void
    {
        $this->commitAnIgnoredFileAndAnotherOne();

        $display = $this->showScanned($this->boot(['model' => 'gpt-4o']));

        self::assertStringContainsString('src/Ok.php', $display);
        self::assertStringNotContainsString('src/Evil.php', $display);
    }

    /**
     * @param array<string, bool> $scan
     */
    #[DataProvider('dotfilesSettings')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_dot_file_joins_the_scan_only_when_asked_to_end_to_end(array $scan, bool $includeDotfiles): void
    {
        $filesystem = new Filesystem();
        $filesystem->dumpFile($this->tmpDir.'/src/Controller/AdminController.php', "<?php\nrequire __DIR__.'/.helpers.php';\n");
        $filesystem->dumpFile($this->tmpDir.'/src/Controller/.helpers.php', '<?php function q() {}');

        $display = $this->showScanned($this->boot(['model' => 'gpt-4o', 'scan' => $scan]));

        self::assertStringContainsString('src/Controller/AdminController.php', $display);
        self::assertSame($includeDotfiles, str_contains($display, 'src/Controller/.helpers.php'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_show_scanned_since_lists_the_controllers_the_since_closure_adds_end_to_end(): void
    {
        $filesystem = new Filesystem();
        $filesystem->dumpFile($this->tmpDir.'/src/Security/PostVoter.php', "<?php\nnamespace App\\Security;\nuse Symfony\\Component\\Security\\Core\\Authorization\\Voter\\Voter;\nclass PostVoter extends Voter\n{\n    public const EDIT = 'POST_EDIT';\n    protected function supports(string \$attribute, mixed \$subject): bool { return self::EDIT === \$attribute; }\n}\n");
        $filesystem->dumpFile($this->tmpDir.'/src/Controller/PostController.php', "<?php\nnamespace App\\Controller;\nuse App\\Security\\PostVoter;\nuse Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;\nuse Symfony\\Component\\Routing\\Attribute\\Route;\nuse Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;\nclass PostController extends AbstractController\n{\n    #[Route('/post/{id}/edit')]\n    #[IsGranted(PostVoter::EDIT)]\n    public function edit() { return 1; }\n}\n");
        (new Process(['git', 'init', '--quiet', $this->tmpDir]))->mustRun();
        (new Process(['git', 'add', 'src'], $this->tmpDir))->mustRun();
        (new Process(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '--quiet', '-m', 'init'], $this->tmpDir))->mustRun();
        $filesystem->appendToFile($this->tmpDir.'/src/Security/PostVoter.php', "// changed\n");

        $auditCommand = $this->getPrivateService($this->boot(['model' => 'gpt-4o', 'audit' => ['since_closure' => 'direct']]), AuditCommand::class);
        self::assertInstanceOf(AuditCommand::class, $auditCommand);
        $commandTester = new CommandTester($auditCommand);
        self::assertSame(Command::SUCCESS, $commandTester->execute(['project-path' => $this->tmpDir, '--show-scanned' => true, '--since' => 'HEAD']));

        self::assertStringContainsString('src/Security/PostVoter.php', $commandTester->getDisplay());
        self::assertStringContainsString('src/Controller/PostController.php', $commandTester->getDisplay());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_file_git_tracks_although_gitignore_matches_it_joins_the_scan_when_asked_to_end_to_end(): void
    {
        $this->commitAnIgnoredFileAndAnotherOne();

        $display = $this->showScanned($this->boot(['model' => 'gpt-4o', 'scan' => ['include_tracked_ignored' => true]]));

        self::assertStringContainsString('src/Ok.php', $display);
        self::assertStringContainsString('src/Evil.php', $display);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_unlimited_audit_budget_when_both_caps_omitted(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        $auditBudget = $this->getPrivateService($kernel, AuditBudget::class);
        self::assertInstanceOf(AuditBudget::class, $auditBudget);
        self::assertTrue($auditBudget->isUnlimited());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_token_only_audit_budget(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['budget' => ['max_tokens' => 50_000]],
        ]);

        $auditBudget = $this->getPrivateService($kernel, AuditBudget::class);
        self::assertInstanceOf(AuditBudget::class, $auditBudget);
        self::assertSame(50_000, $auditBudget->maxTokens());
        self::assertNull($auditBudget->maxCostUsd());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_cost_only_audit_budget(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['budget' => ['max_cost_usd' => 2.5]],
        ]);

        $auditBudget = $this->getPrivateService($kernel, AuditBudget::class);
        self::assertInstanceOf(AuditBudget::class, $auditBudget);
        self::assertNull($auditBudget->maxTokens());
        self::assertSame(2.5, $auditBudget->maxCostUsd());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_both_caps_audit_budget(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['budget' => ['max_tokens' => 10_000, 'max_cost_usd' => 1.0]],
        ]);

        $auditBudget = $this->getPrivateService($kernel, AuditBudget::class);
        self::assertInstanceOf(AuditBudget::class, $auditBudget);
        self::assertSame(10_000, $auditBudget->maxTokens());
        self::assertSame(1.0, $auditBudget->maxCostUsd());
    }

    public function test_bundle_propagates_audit_retry_config_to_parameters(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => [
                'retry' => [
                    'max_attempts' => 5,
                    'initial_delay_ms' => 250,
                    'backoff_multiplier' => 1.5,
                    'jitter_ratio' => 0.1,
                ],
            ],
        ]);

        self::assertSame(5, $containerBuilder->getParameter('symfony_security_auditor.audit.retry.max_attempts'));
        self::assertSame(250, $containerBuilder->getParameter('symfony_security_auditor.audit.retry.initial_delay_ms'));
        self::assertSame(1.5, $containerBuilder->getParameter('symfony_security_auditor.audit.retry.backoff_multiplier'));
        self::assertSame(0.1, $containerBuilder->getParameter('symfony_security_auditor.audit.retry.jitter_ratio'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_audit_retry_max_attempts_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['retry' => ['max_attempts' => 0]]]);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_audit_retry_backoff_multiplier_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['retry' => ['backoff_multiplier' => 0.5]]]);
    }

    public function test_bundle_propagates_audit_config_to_parameters(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => [
                'max_iterations' => 5,
                'min_confidence' => 0.75,
                'reviewer_batch_size' => 3,
                'tools_enabled' => false,
                'max_tool_iterations' => 7,
            ],
        ]);

        self::assertSame(5, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
        self::assertSame(0.75, $containerBuilder->getParameter('symfony_security_auditor.audit.min_confidence'));
        self::assertSame(3, $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_batch_size'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.tools_enabled'));
        self::assertSame(7, $containerBuilder->getParameter('symfony_security_auditor.audit.max_tool_iterations'));
    }

    public function test_bundle_propagates_cache_config_to_parameters(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'cache' => [
                'enabled' => false,
                'dir' => '/custom/cache/path',
            ],
        ]);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.cache.enabled'));
        self::assertSame('/custom/cache/path', $containerBuilder->getParameter('symfony_security_auditor.cache.dir'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_accepts_deprecated_prompt_caching_key_and_still_exposes_its_value(): void
    {
        $this->expectUserDeprecationMessageMatches('/The "prompt_caching" option is deprecated and no longer has any effect/');

        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'cache' => [
                'prompt_caching' => false,
            ],
        ]);

        self::assertFalse($kernel->getContainer()->getParameter('symfony_security_auditor.cache.prompt_caching'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_filesystem_attacker_cache_when_cache_enabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => true]]);

        self::assertInstanceOf(FilesystemAttackerCache::class, $this->getPrivateService($kernel, AttackerCacheInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_attacker_cache_when_cache_disabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => false]]);

        self::assertInstanceOf(NullAttackerCache::class, $this->getPrivateService($kernel, AttackerCacheInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_filesystem_reviewer_cache_when_cache_enabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => true]]);

        self::assertInstanceOf(FilesystemReviewerCache::class, $this->getPrivateService($kernel, ReviewerCacheInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_reviewer_cache_when_cache_disabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => false]]);

        self::assertInstanceOf(NullReviewerCache::class, $this->getPrivateService($kernel, ReviewerCacheInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_triage_memory_recorder_when_triage_memory_disabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(NullTriageMemoryRecorder::class, $this->getPrivateService($kernel, TriageMemoryRecorderInterface::class));
        self::assertInstanceOf(ReviewerFeedbackHolder::class, $this->getPrivateService($kernel, ReviewerFeedbackProviderInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_filesystem_triage_memory_store_when_triage_memory_enabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['triage_memory' => true]]);

        self::assertInstanceOf(FilesystemTriageMemoryStore::class, $this->getPrivateService($kernel, TriageMemoryRecorderInterface::class));
        self::assertInstanceOf(CompositeReviewerFeedbackProvider::class, $this->getPrivateService($kernel, ReviewerFeedbackProviderInterface::class));
        self::assertInstanceOf(CompositeReviewerFeedbackProvider::class, $this->getPrivateService($kernel, ReviewerFeedbackSnapshotInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_the_ttl_bounded_advisory_cache_when_cache_enabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => true]]);

        self::assertInstanceOf(LockfileHashedAdvisoryCache::class, $this->getPrivateService($kernel, ComposerAuditRunnerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_bypasses_the_advisory_cache_when_cache_disabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'cache' => ['enabled' => false]]);

        self::assertInstanceOf(IsolatedComposerAuditRunner::class, $this->getPrivateService($kernel, ComposerAuditRunnerInterface::class));
    }

    public function test_bundle_runs_composer_audit_outside_the_audited_project_with_or_without_the_advisory_cache(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'cache' => ['enabled' => true]]);
        $withoutCache = $this->loadParameters(['model' => 'gpt-4o', 'cache' => ['enabled' => false]]);

        $cachedRunner = $containerBuilder->getDefinition(LockfileHashedAdvisoryCache::class)->getArgument(0);
        self::assertInstanceOf(Reference::class, $cachedRunner);
        self::assertSame(IsolatedComposerAuditRunner::class, (string) $cachedRunner);
        self::assertSame(IsolatedComposerAuditRunner::class, (string) $withoutCache->getAlias(ComposerAuditRunnerInterface::class));
        $isolatedRunner = $containerBuilder->getDefinition(IsolatedComposerAuditRunner::class)->getArgument(0);
        self::assertInstanceOf(Reference::class, $isolatedRunner);
        self::assertSame(SymfonyProcessComposerAuditRunner::class, (string) $isolatedRunner);
    }

    public function test_bundle_reviewer_cache_dir_and_salt_derive_from_cache_dir_and_reviewer_model(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'reviewer_model' => 'claude-haiku-4-5-20251001',
            'cache' => ['dir' => '/custom/cache'],
        ]);

        self::assertSame('/custom/cache/reviewer', $containerBuilder->getParameter('symfony_security_auditor.cache.reviewer_dir'));
        self::assertSame(
            \sprintf('claude-haiku-4-5-20251001|reviewer-v%d|prompt-v%d|collect-tool|tools-off|batch-1|max-output-4096', FilesystemReviewerCache::CACHE_VERSION, ReviewerPromptBuilder::PROMPT_VERSION),
            $containerBuilder->getParameter('symfony_security_auditor.cache.reviewer_key_salt'),
        );
    }

    public function test_bundle_reviewer_key_salt_folds_in_reviewer_tools_enabled_and_max_iterations(): void
    {
        $toolsOffSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_tools_enabled' => false],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        $toolsOnSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_tools_enabled' => true, 'reviewer_max_tool_iterations' => 7],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        self::assertIsString($toolsOffSalt);
        self::assertIsString($toolsOnSalt);
        self::assertStringContainsString('tools-off', $toolsOffSalt);
        self::assertStringContainsString('tools-on-7', $toolsOnSalt);
        self::assertNotSame($toolsOffSalt, $toolsOnSalt);
    }

    public function test_bundle_reviewer_key_salt_folds_in_reviewer_batch_size(): void
    {
        $batchOneSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_batch_size' => 1],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        $batchFiveSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_batch_size' => 5],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        self::assertNotSame($batchOneSalt, $batchFiveSalt);
    }

    public function test_bundle_reviewer_key_salt_folds_in_the_structured_collection_mode(): void
    {
        $structuredSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_structured_collection' => true],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        $jsonSalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['reviewer_structured_collection' => false],
        ])->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        self::assertNotSame($structuredSalt, $jsonSalt);
        self::assertIsString($structuredSalt);
        self::assertIsString($jsonSalt);
        self::assertStringContainsString('|collect-tool|', $structuredSalt);
        self::assertStringContainsString('|collect-json|', $jsonSalt);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function toolsScopeKeySaltSegments(): iterable
    {
        yield 'tools on the audited files, by default' => [['tools_enabled' => true, 'max_tool_iterations' => 7, 'reviewer_tools_enabled' => true, 'reviewer_max_tool_iterations' => 3], '|tools-on-7|', '|tools-on-3|'];
        yield 'tools on the audited files, named' => [['tools_enabled' => true, 'max_tool_iterations' => 7, 'reviewer_tools_enabled' => true, 'reviewer_max_tool_iterations' => 3, 'tools_scope' => 'audited'], '|tools-on-7|', '|tools-on-3|'];
        yield 'tools on every scanned file' => [['tools_enabled' => true, 'max_tool_iterations' => 7, 'reviewer_tools_enabled' => true, 'reviewer_max_tool_iterations' => 3, 'tools_scope' => 'scanned'], '|tools-on-7-scanned|', '|tools-on-3-scanned|'];
        yield 'no tools, whatever their scope' => [['tools_enabled' => false, 'reviewer_tools_enabled' => false, 'tools_scope' => 'scanned'], '|tools-off|', '|tools-off|'];
    }

    /**
     * @param array<string, mixed> $audit
     */
    #[DataProvider('toolsScopeKeySaltSegments')]
    public function test_bundle_key_salts_fold_in_the_tools_scope_only_when_the_tools_are_on(array $audit, string $attackerToolsSegment, string $reviewerToolsSegment): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => $audit + ['escalation' => ['enabled' => true]]]);

        foreach (['symfony_security_auditor.cache.key_salt', 'symfony_security_auditor.cache.cheap_attacker_key_salt'] as $attackerSaltParameter) {
            $attackerKeySalt = $containerBuilder->getParameter($attackerSaltParameter);
            self::assertIsString($attackerKeySalt);
            self::assertStringContainsString($attackerToolsSegment, $attackerKeySalt);
        }

        $reviewerKeySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.reviewer_key_salt');
        self::assertIsString($reviewerKeySalt);
        self::assertStringEndsWith(\sprintf('%sbatch-1|max-output-4096', $reviewerToolsSegment), $reviewerKeySalt);
    }

    public function test_bundle_propagates_secret_scrubbing_config_to_parameters(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'scan' => [
                'secret_scrubbing' => [
                    'enabled' => false,
                    'additional_patterns' => ['/CUSTOM-[A-Z]{6}/'],
                ],
            ],
        ]);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.scan.secret_scrubbing.enabled'));
        self::assertSame(['/CUSTOM-[A-Z]{6}/'], $containerBuilder->getParameter('symfony_security_auditor.scan.secret_scrubbing.additional_patterns'));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_regex_secret_scrubber_by_default(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(RegexSecretScrubber::class, $this->getPrivateService($kernel, SecretScrubberInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_secret_scrubber_when_scrubbing_disabled(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'scan' => ['secret_scrubbing' => ['enabled' => false]],
        ]);

        self::assertInstanceOf(NullSecretScrubber::class, $this->getPrivateService($kernel, SecretScrubberInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_regex_static_pre_scanner_by_default(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(RegexStaticPreScanner::class, $this->getPrivateService($kernel, StaticPreScannerInterface::class));
    }

    public function test_bundle_shares_one_memoized_pre_scan_between_the_attacker_and_the_static_findings(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        $decorated = $containerBuilder->getDefinition(MemoizedStaticPreScanner::class)->getArgument(0);
        self::assertInstanceOf(Reference::class, $decorated);
        self::assertSame(StaticPreScannerInterface::class, (string) $decorated);
        $candidatePreScanner = $containerBuilder->getDefinition(CandidateFindingSource::class)->getArgument(0);
        self::assertInstanceOf(Reference::class, $candidatePreScanner);
        self::assertSame(MemoizedStaticPreScanner::class, (string) $candidatePreScanner);
        $attackerScanCollaborators = $containerBuilder->getDefinition(AttackerAgent::class)->getArgument(1);
        self::assertInstanceOf(Definition::class, $attackerScanCollaborators);
        $attackerPreScanner = $attackerScanCollaborators->getArgument(1);
        self::assertInstanceOf(Reference::class, $attackerPreScanner);
        self::assertSame(MemoizedStaticPreScanner::class, (string) $attackerPreScanner);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_static_pre_scanner_when_disabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['static_prescan' => ['enabled' => false]]]);

        self::assertInstanceOf(NullStaticPreScanner::class, $this->getPrivateService($kernel, StaticPreScannerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_the_sarif_importer_around_the_pre_scanner_when_import_sarif_is_configured(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'scan' => ['import_sarif' => ['psalm.sarif']]]);

        self::assertInstanceOf(SarifImportingPreScanner::class, $this->getPrivateService($kernel, StaticPreScannerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_the_sarif_importer_even_when_the_regex_pre_scan_is_disabled(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'scan' => ['import_sarif' => ['psalm.sarif']],
            'audit' => ['static_prescan' => ['enabled' => false]],
        ]);

        self::assertInstanceOf(SarifImportingPreScanner::class, $this->getPrivateService($kernel, StaticPreScannerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_regex_code_slicer_when_enabled(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => true]]]);

        self::assertInstanceOf(RegexCodeSlicer::class, $this->getPrivateService($kernel, CodeSlicerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_code_slicer_by_default(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(NullCodeSlicer::class, $this->getPrivateService($kernel, CodeSlicerInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_composer_audit_advisory_database_as_default_implementation(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(DeferredAdvisoryDatabase::class, $this->getPrivateService($kernel, AdvisoryDatabaseInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_llm_client_alias_to_attacker_client(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(LLMClientInterface::class, $this->getPrivateService($kernel, LLMClientInterface::class));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_custom_llm_client_has_the_usage_it_reports_booked_for_the_report_and_the_budget(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o'], registerHostServices: $this->replaceBothClientsWithAUsageReportingOne(...));

        foreach ([LLMClientInterface::class, 'security_auditor.reviewer_client'] as $clientId) {
            $llmClient = $this->getPrivateService($kernel, $clientId);
            self::assertInstanceOf(LLMClientInterface::class, $llmClient);
            $llmClient->complete('system', 'user');
        }

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertSame([200, 40], [$tokenUsageRecorder->snapshot()->inputTokens(), $tokenUsageRecorder->snapshot()->outputTokens()]);
        $budgetTracker = $this->getPrivateService($kernel, BudgetTracker::class);
        self::assertInstanceOf(BudgetTracker::class, $budgetTracker);
        self::assertSame(240, $budgetTracker->tokensUsed());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function cheapClientReplacements(): iterable
    {
        yield 'the cheap client aliasing the custom client' => [UsageReportingLLMClient::class];
        yield 'the cheap client aliasing the replaced reviewer client' => ['security_auditor.reviewer_client'];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('cheapClientReplacements')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_custom_llm_client_replacing_the_escalation_cheap_client_has_its_usage_booked_once_a_call(string $aliasTarget): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['escalation' => ['enabled' => true]]], registerHostServices: function (ContainerBuilder $containerBuilder) use ($aliasTarget): void {
            $this->replaceBothClientsWithAUsageReportingOne($containerBuilder);
            $containerBuilder->setAlias('security_auditor.cheap_attacker_client', $aliasTarget);
        });

        foreach (['security_auditor.cheap_attacker_client', 'security_auditor.reviewer_client'] as $clientId) {
            $llmClient = $this->getPrivateService($kernel, $clientId);
            self::assertInstanceOf(LLMClientInterface::class, $llmClient);
            $llmClient->complete('system', 'user');
        }

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertSame([200, 40], [$tokenUsageRecorder->snapshot()->inputTokens(), $tokenUsageRecorder->snapshot()->outputTokens()]);
        $budgetTracker = $this->getPrivateService($kernel, BudgetTracker::class);
        self::assertInstanceOf(BudgetTracker::class, $budgetTracker);
        self::assertSame(240, $budgetTracker->tokensUsed());
    }

    /**
     * @throws BudgetExceededException
     * @throws NegativeTokenCountException
     * @throws InvalidTokenUsageException
     * @throws LLMRequestTooLargeException
     * @throws InvalidRetryConfigurationException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_escalation_cheap_client_stays_the_bundled_client_on_the_platform_when_only_the_other_two_are_replaced(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']]], registerHostServices: $this->replaceBothClientsWithAUsageReportingOne(...));
        $llmClient = $this->getPrivateService($kernel, 'security_auditor.cheap_attacker_client');
        self::assertInstanceOf(SymfonyAiLLMClient::class, $llmClient);
        self::assertSame('gpt-4o-mini', $llmClient->model());

        $llmResponse = $llmClient->complete('system', 'user');

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertGreaterThan(0, $llmResponse->inputTokens());
        self::assertSame([$llmResponse->inputTokens(), $llmResponse->outputTokens()], [$tokenUsageRecorder->snapshot()->inputTokens(), $tokenUsageRecorder->snapshot()->outputTokens()]);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_audit_run_notes_the_escalation_cheap_client_still_on_the_platform_when_only_the_other_two_are_replaced(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']]], registerHostServices: $this->replaceBothClientsWithAUsageReportingOne(...));

        self::assertSame(
            ['audit.escalation is enabled and an application client replaces security_auditor.attacker_client and security_auditor.reviewer_client but not security_auditor.cheap_attacker_client: the cheap first pass still runs on the bundled client, which sends the code to the symfony/ai platform with audit.escalation.cheap_model. Replace security_auditor.cheap_attacker_client as well (see docs/extending.md), or set audit.escalation.enabled: false.'],
            $kernel->getContainer()->getParameter('symfony_security_auditor.config_notices'),
        );
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_custom_llm_client_is_stopped_once_it_spends_the_token_budget(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o', 'audit' => ['budget' => ['max_tokens' => 100]]], registerHostServices: $this->replaceBothClientsWithAUsageReportingOne(...));
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(LLMClientInterface::class, $llmClient);

        $this->expectException(BudgetExceededException::class);

        $llmClient->complete('system', 'user');
    }

    /**
     * @throws BudgetExceededException
     * @throws NegativeTokenCountException
     * @throws InvalidTokenUsageException
     * @throws LLMRequestTooLargeException
     * @throws InvalidRetryConfigurationException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_bundled_llm_client_books_its_own_usage_once(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(SymfonyAiLLMClient::class, $llmClient);

        $llmResponse = $llmClient->complete('system', 'user');

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertGreaterThan(0, $llmResponse->inputTokens());
        self::assertSame([$llmResponse->inputTokens(), $llmResponse->outputTokens()], [$tokenUsageRecorder->snapshot()->inputTokens(), $tokenUsageRecorder->snapshot()->outputTokens()]);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_decorator_an_application_wraps_around_the_bundled_client_leaves_its_usage_booked_once(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o'], registerHostServices: static function (ContainerBuilder $containerBuilder): void {
            $containerBuilder->register(PassThroughLLMClient::class, PassThroughLLMClient::class)
                ->setDecoratedService('security_auditor.attacker_client')
                ->setArguments([new Reference('.inner')]);
        });
        $llmClient = $this->getPrivateService($kernel, LLMClientInterface::class);
        self::assertInstanceOf(PassThroughLLMClient::class, $llmClient);

        $llmResponse = $llmClient->complete('system', 'user');

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertGreaterThan(0, $llmResponse->inputTokens());
        self::assertSame($llmResponse->inputTokens(), $tokenUsageRecorder->snapshot()->inputTokens());
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function clientIdsAliasingEachOther(): iterable
    {
        yield 'the reviewer client aliasing the attacker client' => ['security_auditor.attacker_client', 'security_auditor.reviewer_client', 'security_auditor.attacker_client'];
        yield 'the attacker client aliasing the reviewer client' => ['security_auditor.reviewer_client', 'security_auditor.attacker_client', 'security_auditor.reviewer_client'];
        yield 'the reviewer client aliasing the client interface' => ['security_auditor.attacker_client', 'security_auditor.reviewer_client', LLMClientInterface::class];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('clientIdsAliasingEachOther')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_custom_llm_client_both_ids_reach_through_an_alias_is_booked_once_a_call(string $replacedClientId, string $aliasingClientId, string $aliasTarget): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o'], registerHostServices: static function (ContainerBuilder $containerBuilder) use ($replacedClientId, $aliasingClientId, $aliasTarget): void {
            $containerBuilder->register(UsageReportingLLMClient::class, UsageReportingLLMClient::class);
            $containerBuilder->setAlias($replacedClientId, UsageReportingLLMClient::class);
            $containerBuilder->setAlias($aliasingClientId, $aliasTarget);
        });

        foreach (['security_auditor.attacker_client', 'security_auditor.reviewer_client'] as $clientId) {
            $llmClient = $this->getPrivateService($kernel, $clientId);
            self::assertInstanceOf(LLMClientInterface::class, $llmClient);
            $llmClient->complete('system', 'user');
        }

        $tokenUsageRecorder = $this->getPrivateService($kernel, TokenUsageRecorder::class);
        self::assertInstanceOf(TokenUsageRecorder::class, $tokenUsageRecorder);
        self::assertSame([200, 40], [$tokenUsageRecorder->snapshot()->inputTokens(), $tokenUsageRecorder->snapshot()->outputTokens()]);
    }

    private function replaceBothClientsWithAUsageReportingOne(ContainerBuilder $containerBuilder): void
    {
        $containerBuilder->register(UsageReportingLLMClient::class, UsageReportingLLMClient::class);
        $containerBuilder->setAlias('security_auditor.attacker_client', UsageReportingLLMClient::class);
        $containerBuilder->setAlias('security_auditor.reviewer_client', UsageReportingLLMClient::class);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_null_rate_limiter_when_no_rate_limit_dimension_configured(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(NullRateLimiter::class, $this->getPrivateService($kernel, RateLimiterInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_token_bucket_rate_limiter_when_any_dimension_configured(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => [
                'rate_limit' => [
                    'requests_per_minute' => 50,
                ],
            ],
        ]);

        self::assertInstanceOf(TokenBucketRateLimiter::class, $this->getPrivateService($kernel, RateLimiterInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_boots_in_a_host_application_that_registers_no_clock(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'cache' => ['enabled' => true],
            'audit' => ['rate_limit' => ['requests_per_minute' => 50]],
        ], hostRegistersClock: false);

        self::assertInstanceOf(LockfileHashedAdvisoryCache::class, $this->getPrivateService($kernel, ComposerAuditRunnerInterface::class));
        self::assertInstanceOf(TokenBucketRateLimiter::class, $this->getPrivateService($kernel, RateLimiterInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_attacker_agent(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(AttackerAgent::class, $this->getPrivateService($kernel, AttackerAgentInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_reviewer_agent(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(ReviewerAgent::class, $this->getPrivateService($kernel, ReviewerAgentInterface::class));
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_wires_run_audit_use_case(): void
    {
        $kernel = $this->boot(['model' => 'gpt-4o']);

        self::assertInstanceOf(RunAuditUseCase::class, $this->getPrivateService($kernel, RunAuditUseCase::class));
    }

    public function test_bundle_exposes_audit_defaults_as_parameters(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_max_concurrent'));
        self::assertSame(80, $containerBuilder->getParameter('symfony_security_auditor.audit.code_slicing.min_lines_before_slicing'));
        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.static_prescan.enabled'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.code_slicing.enabled'));
        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.budget.max_tokens'));
        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.budget.max_cost_usd'));
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('integerNodeMinimumCases')]
    public function test_bundle_accepts_integer_node_at_its_documented_minimum(array $config, string $parameter, int $expected): void
    {
        $containerBuilder = $this->loadParameters($config);

        self::assertSame($expected, $containerBuilder->getParameter($parameter));
    }

    /** @return iterable<string, array{array<string, mixed>, string, int}> */
    public static function integerNodeMinimumCases(): iterable
    {
        yield 'reviewer_max_concurrent' => [['model' => 'gpt-4o', 'audit' => ['reviewer_max_concurrent' => 1]], 'symfony_security_auditor.audit.reviewer_max_concurrent', 1];
        yield 'attacker_max_concurrent' => [['model' => 'gpt-4o', 'audit' => ['attacker_max_concurrent' => 1]], 'symfony_security_auditor.audit.attacker_max_concurrent', 1];
        yield 'reviewer_max_tool_iterations' => [['model' => 'gpt-4o', 'audit' => ['reviewer_max_tool_iterations' => 1]], 'symfony_security_auditor.audit.reviewer_max_tool_iterations', 1];
        yield 'code_slicing min_lines' => [['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['min_lines_before_slicing' => 10]]], 'symfony_security_auditor.audit.code_slicing.min_lines_before_slicing', 10];
        yield 'budget max_tokens' => [['model' => 'gpt-4o', 'audit' => ['budget' => ['max_tokens' => 1]]], 'symfony_security_auditor.audit.budget.max_tokens', 1];
        yield 'retry max_attempts' => [['model' => 'gpt-4o', 'audit' => ['retry' => ['max_attempts' => 1]]], 'symfony_security_auditor.audit.retry.max_attempts', 1];
        yield 'retry initial_delay_ms' => [['model' => 'gpt-4o', 'audit' => ['retry' => ['initial_delay_ms' => 0]]], 'symfony_security_auditor.audit.retry.initial_delay_ms', 0];
        yield 'attacker_max_output_tokens' => [['model' => 'gpt-4o', 'attacker_max_output_tokens' => 1], 'symfony_security_auditor.attacker_max_output_tokens', 1];
        yield 'reviewer_max_output_tokens' => [['model' => 'gpt-4o', 'reviewer_max_output_tokens' => 1], 'symfony_security_auditor.reviewer_max_output_tokens', 1];
        yield 'max_output_tokens' => [['model' => 'gpt-4o', 'max_output_tokens' => 1], 'symfony_security_auditor.attacker_max_output_tokens', 1];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('integerNodeBelowMinimumCases')]
    #[RunInSeparateProcess]
    public function test_bundle_rejects_integer_node_below_its_documented_minimum(array $config): void
    {
        $this->expectException(Throwable::class);

        $this->boot($config);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function integerNodeBelowMinimumCases(): iterable
    {
        yield 'reviewer_max_concurrent' => [['model' => 'gpt-4o', 'audit' => ['reviewer_max_concurrent' => 0]]];
        yield 'attacker_max_concurrent' => [['model' => 'gpt-4o', 'audit' => ['attacker_max_concurrent' => 0]]];
        yield 'reviewer_max_tool_iterations' => [['model' => 'gpt-4o', 'audit' => ['reviewer_max_tool_iterations' => 0]]];
        yield 'code_slicing min_lines' => [['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['min_lines_before_slicing' => 9]]]];
        yield 'budget max_tokens' => [['model' => 'gpt-4o', 'audit' => ['budget' => ['max_tokens' => 0]]]];
        yield 'retry initial_delay_ms' => [['model' => 'gpt-4o', 'audit' => ['retry' => ['initial_delay_ms' => -1]]]];
        yield 'attacker_max_output_tokens' => [['model' => 'gpt-4o', 'attacker_max_output_tokens' => 0]];
        yield 'reviewer_max_output_tokens' => [['model' => 'gpt-4o', 'reviewer_max_output_tokens' => 0]];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('rateLimitDimensionBelowMinimumCases')]
    #[RunInSeparateProcess]
    public function test_bundle_rejects_rate_limit_dimension_below_one(array $config): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->boot($config);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function rateLimitDimensionBelowMinimumCases(): iterable
    {
        yield 'requests_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['requests_per_minute' => 0]]]];
        yield 'input_tokens_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['input_tokens_per_minute' => 0]]]];
        yield 'output_tokens_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['output_tokens_per_minute' => 0]]]];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('rateLimitDimensionMinimumCases')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_accepts_each_rate_limit_dimension_at_its_minimum(array $config): void
    {
        $kernel = $this->boot($config);

        self::assertInstanceOf(TokenBucketRateLimiter::class, $this->getPrivateService($kernel, RateLimiterInterface::class));
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function rateLimitDimensionMinimumCases(): iterable
    {
        yield 'requests_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['requests_per_minute' => 1]]]];
        yield 'input_tokens_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['input_tokens_per_minute' => 1]]]];
        yield 'output_tokens_per_minute' => [['model' => 'gpt-4o', 'audit' => ['rate_limit' => ['output_tokens_per_minute' => 1]]]];
    }

    #[DataProvider('chunkingStrategyCases')]
    public function test_bundle_accepts_each_chunking_strategy(string $strategy): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['chunking' => ['strategy' => $strategy]]]);

        self::assertSame($strategy, $containerBuilder->getParameter('symfony_security_auditor.audit.chunking.strategy'));
    }

    /** @return iterable<string, array{string}> */
    public static function chunkingStrategyCases(): iterable
    {
        yield 'feature' => ['feature'];
        yield 'type' => ['type'];
    }

    #[DataProvider('pocSeverityFloorCases')]
    public function test_bundle_accepts_each_poc_synthesis_severity_floor(string $severityFloor): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['poc_synthesis' => ['severity_floor' => $severityFloor]]]);

        self::assertSame($severityFloor, $containerBuilder->getParameter('symfony_security_auditor.audit.poc_synthesis.severity_floor'));
    }

    /** @return iterable<string, array{string}> */
    public static function pocSeverityFloorCases(): iterable
    {
        yield 'critical' => ['critical'];
        yield 'high' => ['high'];
        yield 'medium' => ['medium'];
        yield 'low' => ['low'];
        yield 'info' => ['info'];
    }

    #[DataProvider('pocSeverityFloorCases')]
    public function test_bundle_accepts_each_fix_synthesis_severity_floor(string $severityFloor): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['fix_synthesis' => ['severity_floor' => $severityFloor]]]);

        self::assertSame($severityFloor, $containerBuilder->getParameter('symfony_security_auditor.audit.fix_synthesis.severity_floor'));
    }

    public function test_bundle_enables_fix_synthesis_when_configured(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['fix_synthesis' => ['enabled' => true]]]);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.fix_synthesis.enabled'));
    }

    public function test_bundle_defaults_since_closure_to_none(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame('none', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_accepts_a_direct_since_closure(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['since_closure' => 'direct']]);

        self::assertSame('direct', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_searches_the_files_the_since_closure_adds_for_static_findings(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        $candidateFindingSource = $containerBuilder->getDefinition(DependencyExpansionStage::class)->getArgument(2);
        self::assertInstanceOf(Reference::class, $candidateFindingSource);
        self::assertSame(CandidateFindingSource::class, (string) $candidateFindingSource);
    }

    public function test_bundle_accepts_an_explicit_none_since_closure(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['since_closure' => 'none']]);

        self::assertSame('none', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_rejects_an_invalid_since_closure(): void
    {
        $this->expectException(Throwable::class);

        $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['since_closure' => 'feature']]);
    }

    public function test_bundle_keeps_the_tools_on_the_audited_files_by_default(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame('audited', $containerBuilder->getParameter('symfony_security_auditor.audit.tools_scope'));
    }

    public function test_bundle_accepts_the_scanned_tools_scope(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['tools_scope' => 'scanned']]);

        self::assertSame('scanned', $containerBuilder->getParameter('symfony_security_auditor.audit.tools_scope'));
    }

    public function test_bundle_rejects_an_invalid_tools_scope(): void
    {
        $this->expectException(Throwable::class);

        $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['tools_scope' => 'everything']]);
    }

    /**
     * @param array<string, mixed> $audit
     */
    #[DataProvider('toolsScopeWirings')]
    public function test_bundle_hands_the_orchestrator_the_configured_tools_scope(array $audit, ToolsScope $expected): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => $audit]);

        $auditLoopSettings = $containerBuilder->getDefinition(AuditOrchestrator::class)->getArgument(3);
        self::assertInstanceOf(Definition::class, $auditLoopSettings);
        self::assertSame(AuditLoopSettings::class, $auditLoopSettings->getClass());
        $toolsScope = $auditLoopSettings->getArgument(2);
        self::assertInstanceOf(Definition::class, $toolsScope);
        self::assertSame(ToolsScope::class, $toolsScope->getClass());
        self::assertSame([$expected->value], $containerBuilder->getParameterBag()->resolveValue($toolsScope->getArguments()));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, ToolsScope}>
     */
    public static function toolsScopeWirings(): iterable
    {
        yield 'the audited files, by default' => [[], ToolsScope::Audited];
        yield 'every scanned file, on request' => [['tools_scope' => 'scanned'], ToolsScope::Scanned];
    }

    public function test_bundle_derives_advisory_cache_dir_from_cache_dir(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'cache' => ['dir' => '/custom/cache']]);

        self::assertSame('/custom/cache/advisory', $containerBuilder->getParameter('symfony_security_auditor.cache.advisory_dir'));
    }

    public function test_bundle_derives_triage_memory_dir_from_cache_dir(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'cache' => ['dir' => '/custom/cache']]);

        self::assertSame('/custom/cache/triage-memory', $containerBuilder->getParameter('symfony_security_auditor.cache.triage_memory_dir'));
    }

    public function test_bundle_defaults_triage_memory_to_disabled(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.triage_memory'));
    }

    public function test_bundle_enables_triage_memory_when_configured(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['triage_memory' => true]]);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.triage_memory'));
    }

    public function test_bundle_cache_key_salt_embeds_a_sixteen_char_truncated_pattern_hash(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        $expectedPatternHash = substr(hash('sha256', json_encode([], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES)), 0, 16);
        $expectedKeySalt = \sprintf(
            'gpt-4o|prompt-v%d|prescan-v%d|prescan-on|tools-on-8|patterns-%s|collect-tool|skills-full|slice-off|max-output-4096',
            AttackerPromptBuilder::PROMPT_VERSION,
            RegexStaticPreScanner::CACHE_VERSION,
            $expectedPatternHash,
        );

        self::assertSame($expectedKeySalt, $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt'));
    }

    public function test_bundle_cache_key_salt_has_no_custom_skills_segment_without_custom_skills(): void
    {
        $keySalt = $this->loadParameters(['model' => 'gpt-4o'])->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertIsString($keySalt);
        self::assertStringNotContainsString('|custom-skills-', $keySalt);
    }

    public function test_bundle_cache_key_salt_folds_in_configured_custom_skills(): void
    {
        $keySalt = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['custom_skills' => ['legacy_db' => ['file_type' => 'repository', 'instructions' => 'Use SafeQuery.']]],
        ])->getParameter('symfony_security_auditor.cache.key_salt');

        $expectedSegment = \sprintf(
            '|custom-skills-%s',
            substr(hash('sha256', json_encode(
                [new CustomAttackerSkill('legacy_db', ProjectFileType::REPOSITORY, 'Use SafeQuery.', 500)],
                \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES,
            )), 0, 16),
        );

        self::assertIsString($keySalt);
        self::assertStringEndsWith($expectedSegment, $keySalt);
    }

    public function test_bundle_cache_key_salt_changes_when_a_custom_skill_instruction_changes(): void
    {
        $first = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['custom_skills' => ['legacy_db' => ['file_type' => 'repository', 'instructions' => 'Use SafeQuery.']]],
        ])->getParameter('symfony_security_auditor.cache.key_salt');
        $second = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['custom_skills' => ['legacy_db' => ['file_type' => 'repository', 'instructions' => 'Use SafeQuery everywhere.']]],
        ])->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertNotSame($first, $second);
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_registers_a_tagged_attacker_skill_per_custom_skill_entry(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['custom_skills' => ['legacy_db' => ['file_type' => 'repository', 'instructions' => 'All queries go through SafeQuery.']]],
        ]);

        $configuredAttackerSkill = $this->getPrivateService($kernel, 'security_auditor.custom_skill.0');
        self::assertInstanceOf(ConfiguredAttackerSkill::class, $configuredAttackerSkill);
        self::assertStringContainsString('All queries go through SafeQuery.', $configuredAttackerSkill->block());
    }

    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_bundle_defaults_an_omitted_custom_skill_priority_to_500(): void
    {
        $kernel = $this->boot([
            'model' => 'gpt-4o',
            'audit' => ['custom_skills' => ['legacy_db' => ['file_type' => 'repository', 'instructions' => 'x']]],
        ]);

        $configuredAttackerSkill = $this->getPrivateService($kernel, 'security_auditor.custom_skill.0');
        self::assertInstanceOf(ConfiguredAttackerSkill::class, $configuredAttackerSkill);
        self::assertSame(500, $configuredAttackerSkill->priority());
    }

    public function test_bundle_cache_key_salt_folds_in_the_prescan_toggle(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['static_prescan' => ['enabled' => false]]]);

        $keySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        self::assertIsString($keySalt);
        self::assertStringContainsString('|prescan-off|', $keySalt);
    }

    public function test_bundle_cache_key_salt_folds_in_the_tool_settings(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['tools_enabled' => false]]);

        $keySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        self::assertIsString($keySalt);
        self::assertStringContainsString('|tools-off|', $keySalt);
    }

    public function test_bundle_cache_key_salt_folds_in_the_tool_iteration_budget(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['tools_enabled' => true, 'max_tool_iterations' => 7]]);

        $keySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        self::assertIsString($keySalt);
        self::assertStringContainsString('|tools-on-7|', $keySalt);
    }

    public function test_bundle_cheap_attacker_key_salt_embeds_the_cheap_model_instead_of_the_attacker_model(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => ['escalation' => ['enabled' => true, 'cheap_model' => 'gpt-4o-mini']],
        ]);

        $attackerKeySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        $cheapKeySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.cheap_attacker_key_salt');
        self::assertIsString($attackerKeySalt);
        self::assertIsString($cheapKeySalt);
        self::assertStringStartsWith('gpt-4o|', $attackerKeySalt);
        self::assertStringStartsWith('gpt-4o-mini|', $cheapKeySalt);
        self::assertSame(substr($attackerKeySalt, \strlen('gpt-4o')), substr($cheapKeySalt, \strlen('gpt-4o-mini')));
    }

    public function test_bundle_cache_key_salt_folds_in_the_structured_collection_mode(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['structured_collection' => false]]);

        $keySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        self::assertIsString($keySalt);
        self::assertStringContainsString('|collect-json|', $keySalt);
    }

    public function test_bundle_cache_key_salt_folds_in_the_stable_system_prompt_flag(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['stable_system_prompt' => false]]);

        $keySalt = $containerBuilder->getParameter('symfony_security_auditor.cache.key_salt');
        self::assertIsString($keySalt);
        self::assertStringContainsString('|skills-lean|', $keySalt);
    }

    public function test_bundle_cache_key_salt_changes_when_code_slicing_is_toggled(): void
    {
        $enabledKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => true]]])
            ->getParameter('symfony_security_auditor.cache.key_salt');
        $disabledKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => false]]])
            ->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertNotSame($enabledKeySalt, $disabledKeySalt);
    }

    public function test_bundle_cache_key_salt_carries_the_code_slicer_version_when_slicing_is_on(): void
    {
        $keySalt = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => true]]])
            ->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertIsString($keySalt);
        self::assertStringContainsString(\sprintf('|slice-v%d-on-80|', RegexCodeSlicer::CACHE_VERSION), $keySalt);
    }

    public function test_bundle_cache_key_salt_changes_when_code_slicing_threshold_changes(): void
    {
        $narrowThresholdKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => true, 'min_lines_before_slicing' => 10]]])
            ->getParameter('symfony_security_auditor.cache.key_salt');
        $wideThresholdKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['code_slicing' => ['enabled' => true, 'min_lines_before_slicing' => 200]]])
            ->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertNotSame($narrowThresholdKeySalt, $wideThresholdKeySalt);
    }

    public function test_bundle_cache_key_salt_changes_when_attacker_max_output_tokens_changes(): void
    {
        $defaultKeySalt = $this->loadParameters(['model' => 'gpt-4o'])
            ->getParameter('symfony_security_auditor.cache.key_salt');
        $raisedKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'attacker_max_output_tokens' => 8192])
            ->getParameter('symfony_security_auditor.cache.key_salt');

        self::assertNotSame($defaultKeySalt, $raisedKeySalt);
    }

    public function test_bundle_reviewer_key_salt_changes_when_reviewer_max_output_tokens_changes(): void
    {
        $defaultKeySalt = $this->loadParameters(['model' => 'gpt-4o'])
            ->getParameter('symfony_security_auditor.cache.reviewer_key_salt');
        $raisedKeySalt = $this->loadParameters(['model' => 'gpt-4o', 'reviewer_max_output_tokens' => 8192])
            ->getParameter('symfony_security_auditor.cache.reviewer_key_salt');

        self::assertNotSame($defaultKeySalt, $raisedKeySalt);
    }

    public function test_bundle_fast_profile_resolves_cost_levers(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'profile' => 'fast']);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.static_prescan.lean_mode'));
        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.code_slicing.enabled'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.poc_synthesis.enabled'));
        self::assertSame(4, $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_max_concurrent'));
        self::assertSame(4, $containerBuilder->getParameter('symfony_security_auditor.audit.attacker_max_concurrent'));
        self::assertSame('none', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_thorough_profile_enables_poc_synthesis(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'profile' => 'thorough']);

        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.poc_synthesis.enabled'));
        self::assertSame(3, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
    }

    public function test_bundle_thorough_profile_widens_since_closure_to_direct(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'profile' => 'thorough']);

        self::assertSame('direct', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_explicit_since_closure_overrides_the_thorough_profile(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'profile' => 'thorough', 'audit' => ['since_closure' => 'none']]);

        self::assertSame('none', $containerBuilder->getParameter('symfony_security_auditor.audit.since_closure'));
    }

    public function test_bundle_explicit_key_overrides_the_profile(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'profile' => 'fast',
            'audit' => ['max_iterations' => 2],
        ]);

        self::assertSame(2, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.static_prescan.lean_mode'));
    }

    public function test_bundle_default_profile_keeps_balanced_defaults(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame(3, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.static_prescan.lean_mode'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.code_slicing.enabled'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.poc_synthesis.enabled'));
        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_max_concurrent'));
        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.attacker_max_concurrent'));
    }

    public function test_bundle_config_notices_default_to_an_empty_list(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame([], $containerBuilder->getParameter('symfony_security_auditor.config_notices'));
    }

    #[IgnoreDeprecations('vinceamstoutz/symfony-security-auditor')]
    public function test_bundle_accepts_a_risk_pattern_bucket_that_names_no_file_type_and_notices_it(): void
    {
        $this->expectUserDeprecationMessageMatches('/scan\.custom_risk_patterns\.controlers names no file type/');

        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'scan' => ['custom_risk_patterns' => ['controlers' => ['audit_log' => ['regex' => '/AuditService::log/', 'description' => 'privileged action logged']]]],
        ]);

        self::assertSame(
            ['controlers' => ['audit_log' => ['regex' => '/AuditService::log/', 'description' => 'privileged action logged']]],
            $containerBuilder->getParameter('symfony_security_auditor.scan.custom_risk_patterns'),
        );
        self::assertSame(
            ['scan.custom_risk_patterns.controlers names no file type, so its patterns never run. Key them by one of: controller, api_resource, live_component, entity, voter, repository, form, authenticator, ldap_service, sonata_admin, easyadmin_crud, use_case, messenger_handler, webhook_consumer, event_subscriber, normalizer, scheduler, twig_extension, template, config, php, other. A bucket that names no file type is deprecated and will be refused in 2.0.'],
            $containerBuilder->getParameter('symfony_security_auditor.config_notices'),
        );
    }

    public function test_bundle_lean_mode_is_forced_off_when_the_static_prescanner_is_disabled(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'profile' => 'fast',
            'audit' => ['static_prescan' => ['enabled' => false]],
        ]);

        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.static_prescan.lean_mode'));
        $notices = $containerBuilder->getParameter('symfony_security_auditor.config_notices');
        self::assertIsArray($notices);
        self::assertContains(
            'audit.static_prescan.lean_mode has no effect while audit.static_prescan.enabled is false: with no risk markers, lean mode would drop every file, so all files are analysed instead. Enable static_prescan to use lean mode, or set lean_mode: false to silence this.',
            $notices,
        );
    }

    public function test_bundle_baseline_parameter_defaults_to_null(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.baseline'));
    }

    public function test_bundle_baseline_parameter_reflects_the_configured_path(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['baseline' => '.security-baseline.json']]);

        self::assertSame('.security-baseline.json', $containerBuilder->getParameter('symfony_security_auditor.audit.baseline'));
    }

    public function test_bundle_fail_on_parameter_defaults_to_critical(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame('critical', $containerBuilder->getParameter('symfony_security_auditor.audit.fail_on'));
    }

    #[DataProvider('failOnLevelCases')]
    public function test_bundle_accepts_each_fail_on_level(string $level): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['fail_on' => $level]]);

        self::assertSame($level, $containerBuilder->getParameter('symfony_security_auditor.audit.fail_on'));
    }

    /** @return iterable<string, array{string}> */
    public static function failOnLevelCases(): iterable
    {
        yield 'safe' => ['safe'];
        yield 'low' => ['low'];
        yield 'medium' => ['medium'];
        yield 'high' => ['high'];
        yield 'critical' => ['critical'];
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_unknown_fail_on_level(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'audit' => ['fail_on' => 'severe']]);
    }

    public function test_bundle_gate_and_report_parameters_default_to_unset(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.min_score'));
        self::assertFalse($containerBuilder->getParameter('symfony_security_auditor.audit.fail_on_incomplete'));
        self::assertSame('console', $containerBuilder->getParameter('symfony_security_auditor.audit.format'));
        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.output'));
        self::assertNull($containerBuilder->getParameter('symfony_security_auditor.audit.report_path_prefix'));
    }

    public function test_bundle_exposes_the_folder_the_project_lives_in(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['report_path_prefix' => 'apps/shop']]);

        self::assertSame('apps/shop', $containerBuilder->getParameter('symfony_security_auditor.audit.report_path_prefix'));
    }

    public function test_bundle_exposes_the_configured_gate_and_report_settings(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['min_score' => 80, 'fail_on_incomplete' => true, 'format' => 'sarif', 'output' => 'build/audit.sarif']]);

        self::assertSame(80, $containerBuilder->getParameter('symfony_security_auditor.audit.min_score'));
        self::assertTrue($containerBuilder->getParameter('symfony_security_auditor.audit.fail_on_incomplete'));
        self::assertSame('sarif', $containerBuilder->getParameter('symfony_security_auditor.audit.format'));
        self::assertSame('build/audit.sarif', $containerBuilder->getParameter('symfony_security_auditor.audit.output'));
    }

    #[DataProvider('outputFormatCases')]
    public function test_bundle_accepts_every_report_format_the_command_line_does(string $format): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['format' => $format]]);

        self::assertSame($format, $containerBuilder->getParameter('symfony_security_auditor.audit.format'));
    }

    /** @return iterable<string, array{string}> */
    public static function outputFormatCases(): iterable
    {
        foreach (OutputFormat::cases() as $outputFormat) {
            yield $outputFormat->value => [$outputFormat->value];
        }
    }

    #[DataProvider('scoresAtEitherBound')]
    public function test_bundle_accepts_a_minimum_score_at_either_bound(int $score): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['min_score' => $score]]);

        self::assertSame($score, $containerBuilder->getParameter('symfony_security_auditor.audit.min_score'));
    }

    /** @return iterable<string, array{int}> */
    public static function scoresAtEitherBound(): iterable
    {
        yield 'the lowest score' => [0];
        yield 'the highest score' => [100];
    }

    /** @param array<string, mixed> $audit */
    #[DataProvider('invalidGateAndReportSettings')]
    public function test_bundle_rejects_a_gate_or_report_setting_it_cannot_honour(array $audit): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->loadParameters(['model' => 'gpt-4o', 'audit' => $audit]);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidGateAndReportSettings(): iterable
    {
        yield 'a negative score' => [['min_score' => -1]];
        yield 'a score above 100' => [['min_score' => 101]];
        yield 'a format the command line does not know' => [['format' => 'pdf']];
    }

    public function test_bundle_excluded_and_included_types_default_to_empty_lists(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o']);

        self::assertSame([], $containerBuilder->getParameter('symfony_security_auditor.audit.excluded_types'));
        self::assertSame([], $containerBuilder->getParameter('symfony_security_auditor.audit.included_types'));
    }

    public function test_bundle_propagates_excluded_and_included_types(): void
    {
        $containerBuilder = $this->loadParameters([
            'model' => 'gpt-4o',
            'audit' => [
                'excluded_types' => ['missing_rate_limiting', 'log_injection', 'xss'],
                'included_types' => ['sql_injection'],
            ],
        ]);

        self::assertSame(['missing_rate_limiting', 'log_injection', 'xss'], $containerBuilder->getParameter('symfony_security_auditor.audit.excluded_types'));
        self::assertSame(['sql_injection'], $containerBuilder->getParameter('symfony_security_auditor.audit.included_types'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_an_unknown_excluded_type(): void
    {
        $this->expectException(Throwable::class);

        $this->boot(['model' => 'gpt-4o', 'audit' => ['excluded_types' => ['not_a_real_type']]]);
    }

    public function test_bundle_emits_no_notice_for_batched_reviews_now_that_the_cache_covers_them(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['reviewer_batch_size' => 5]]);

        self::assertSame([], $containerBuilder->getParameter('symfony_security_auditor.config_notices'));
    }

    private function commitAnIgnoredFileAndAnotherOne(): void
    {
        mkdir($this->tmpDir.'/src', 0o777, true);
        file_put_contents($this->tmpDir.'/.gitignore', "src/Evil.php\n");
        file_put_contents($this->tmpDir.'/src/Evil.php', '<?php class Evil {}');
        file_put_contents($this->tmpDir.'/src/Ok.php', '<?php class Ok {}');
        (new Process(['git', 'init', '--quiet', $this->tmpDir]))->mustRun();
        (new Process(['git', 'add', '--force', 'src/Evil.php', 'src/Ok.php'], $this->tmpDir))->mustRun();
    }

    private function showScanned(Kernel $kernel): string
    {
        $auditCommand = $this->getPrivateService($kernel, AuditCommand::class);
        self::assertInstanceOf(AuditCommand::class, $auditCommand);

        $commandTester = new CommandTester($auditCommand);
        self::assertSame(Command::SUCCESS, $commandTester->execute(['project-path' => $this->tmpDir, '--show-scanned' => true]));

        return $commandTester->getDisplay();
    }

    private function getPrivateService(Kernel $kernel, string $id): object
    {
        $testContainer = $kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(TestContainer::class, $testContainer);

        return $testContainer->get($id);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_max_file_size_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'scan' => ['max_file_size_kb' => 0]]);
    }

    public function test_bundle_accepts_max_file_size_at_one(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'scan' => ['max_file_size_kb' => 1]]);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.scan.max_file_size_kb'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_min_confidence_above_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['min_confidence' => 1.5]]);
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_max_cost_usd_below_its_minimum(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['budget' => ['max_cost_usd' => 0.0]]]);
    }

    public function test_bundle_accepts_max_cost_usd_at_its_minimum(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['budget' => ['max_cost_usd' => 0.01]]]);

        self::assertSame(0.01, $containerBuilder->getParameter('symfony_security_auditor.audit.budget.max_cost_usd'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_max_iterations_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['max_iterations' => 0]]);
    }

    public function test_bundle_accepts_max_iterations_at_one(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['max_iterations' => 1]]);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.max_iterations'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_reviewer_batch_size_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['reviewer_batch_size' => 0]]);
    }

    public function test_bundle_accepts_reviewer_batch_size_at_one(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['reviewer_batch_size' => 1]]);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.reviewer_batch_size'));
    }

    #[RunInSeparateProcess]
    public function test_bundle_rejects_max_tool_iterations_below_one(): void
    {
        $this->expectException(Throwable::class);
        $this->boot(['model' => 'gpt-4o', 'audit' => ['max_tool_iterations' => 0]]);
    }

    public function test_bundle_accepts_max_tool_iterations_at_one(): void
    {
        $containerBuilder = $this->loadParameters(['model' => 'gpt-4o', 'audit' => ['max_tool_iterations' => 1]]);

        self::assertSame(1, $containerBuilder->getParameter('symfony_security_auditor.audit.max_tool_iterations'));
    }

    #[Override]
    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir().'/bundle_test_'.uniqid('', true);
        mkdir($this->tmpDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        if ($this->bootedKernel instanceof Kernel) {
            $this->bootedKernel->shutdown();
            $this->bootedKernel = null;
        }

        if (is_dir($this->tmpDir)) {
            (new Filesystem())->remove($this->tmpDir);
        }
    }

    /**
     * Loads the bundle extension into a bare container and resolves parameter
     * references, much faster than {@see self::boot()} for parameter checks.
     *
     * @param array<string, mixed> $bundleConfig
     */
    private function loadParameters(array $bundleConfig): ContainerBuilder
    {
        $containerBuilder = new ContainerBuilder(new ParameterBag([
            'kernel.cache_dir' => $this->tmpDir.'/cache',
            'kernel.build_dir' => $this->tmpDir.'/cache',
            'kernel.project_dir' => $this->tmpDir,
            'kernel.environment' => 'test',
            'kernel.debug' => true,
        ]));

        $extension = (new SymfonySecurityAuditorBundle())->getContainerExtension();
        self::assertNotNull($extension);
        $extension->load([$bundleConfig], $containerBuilder);
        $containerBuilder->getParameterBag()->resolve();

        return $containerBuilder;
    }

    private function argumentRecordingClaudeCli(): string
    {
        $cli = $this->tmpDir.'/claude-recording';
        (new Filesystem())->dumpFile($cli, \sprintf("#!/bin/sh\nprintf '%%s\\0' \"\$@\" > %s\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"OK\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}'\n", escapeshellarg($this->tmpDir.'/claude-arguments')));
        (new Filesystem())->chmod($cli, 0o755);

        return $cli;
    }

    private function fakeClaudeCli(): string
    {
        $cli = $this->tmpDir.'/claude';
        (new Filesystem())->dumpFile($cli, "#!/bin/sh\nif [ \"\$1\" = auth ]; then echo '{\"loggedIn\":true,\"subscriptionType\":\"pro\"}'; exit 0; fi\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"OK\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}'\n");
        (new Filesystem())->chmod($cli, 0o755);

        return $cli;
    }

    /**
     * The host's AI platform, registered under the name `ai.platform.<name>`
     * the AI bundle gives it, recording the options of each call.
     *
     * @return Closure(ContainerBuilder): void
     */
    private function servedBy(string $servingPlatform): Closure
    {
        return static function (ContainerBuilder $containerBuilder) use ($servingPlatform): void {
            $containerBuilder->register('ai.platform.'.$servingPlatform, OptionsRecordingPlatform::class);
            $containerBuilder->setAlias(PlatformInterface::class, 'ai.platform.'.$servingPlatform)->setPublic(true);
        };
    }

    /**
     * @param array<string, mixed>                   $bundleConfig
     * @param (Closure(ContainerBuilder): void)|null $registerHostServices
     */
    private function boot(array $bundleConfig, bool $registerPlatform = true, bool $hostRegistersClock = true, ?Closure $registerHostServices = null): Kernel
    {
        $tmpDir = $this->tmpDir;
        $configureHost = static function (ContainerBuilder $containerBuilder) use ($registerPlatform, $hostRegistersClock, $registerHostServices): void {
            if ($registerHostServices instanceof Closure) {
                $registerHostServices($containerBuilder);
            }

            if ($registerPlatform) {
                $containerBuilder->register(PlatformInterface::class, PlatformInterface::class)
                    ->setFactory([MockPlatformFactory::class, 'createPlatform'])
                    ->setArguments(['stub-response'])
                    ->setPublic(true);
            }

            if (!$hostRegistersClock) {
                $containerBuilder->addCompilerPass(new class implements CompilerPassInterface {
                    #[Override]
                    public function process(ContainerBuilder $container): void
                    {
                        $container->removeAlias(ClockInterface::class);
                    }
                });
            }
        };
        $kernel = new class('test', true, $tmpDir, $bundleConfig, $configureHost) extends Kernel {
            /** @var array<string, mixed> */
            private array $bundleConfig;

            private string $tmpDir;

            /** @var Closure(ContainerBuilder): void */
            private Closure $configureHost;

            /**
             * @param array<string, mixed>            $bundleConfig
             * @param Closure(ContainerBuilder): void $configureHost
             */
            public function __construct(string $environment, bool $debug, string $tmpDir, array $bundleConfig, Closure $configureHost)
            {
                parent::__construct($environment, $debug);
                $this->tmpDir = $tmpDir;
                $this->bundleConfig = $bundleConfig;
                $this->configureHost = $configureHost;
            }

            /**
             * @return iterable<FrameworkBundle|SymfonySecurityAuditorBundle>
             */
            #[Override]
            public function registerBundles(): iterable
            {
                yield new FrameworkBundle();
                yield new SymfonySecurityAuditorBundle();
            }

            #[Override]
            public function registerContainerConfiguration(LoaderInterface $loader): void
            {
                $bundleConfig = $this->bundleConfig;
                $loader->load(static function (ContainerBuilder $containerBuilder) use ($bundleConfig): void {
                    $containerBuilder->loadFromExtension('framework', [
                        'secret' => 'test',
                        'http_method_override' => false,
                        'handle_all_throwables' => true,
                        'test' => true,
                        'validation' => ['email_validation_mode' => 'html5'],
                        'php_errors' => ['log' => true],
                    ]);
                    $containerBuilder->loadFromExtension('symfony_security_auditor', $bundleConfig);
                });
                $loader->load($this->configureHost);
            }

            #[Override]
            public function getProjectDir(): string
            {
                return $this->tmpDir;
            }

            #[Override]
            public function getCacheDir(): string
            {
                return $this->tmpDir.'/cache';
            }

            #[Override]
            public function getLogDir(): string
            {
                return $this->tmpDir.'/log';
            }
        };

        $kernel->boot();

        $this->bootedKernel = $kernel;

        return $kernel;
    }
}
