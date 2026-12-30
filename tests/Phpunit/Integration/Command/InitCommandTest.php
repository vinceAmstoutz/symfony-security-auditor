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
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Yaml\Yaml;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ComposerBridgeInstaller;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\Exception\BridgeInstallationFailedException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnreadableCredentialStoreException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\FilesystemCredentialStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfigFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\XdgConfigPathResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\YamlStandaloneConfigWriter;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Ollama\PulledModelListInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricedModelList;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\PricedModelListInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Command\InitCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ModelAccess;
use VinceAmstoutz\SymfonySecurityAuditor\Command\StandardInput;
use VinceAmstoutz\SymfonySecurityAuditor\Command\StandardInputInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Command\Fixture\FailingBridgeInstaller;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Command\Fixture\RecordingBridgeInstaller;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Command\Fixture\RecordingConnectionTestRunner;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Command\Fixture\UnhideableCredentialPrompt;

final class InitCommandTest extends TestCase
{
    private const string PLACEHOLDER_MODEL_WARNING = 'init cannot list the models of this provider, so it writes claude-opus-5-5 as a placeholder. Set model: in the written configuration to a model the provider serves, or run init again with --model.';

    private string $configHome;

    private string $dataHome;

    private RecordingBridgeInstaller $recordingBridgeInstaller;

    #[Override]
    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(6));
        $this->configHome = sys_get_temp_dir().'/ssa-init-config-'.$suffix;
        $this->dataHome = sys_get_temp_dir().'/ssa-init-data-'.$suffix;
        $this->recordingBridgeInstaller = new RecordingBridgeInstaller();
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove([$this->configHome, $this->dataHome]);
    }

    public function test_it_writes_the_configuration_for_the_chosen_provider(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_configures_ollama_for_a_model_running_on_this_machine(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Local, ModelAccess::cases(), true)), 'http://localhost:11434', 'llama3.2']);

        $commandTester->execute([]);

        self::assertSame('ollama', $this->configuredValue('provider'));
    }

    public function test_it_lists_only_cloud_platforms_for_a_cloud_account(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Cloud, ModelAccess::cases(), true)), 'vertexai', 'gemini-3-pro', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which cloud do you use? Pick a number, or type a provider name: [1] AWS Bedrock [2] Google Vertex AI [3] Azure OpenAI >', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_lists_gateways_for_an_ai_gateway(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Gateway, ModelAccess::cases(), true)), 'openrouter', 'anthropic/claude-opus-5-5', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which gateway do you use? Pick a number, or type a provider name: [1] OpenRouter [2] Eden AI [3] Another OpenAI-compatible gateway (you give its URL) >', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_lists_neither_cloud_platforms_nor_gateways_for_an_api_key(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::ApiKey->value, 'openai', 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertDoesNotMatchRegularExpression('/\] (Google Vertex AI|OpenRouter|Eden AI|Claude \(through|ChatGPT) /', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_names_the_subscriptions_it_can_run_on(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'claudecode', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which subscription do you have? Pick a number: [1] Claude (through the Claude Code CLI) [2] ChatGPT (through the Codex CLI) >', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_suggests_opus_5_5_for_a_claude_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'claudecode', '', '']);

        $commandTester->execute([]);

        self::assertSame('claude-opus-5-5', $this->configuredValue('model'));
    }

    public function test_it_suggests_haiku_5_5_to_review_on_a_claude_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'claudecode', '', '', '']);

        $commandTester->execute([]);

        self::assertSame('claude-haiku-5-5', $this->configuredValue('reviewer_model'));
    }

    public function test_it_takes_the_reviewer_model_from_the_command_line(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'claudecode', '--reviewer-model' => 'claude-sonnet-5-5'], ['interactive' => false]);

        self::assertSame('claude-sonnet-5-5', $this->configuredValue('reviewer_model'));
    }

    public function test_it_trims_the_reviewer_model_from_the_command_line_as_it_trims_the_model(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'claudecode', '--model' => ' claude-opus-5-5 ', '--reviewer-model' => ' claude-sonnet-5-5 '], ['interactive' => false]);

        self::assertSame(['claude-opus-5-5', 'claude-sonnet-5-5'], [$this->configuredValue('model'), $this->configuredValue('reviewer_model')]);
    }

    #[DataProvider('subscriptions')]
    public function test_it_refuses_an_api_key_variable_for_a_subscription_that_takes_no_api_key(string $provider): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => $provider, '--env-var' => 'MY_KEY'], ['interactive' => false]);

        self::assertSame(
            [Command::INVALID, true, false],
            [$exitCode, str_contains($this->unwrappedDisplay($commandTester), \sprintf('--env-var names the variable an API key is read from, but "%s" runs on a subscription, which takes no API key. Leave --env-var out.', $provider)), is_file($this->configFile())],
        );
    }

    #[DataProvider('subscriptions')]
    public function test_it_takes_no_api_key_for_a_subscription_as_already_written(string $provider): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => $provider, '--no-api-key' => true], ['interactive' => false]);

        self::assertSame([Command::SUCCESS, [$provider => ['effort' => 'medium']]], [$exitCode, $this->configuredValue('platform')]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function subscriptions(): iterable
    {
        yield 'Claude' => ['claudecode'];
        yield 'ChatGPT' => ['codex'];
    }

    public function test_it_refuses_a_reviewer_model_the_container_would_read_as_a_parameter(): void
    {
        $commandTester = $this->commandTester();

        self::assertSame(Command::INVALID, $commandTester->execute(['--provider' => 'claudecode', '--reviewer-model' => '%kernel.secret%'], ['interactive' => false]));
    }

    public function test_it_suggests_a_medium_effort_on_a_claude_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'claudecode', '', '', '', '']);

        $commandTester->execute([]);

        self::assertSame(['claudecode' => ['effort' => 'medium']], $this->configuredValue('platform'));
    }

    public function test_it_takes_the_effort_from_the_command_line(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'claudecode', '--effort' => 'high'], ['interactive' => false]);

        self::assertSame(['claudecode' => ['effort' => 'high']], $this->configuredValue('platform'));
    }

    public function test_it_refuses_an_effort_the_claude_code_cli_does_not_know(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'claudecode', '--effort' => 'banana'], ['interactive' => false]);

        self::assertSame([Command::INVALID, true], [$exitCode, str_contains($this->unwrappedDisplay($commandTester), 'The effort must be one of low, medium, high, xhigh, max.')]);
    }

    public function test_it_refuses_an_effort_for_a_platform_that_takes_none(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'anthropic', '--effort' => 'high'], ['interactive' => false]);

        self::assertSame([Command::INVALID, true], [$exitCode, str_contains($this->unwrappedDisplay($commandTester), 'Only a subscription (claudecode or codex) takes an effort; leave --effort out for anthropic.')]);
    }

    public function test_it_names_the_model_it_refuses_before_the_effort_it_refuses(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'claudecode', '--model' => 'claude-%v%', '--effort' => 'banana'], ['interactive' => false]);

        self::assertStringContainsString('would be read as a container parameter', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_names_the_model_it_refuses_before_the_reviewer_model_it_refuses(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'openai', '--model' => 'gpt-%v%', '--reviewer-model' => "gpt\u{202E}denwp"], ['interactive' => false]);

        self::assertStringContainsString('would be read as a container parameter', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_suggests_gpt_6_luna_to_review_on_a_chatgpt_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '', '']);

        $commandTester->execute([]);

        self::assertSame('gpt-6-luna', $this->configuredValue('reviewer_model'));
    }

    public function test_it_offers_the_subscription_models_to_review(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which model should review the findings? Pick a number, or type a model id [gpt-6-luna]: [1] gpt-6.2-sol [2] gpt-6.2-astra [3] gpt-6-luna', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_suggests_a_medium_effort_on_a_chatgpt_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '', '']);

        $commandTester->execute([]);

        self::assertSame(['codex' => ['effort' => 'medium']], $this->configuredValue('platform'));
    }

    public function test_it_tests_the_connection_when_the_user_accepts(): void
    {
        $recordingConnectionTestRunner = new RecordingConnectionTestRunner();
        $commandTester = $this->commandTester(recordingConnectionTestRunner: $recordingConnectionTestRunner);
        $commandTester->setInputs(['anthropic', '', '', 'yes']);

        $commandTester->execute([]);

        self::assertSame(1, $recordingConnectionTestRunner->runs);
    }

    public function test_it_sends_no_test_request_when_the_user_just_presses_enter(): void
    {
        $recordingConnectionTestRunner = new RecordingConnectionTestRunner();
        $commandTester = $this->commandTester(recordingConnectionTestRunner: $recordingConnectionTestRunner);
        $commandTester->setInputs(['anthropic', '', '', '', '']);

        $commandTester->execute([]);

        self::assertSame(0, $recordingConnectionTestRunner->runs);
    }

    public function test_it_never_tests_the_connection_without_interaction(): void
    {
        $recordingConnectionTestRunner = new RecordingConnectionTestRunner();
        $commandTester = $this->commandTester(recordingConnectionTestRunner: $recordingConnectionTestRunner);

        $commandTester->execute(['--provider' => 'anthropic'], ['interactive' => false]);

        self::assertSame(0, $recordingConnectionTestRunner->runs);
    }

    public function test_it_points_at_doctor_when_the_user_declines_the_connection_test(): void
    {
        $recordingConnectionTestRunner = new RecordingConnectionTestRunner();
        $commandTester = $this->commandTester(recordingConnectionTestRunner: $recordingConnectionTestRunner);
        $commandTester->setInputs(['anthropic', '', '', 'n']);

        $commandTester->execute([]);

        self::assertSame([0, true], [$recordingConnectionTestRunner->runs, str_contains($this->unwrappedDisplay($commandTester), 'Run "doctor --check-connection" to test it later.')]);
    }

    public function test_it_says_how_to_retry_a_connection_test_that_failed(): void
    {
        $commandTester = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner(succeeds: false));
        $commandTester->setInputs(['anthropic', '', '', 'yes']);

        $commandTester->execute([]);

        self::assertStringContainsString('The configuration is saved. Fix the cause above, then run "doctor --check-connection" again.', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_says_the_test_request_may_be_billed_before_sending_it(): void
    {
        $commandTester = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());
        $commandTester->setInputs(['anthropic', '', '', 'n']);

        $commandTester->execute([]);

        self::assertStringContainsString('A paid API bills it, usually well under a cent; a subscription counts it against its usage; a local model costs nothing', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_numbers_the_choices_from_one(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertSame([false, true], [str_contains($commandTester->getDisplay(), '[0]'), str_contains($commandTester->getDisplay(), '[1]')]);
    }

    public function test_it_lists_the_ways_to_access_a_model_most_common_first(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString(
            '[1] A Claude or ChatGPT subscription [2] An API key (Anthropic, OpenAI, Mistral, …) [3] A local model (Ollama) [4] An AI gateway (OpenRouter, Eden AI, …) [5] A cloud account (AWS, Google Cloud, Azure)',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_asks_again_how_you_access_ai_models_after_an_empty_answer(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['', 'anthropic', '', '', '']);

        $commandTester->execute([]);

        self::assertSame('anthropic', $this->configuredValue('provider'));
    }

    public function test_it_preselects_no_way_of_accessing_ai_models(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertStringStartsWith(' How do you access AI models? Pick a number, or type a provider name: [1] ', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_emphasizes_that_the_first_model_question_is_about_the_auditor(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '']);

        $commandTester->execute([], ['decorated' => true]);

        self::assertStringContainsString("\e[1mauditor\e[22m\e[32m use?", $commandTester->getDisplay());
    }

    public function test_it_emphasizes_that_the_second_model_question_is_about_reviewing_the_findings(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '']);

        $commandTester->execute([], ['decorated' => true]);

        self::assertStringContainsString("\e[1mreview the findings\e[22m\e[32m?", $commandTester->getDisplay());
    }

    public function test_it_asks_the_model_of_a_chatgpt_subscription_suggesting_gpt_6_2_sol(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([(string) (1 + (int) array_search(ModelAccess::Subscription, ModelAccess::cases(), true)), 'codex', '', '', '', '']);

        $commandTester->execute([]);

        self::assertSame([true, 'gpt-6.2-sol'], [str_contains($commandTester->getDisplay(), 'Which model should the auditor use?'), $this->configuredValue('model')]);
    }

    public function test_it_says_it_sends_the_test_request_once_the_user_agreed(): void
    {
        $commandTester = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());
        $commandTester->setInputs(['anthropic', '', '', 'yes']);

        $commandTester->execute([]);

        self::assertStringContainsString('You answered yes: sending one test request to the provider…', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_names_the_companies_an_api_key_comes_from_most_common_first(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::ApiKey->value, '1', '', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which company is your API key from? Pick a number, or type a provider name: [1 ] Anthropic (Claude) [2 ] OpenAI (GPT) [3 ] Google AI Studio (Gemini) [4 ] Mistral AI [5 ] DeepSeek [6 ] Cerebras', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_asks_for_a_model_pulled_in_ollama_for_a_local_model(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Local->value, '', 'qwen3', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which Ollama model should the auditor use? Type the name of a model you pulled, e.g. qwen3 or llama3.3:', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_asks_no_api_key_for_a_local_model(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Local->value, 'http://localhost:11434', 'qwen3', '']);

        $commandTester->execute([]);

        self::assertSame([false, ['ollama' => ['endpoint' => 'http://localhost:11434']]], [str_contains($commandTester->getDisplay(), 'Which environment variable holds the API key'), $this->configuredValue('platform')]);
    }

    public function test_it_reaches_ollama_on_this_machine_by_default(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Local->value, '', 'qwen3', '']);

        $commandTester->execute([]);

        self::assertSame(['ollama' => ['endpoint' => 'http://localhost:11434']], $this->configuredValue('platform'));
    }

    public function test_it_asks_the_model_a_gateway_serves_without_suggesting_one(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Gateway->value, '3', 'https://gateway.example', 'my-model', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which model should the auditor use? Type its id as your provider names it: >', $this->unwrappedDisplay($commandTester));
    }

    public function test_without_interaction_it_writes_claude_opus_5_5_as_a_placeholder_for_a_gateway_and_says_how_to_replace_it(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'generic.gw', '--base-url' => 'https://gateway.example'], ['interactive' => false]);

        self::assertSame(
            [Command::SUCCESS, 'claude-opus-5-5', true],
            [$exitCode, $this->configuredValue('model'), str_contains($this->unwrappedDisplay($commandTester), self::PLACEHOLDER_MODEL_WARNING)],
        );
    }

    public function test_it_writes_the_placeholder_model_for_a_gateway_when_the_input_ends_before_the_model_is_named(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'generic.gw', '--base-url' => 'https://gateway.example']);

        self::assertSame(
            [Command::SUCCESS, 'claude-opus-5-5', true],
            [$exitCode, $this->configuredValue('model'), str_contains($this->unwrappedDisplay($commandTester), self::PLACEHOLDER_MODEL_WARNING)],
        );
    }

    public function test_once_the_input_ended_before_the_model_is_named_it_prints_what_a_run_that_cannot_ask_prints(): void
    {
        $gateway = ['--provider' => 'generic.gw', '--base-url' => 'https://gateway.example'];
        $unasked = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());
        $unasked->execute($gateway, ['interactive' => false]);
        (new Filesystem())->remove($this->configFile());
        $ended = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());

        $ended->execute($gateway);

        self::assertStringEndsWith('init continues as with --no-interaction.'.$this->unwrappedDisplay($unasked), $this->unwrappedDisplay($ended));
    }

    public function test_without_interaction_it_marks_a_placeholder_model_in_the_written_configuration(): void
    {
        $this->commandTester()->execute(['--provider' => 'generic.gw', '--base-url' => 'https://gateway.example'], ['interactive' => false]);

        self::assertStringContainsString("\n# A placeholder: replace it with a model the provider serves.\nmodel: claude-opus-5-5\n", "\n".file_get_contents($this->configFile()));
    }

    public function test_it_marks_no_model_it_did_not_write_as_a_placeholder(): void
    {
        $this->commandTester()->execute(['--provider' => 'generic.gw', '--base-url' => 'https://gateway.example', '--model' => 'claude-opus-5-5'], ['interactive' => false]);

        self::assertStringNotContainsString('# A placeholder', (string) file_get_contents($this->configFile()));
    }

    public function test_without_interaction_it_writes_the_model_ollama_lists_first(): void
    {
        $commandTester = $this->commandTester(pulledModels: ['qwen3', 'llama3.3']);

        $exitCode = $commandTester->execute(['--provider' => 'ollama', '--endpoint' => 'http://localhost:11434'], ['interactive' => false]);

        self::assertSame([Command::SUCCESS, 'qwen3', false], [$exitCode, $this->configuredValue('model'), str_contains($this->unwrappedDisplay($commandTester), self::PLACEHOLDER_MODEL_WARNING)]);
    }

    public function test_without_interaction_it_writes_claude_opus_5_5_as_a_placeholder_for_an_ollama_it_cannot_list_models_of(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'ollama', '--endpoint' => 'http://localhost:11434'], ['interactive' => false]);

        self::assertSame([Command::SUCCESS, 'claude-opus-5-5', true], [$exitCode, $this->configuredValue('model'), str_contains($this->unwrappedDisplay($commandTester), self::PLACEHOLDER_MODEL_WARNING)]);
    }

    public function test_it_defaults_to_claude_opus_5_5_listed_under_a_vendor_prefix(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openrouter', '', '', '']);

        $commandTester->execute([]);

        self::assertSame('anthropic/claude-opus-5-5', $this->configuredValue('model'));
    }

    public function test_it_defaults_to_claude_opus_5_5_once_a_newer_opus_is_listed(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/superseded-default-model.json')));

        $commandTester->execute(['--provider' => 'anthropic'], ['interactive' => false]);

        self::assertSame('claude-opus-5-5', $this->configuredValue('model'));
    }

    public function test_it_names_the_default_model_by_its_id_alone(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['anthropic', '', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which model should the auditor use? Pick a number, or type any model id [claude-opus-new]:', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_points_at_a_dry_run_for_what_an_audit_would_cost(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['anthropic', '', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Prices are per million tokens; "audit --dry-run <path>" estimates what an audit of your project would cost. Which model should the auditor use?', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_asks_where_a_gateway_runs_before_its_model(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Gateway->value, '3', 'https://gateway.example', 'my-model', '']);

        $commandTester->execute([]);

        self::assertSame([['generic' => ['gateway' => ['base_url' => 'https://gateway.example', 'api_key' => '%env(GENERIC_API_KEY)%']]], 'my-model'], [$this->configuredValue('platform'), $this->configuredValue('model')]);
    }

    public function test_it_names_the_api_key_variable_without_asking(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertSame([false, ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']]], [str_contains($commandTester->getDisplay(), 'Which environment variable'), $this->configuredValue('platform')]);
    }

    public function test_it_lists_the_models_pulled_in_ollama(): void
    {
        $commandTester = $this->commandTester(pulledModels: ['qwen3:8b', 'llama3.3:latest']);
        $commandTester->setInputs([ModelAccess::Local->value, '', '2', '']);

        $commandTester->execute([]);

        self::assertSame([true, 'llama3.3:latest'], [str_contains($this->unwrappedDisplay($commandTester), 'Which Ollama model should the auditor use? Pick a number, or type a model name [qwen3:8b]: [1] qwen3:8b [2] llama3.3:latest'), $this->configuredValue('model')]);
    }

    public function test_it_defaults_to_claude_opus_5_5_listed_with_a_version_suffix(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['vertexai', '', '']);

        $commandTester->execute([]);

        self::assertSame('claude-opus-5-5@default', $this->configuredValue('model'));
    }

    public function test_it_asks_the_url_of_a_gateway_in_plain_words(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Gateway->value, '3', 'https://gateway.example', 'my-model', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('What is the URL of your OpenAI-compatible gateway? e.g. https://your-gateway.example:', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_names_the_cli_it_installs_support_for_a_subscription(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Subscription->value, '1', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Installing support for the Claude Code CLI — this can take a minute…', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_offers_no_free_model(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openrouter', '', '', '']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('vendor/zero-cost:free', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_writes_an_azure_openai_resource_with_its_deployment(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'azure.default', '--model' => 'gpt-4o', '--base-url' => 'https://acme.openai.azure.com', '--deployment' => 'gpt-4o-prod'], ['interactive' => false]);

        self::assertSame(
            ['azure' => ['default' => ['base_url' => 'https://acme.openai.azure.com', 'deployment' => 'gpt-4o-prod', 'api_key' => '%env(AZURE_API_KEY)%']]],
            $this->configuredValue('platform'),
        );
    }

    public function test_it_asks_the_deployment_of_an_azure_openai_resource(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Cloud->value, '3', 'https://acme.openai.azure.com', 'gpt-4o-prod', 'gpt-4o', '', '']);

        $commandTester->execute([]);

        self::assertSame(
            [true, ['azure' => ['default' => ['base_url' => 'https://acme.openai.azure.com', 'deployment' => 'gpt-4o-prod', 'api_key' => '%env(AZURE_API_KEY)%']]]],
            [str_contains($this->unwrappedDisplay($commandTester), 'What is the URL of Azure OpenAI? e.g. https://<resource>.openai.azure.com: > Azure OpenAI deployment name'), $this->configuredValue('platform')],
        );
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('refusedDeploymentCases')]
    public function test_it_refuses_a_deployment_it_cannot_write(array $options, string $refusal): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--model' => 'gpt-4o', ...$options], ['interactive' => false]);

        self::assertSame([Command::INVALID, true, false], [$exitCode, str_contains($this->unwrappedDisplay($commandTester), $refusal), file_exists($this->configFile())]);
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function refusedDeploymentCases(): iterable
    {
        yield 'a blank deployment for azure' => [['--provider' => 'azure.default', '--base-url' => 'https://acme.openai.azure.com', '--deployment' => ' '], '"azure.default" needs the name of its deployment, so nothing was written. Re-run with --deployment=<name>.'];
        yield 'a deployment for another platform' => [['--provider' => 'openai', '--deployment' => 'gpt-4o-prod'], '--deployment applies to Azure OpenAI (azure.<instance>) only; "openai" has no deployment.'];
    }

    public function test_it_lets_you_pick_a_priced_provider_by_its_number(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::ApiKey->value, (string) (1 + (int) array_search('openai', ModelAccess::ApiKey->providers(), true)), 'gpt-5.4', '', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_lets_you_pick_the_newest_priced_model_that_calls_tools_by_its_number(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openai', '1', '', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-new', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_configures_the_claude_code_cli_with_no_api_key_opus_5_5_haiku_5_5_to_review_and_a_medium_effort(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'claudecode'], ['interactive' => false]);

        self::assertSame(
            ['provider' => 'claudecode', 'platform' => ['claudecode' => ['effort' => 'medium']], 'model' => 'claude-opus-5-5', 'reviewer_model' => 'claude-haiku-5-5', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_configures_the_codex_cli_with_no_api_key_gpt_6_2_sol_gpt_6_luna_to_review_and_a_medium_effort(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'codex'], ['interactive' => false]);

        self::assertSame(
            ['provider' => 'codex', 'platform' => ['codex' => ['effort' => 'medium']], 'model' => 'gpt-6.2-sol', 'reviewer_model' => 'gpt-6-luna', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_offers_only_the_ten_newest_priced_models(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['mistral', '1', '', '']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('old-model', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_shows_the_price_of_each_model_it_offers(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openai', '1', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('gpt-new ($1 in, $2 out per million tokens)', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_shows_only_the_input_price_of_a_model_priced_for_input_alone(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openai', '1', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('gpt-input-only ($2.5 in per million tokens)', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_offers_only_the_newest_model_of_each_family(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['anthropic', '1', '', '']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('claude-opus-older', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_ranks_a_model_priced_for_input_alone_by_its_input_price(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['openai', '1', '', '']);

        $commandTester->execute([]);

        self::assertMatchesRegularExpression('/\] gpt-old .*\] gpt-input-only /', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_lists_the_most_expensive_model_first(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs(['anthropic', '1', '', '']);

        $commandTester->execute([]);

        self::assertSame('claude-fable-new', $this->configuredValue('model'));
    }

    #[DataProvider('middleOfThePriceRangeCases')]
    public function test_it_defaults_to_the_model_in_the_middle_of_the_price_range(string $provider, string $expectedModel): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog.json')));
        $commandTester->setInputs([$provider, '', '', '']);

        $commandTester->execute([]);

        self::assertSame($expectedModel, $this->configuredValue('model'));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function middleOfThePriceRangeCases(): iterable
    {
        yield 'the more expensive of the two middle models of four' => ['anthropic', 'claude-opus-new'];
        yield 'the middle model of five' => ['gemini', 'gemini-c'];
    }

    public function test_it_keeps_claude_opus_5_5_as_the_default_model_when_the_provider_lists_it(): void
    {
        $commandTester = $this->commandTester(new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/init-catalog-listing-the-default-model.json')));

        $commandTester->execute(['--provider' => 'anthropic'], ['interactive' => false]);

        self::assertSame('claude-opus-5-5', $this->configuredValue('model'));
    }

    public function test_it_offers_claude_opus_5_5_as_the_default_model(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['anthropic', '', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Which model should the auditor use? [claude-opus-5-5]:', $this->unwrappedDisplay($commandTester));
        self::assertSame(
            ['provider' => 'anthropic', 'platform' => ['anthropic' => ['api_key' => '%env(ANTHROPIC_API_KEY)%']], 'model' => 'claude-opus-5-5', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_installs_the_bridge_for_the_chosen_provider_in_the_data_directory(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame([['openai', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_derives_the_api_key_variable_from_the_provider_name_by_default(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['gemini', 'gemini-2.5-pro', '', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'gemini', 'platform' => ['gemini' => ['api_key' => '%env(GEMINI_API_KEY)%']], 'model' => 'gemini-2.5-pro', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_folds_a_bridge_package_slug_to_the_platform_config_key(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'open-ai', '--model' => 'gpt-5.4'],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_installs_the_bridge_under_the_normalized_provider_key(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'Open-AI', '--model' => 'gpt-5.4'],
            ['interactive' => false],
        );

        self::assertSame([['openai', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_uses_the_provider_model_and_env_var_options_without_prompting(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => 'MY_CUSTOM_KEY'],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(MY_CUSTOM_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_derives_the_api_key_variable_from_the_provider_option_when_env_var_is_omitted(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openai', '--model' => 'gpt-5.4'],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_installs_the_bridge_for_the_provider_option(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => 'MY_CUSTOM_KEY'],
            ['interactive' => false],
        );

        self::assertSame([['openai', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_leaves_an_existing_configuration_untouched_when_the_overwrite_is_declined(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'no']);

        $commandTester->execute([]);

        self::assertSame(['model' => 'keep-me'], Yaml::parseFile($this->configFile()));
    }

    public function test_it_does_not_install_a_bridge_when_the_overwrite_is_declined(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'no']);

        $commandTester->execute([]);

        self::assertSame([], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_overwrites_an_existing_configuration_with_force_without_asking(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openai', '--model' => 'gpt-5.4', '--force' => true],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    #[DataProvider('providersOverAnExistingConfiguration')]
    public function test_it_rewrites_an_existing_configuration_from_scratch_when_forced(string $provider, string $model, string $envVar): void
    {
        (new Filesystem())->dumpFile($this->configFile(), $this->anthropicConfigurationWithEverythingInitDoesNotWrite());

        $this->commandTester()->execute(
            ['--provider' => $provider, '--model' => $model, '--force' => true],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => $provider, 'platform' => [$provider => ['api_key' => \sprintf('%%env(%s)%%', $envVar)]], 'model' => $model, 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    #[DataProvider('providersOverAnExistingConfiguration')]
    public function test_it_rewrites_an_existing_configuration_from_scratch_when_the_overwrite_is_confirmed(string $provider, string $model, string $envVar): void
    {
        (new Filesystem())->dumpFile($this->configFile(), $this->anthropicConfigurationWithEverythingInitDoesNotWrite());

        $commandTester = $this->commandTester();
        $commandTester->setInputs([$provider, $model, 'yes', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => $provider, 'platform' => [$provider => ['api_key' => \sprintf('%%env(%s)%%', $envVar)]], 'model' => $model, 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function providersOverAnExistingConfiguration(): iterable
    {
        yield 'the same provider' => ['anthropic', 'claude-haiku-4-5', 'ANTHROPIC_API_KEY'];
        yield 'another provider' => ['openai', 'gpt-5.4', 'OPENAI_API_KEY'];
    }

    public function test_it_rebuilds_the_bridge_of_a_configured_machine_under_no_interaction_when_forced(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "provider: ollama\nplatform:\n    ollama: { endpoint: 'http://localhost:11434' }\nmodel: llama3.2\n");

        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'ollama', '--endpoint' => 'http://localhost:11434', '--model' => 'llama3.2', '--force' => true],
            ['interactive' => false],
        );

        self::assertSame([['ollama', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_skips_the_overwrite_confirmation_when_forced(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute(['--force' => true]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_points_at_force_when_the_overwrite_is_declined(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'no']);

        $commandTester->execute([]);

        self::assertStringContainsString('--force', $commandTester->getDisplay());
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('refusedOverAnExistingConfigurationCases')]
    public function test_it_refuses_what_it_cannot_write_before_asking_to_overwrite_the_existing_configuration(array $options): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();

        $commandTester->execute($options);

        self::assertStringNotContainsString('Overwrite it?', $commandTester->getDisplay());
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('refusedOverAnExistingConfigurationCases')]
    public function test_it_reports_the_refusal_rather_than_an_aborted_overwrite(array $options): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();

        self::assertSame(Command::INVALID, $commandTester->execute($options));
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function refusedOverAnExistingConfigurationCases(): iterable
    {
        yield 'a platform whose block it cannot write' => [['--provider' => 'lmstudio', '--model' => 'our-model']];
        yield 'a bedrock model naming no vendor' => [['--provider' => 'bedrock.prod', '--model' => 'claude-opus-4-8']];
        yield 'a platform left without its required base url' => [['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN']];
    }

    public function test_it_overwrites_an_existing_configuration_when_confirmed(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'yes', '']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_its_success_message_points_at_the_docs_instead_of_a_paste_ready_export_line(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);
        $commandTester->execute([]);

        $display = preg_replace('/\s+/', ' ', $commandTester->getDisplay());

        self::assertStringContainsString('docs/configuration.md#providing-the-api-key', (string) $display);
        self::assertStringNotContainsString('export', (string) $display);
    }

    public function test_it_reports_success(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        self::assertSame(Command::SUCCESS, $commandTester->execute([]));
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('blankOrInvalidInputs')]
    public function test_it_rejects_a_blank_or_invalid_input_without_writing_configuration(array $options): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute($options, ['interactive' => false]);

        self::assertSame(Command::INVALID, $exitCode);
        self::assertFileDoesNotExist($this->configFile());
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function blankOrInvalidInputs(): iterable
    {
        yield 'empty provider' => [['--provider' => '', '--model' => 'gpt-5.4']];
        yield 'whitespace provider' => [['--provider' => '   ', '--model' => 'gpt-5.4']];
        yield 'blank model' => [['--provider' => 'openai', '--model' => '   ']];
        yield 'env var with a space' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => 'MY KEY']];
        yield 'env var starting with a digit' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => '1KEY']];
        yield 'env var with a parenthesis' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => 'KEY)']];
        yield 'empty env var' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => '']];
        yield 'provider with invalid utf-8 bytes' => [['--provider' => "caf\xE9", '--model' => 'gpt-5.4']];
        yield 'model with invalid utf-8 bytes' => [['--provider' => 'openai', '--model' => "caf\xE9"]];
        yield 'model read as a container parameter' => [['--provider' => 'openai', '--model' => 'gpt-%v%']];
        yield 'env var with invalid utf-8 bytes' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => "\xE9KEY"]];
    }

    public function test_it_does_not_install_a_bridge_for_a_blank_provider(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => '', '--model' => 'gpt-5.4'], ['interactive' => false]);

        self::assertSame([], $this->recordingBridgeInstaller->installations);
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('violationMessages')]
    public function test_it_explains_why_an_input_was_rejected(array $options, string $expectedMessage): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute($options, ['interactive' => false]);

        self::assertStringContainsString($expectedMessage, $commandTester->getDisplay());
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function violationMessages(): iterable
    {
        yield 'empty provider' => [['--provider' => '', '--model' => 'gpt-5.4'], 'The provider must not be empty.'];
        yield 'invalid utf-8 provider' => [['--provider' => "caf\xE9", '--model' => 'gpt-5.4'], 'The provider must be valid UTF-8 text.'];
        yield 'blank model' => [['--provider' => 'openai', '--model' => ' '], 'The model must not be empty.'];
        yield 'invalid utf-8 model' => [['--provider' => 'openai', '--model' => "caf\xE9"], 'The model must be valid UTF-8 text.'];
        yield 'model read as a container parameter' => [['--provider' => 'openai', '--model' => 'gpt-%v%'], 'would be read as a container parameter'];
        yield 'invalid env var name' => [['--provider' => 'openai', '--model' => 'gpt-5.4', '--env-var' => 'MY KEY'], 'not a valid environment variable name'];
    }

    public function test_it_trims_surrounding_whitespace_from_the_model_and_env_var_options(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openai', '--model' => ' gpt-5.4 ', '--env-var' => ' MY_KEY '],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(MY_KEY)%']], 'model' => 'gpt-5.4', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_leaves_the_configuration_unwritten_when_the_bridge_install_fails(): void
    {
        $xdgConfigPathResolver = new XdgConfigPathResolver($this->configHome, null, null, $this->dataHome);
        $initCommand = new InitCommand(
            $xdgConfigPathResolver,
            new StandaloneConfigFactory(),
            new YamlStandaloneConfigWriter(),
            new FailingBridgeInstaller(),
            new FilesystemCredentialStore($xdgConfigPathResolver),
        );
        $commandTester = new CommandTester($initCommand);

        try {
            $this->expectException(BridgeInstallationFailedException::class);

            $commandTester->execute(['--provider' => 'openai', '--model' => 'gpt-5.4'], ['interactive' => false]);
        } finally {
            self::assertFileDoesNotExist($this->configFile());
        }
    }

    public function test_it_confirms_where_the_configuration_was_written(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('Configuration written to', $commandTester->getDisplay());
    }

    public function test_it_names_the_api_key_variable_the_user_chose(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute(['--env-var' => 'MY_CUSTOM_KEY']);

        $display = preg_replace('/\s+/', ' ', $commandTester->getDisplay());

        self::assertStringContainsString('Export MY_CUSTOM_KEY before auditing', (string) $display);
    }

    /**
     * @throws UnreadableCredentialStoreException
     */
    public function test_it_stores_the_api_key_the_user_pastes(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);

        $commandTester->execute([]);

        self::assertSame('openai-test-key-pasted-at-init', $this->storedCredential('OPENAI_API_KEY'));
    }

    public function test_it_names_the_stored_key_without_printing_it(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);

        $commandTester->execute([]);

        $display = $this->unwrappedDisplay($commandTester);

        self::assertStringContainsString('Stored OPENAI_API_KEY (openai…init)', $display);
        self::assertStringNotContainsString('openai-test-key-pasted-at-init', $display);
    }

    /**
     * @throws UnreadableCredentialStoreException
     */
    public function test_it_stores_nothing_when_the_user_skips_the_key(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertNull($this->storedCredential('OPENAI_API_KEY'));
    }

    public function test_it_does_not_try_to_store_a_key_the_user_skipped(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);
        $commandTester->execute([]);

        $display = $this->unwrappedDisplay($commandTester);

        self::assertStringNotContainsString('could not be stored', $display);
    }

    public function test_it_still_reports_success_when_the_key_cannot_be_stored(): void
    {
        (new Filesystem())->mkdir($this->configHome.'/symfony-security-auditor/credentials.json');

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);

        self::assertSame(Command::SUCCESS, $commandTester->execute([]));
    }

    public function test_it_tells_the_user_to_export_the_variable_when_the_key_cannot_be_stored(): void
    {
        (new Filesystem())->mkdir($this->configHome.'/symfony-security-auditor/credentials.json');

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);
        $commandTester->execute([]);

        $display = $this->unwrappedDisplay($commandTester);

        self::assertStringContainsString('Export OPENAI_API_KEY before auditing instead.', $display);
    }

    public function test_it_does_not_claim_to_have_stored_a_key_it_could_not_store(): void
    {
        (new Filesystem())->mkdir($this->configHome.'/symfony-security-auditor/credentials.json');

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);
        $commandTester->execute([]);

        $display = $this->unwrappedDisplay($commandTester);

        self::assertStringNotContainsString('You can run "audit', $display);
    }

    /**
     * @throws UnreadableCredentialStoreException
     */
    private function storedCredential(string $variableName): ?string
    {
        return (new FilesystemCredentialStore(new XdgConfigPathResolver($this->configHome, null, null, $this->dataHome)))->read($variableName);
    }

    public function test_it_treats_an_empty_answer_as_declining_the_overwrite(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame(['model' => 'keep-me'], Yaml::parseFile($this->configFile()));
    }

    public function test_it_warns_when_it_leaves_the_existing_configuration_untouched(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'no']);

        $commandTester->execute([]);

        self::assertStringContainsString('Aborted', $commandTester->getDisplay());
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('instanceKeyedOptionCases')]
    public function test_it_writes_an_instance_keyed_platform_nested_under_its_instance(array $options, string $expectedApiKey): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute($options, ['interactive' => false]);

        self::assertSame(
            [
                'provider' => 'generic.my_gateway',
                'platform' => ['generic' => ['my_gateway' => ['base_url' => 'https://gw.example', 'api_key' => $expectedApiKey]]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function instanceKeyedOptionCases(): iterable
    {
        yield 'an explicit env var is used verbatim' => [
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            '%env(GATEWAY_TOKEN)%',
        ];

        yield 'an omitted env var is derived from the platform, not the instance' => [
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--base-url' => 'https://gw.example'],
            '%env(GENERIC_API_KEY)%',
        ];
    }

    public function test_it_does_not_ask_for_a_base_url_when_the_platform_has_no_such_key(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('What is the URL of', $commandTester->getDisplay());
    }

    public function test_it_asks_for_a_base_url_when_a_flat_platform_requires_one(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['albert', 'our-model', 'ALBERT_API_KEY', 'https://albert.example']);

        $commandTester->execute([]);

        self::assertStringContainsString('What is the URL of', $commandTester->getDisplay());
    }

    public function test_it_writes_the_base_url_of_a_flat_platform_beside_its_api_key(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'albert', '--model' => 'our-model', '--env-var' => 'ALBERT_API_KEY', '--base-url' => 'https://albert.example'],
            ['interactive' => false],
        );

        self::assertSame(
            [
                'provider' => 'albert',
                'platform' => ['albert' => ['base_url' => 'https://albert.example', 'api_key' => '%env(ALBERT_API_KEY)%']],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_rejects_a_base_url_for_a_platform_that_exposes_none(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'anthropic', '--model' => 'claude-opus-5', '--base-url' => 'https://nope.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_names_the_platforms_that_take_a_base_url_when_rejecting_one(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'anthropic', '--model' => 'claude-opus-5', '--base-url' => 'https://nope.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'albert, amazeeai, azure.<instance>, generic.<instance>, openresponses.<instance>',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_refuses_a_platform_whose_block_it_cannot_write(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'lmstudio', '--model' => 'our-model', '--env-var' => 'LMSTUDIO_API_KEY'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_writes_bedrock_on_the_mantle_route_serving_the_model(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'bedrock.prod', '--model' => 'anthropic.claude-opus-4-8'], ['interactive' => false]);

        self::assertSame(
            [
                'provider' => 'bedrock.prod',
                'platform' => ['bedrock' => ['prod' => ['api' => 'messages', 'api_key' => '%env(BEDROCK_API_KEY)%']]],
                'model' => 'anthropic.claude-opus-4-8',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    /**
     * @param list<string> $expectedPlatforms
     */
    #[DataProvider('bridgeInstallCases')]
    public function test_it_installs_the_bridge_each_route_borrows_its_protocol_from(string $provider, string $model, array $expectedPlatforms): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => $provider, '--model' => $model], ['interactive' => false]);

        self::assertSame(
            [[$expectedPlatforms[0], $this->dataHome.'/symfony-security-auditor', ...\array_slice($expectedPlatforms, 1)]],
            $this->recordingBridgeInstaller->installations,
        );
    }

    public function test_it_installs_every_bridge_a_route_needs_in_a_single_composer_run(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'bedrock.prod', '--model' => 'openai.gpt-oss-120b'], ['interactive' => false]);

        self::assertCount(1, $this->recordingBridgeInstaller->installations);
    }

    public function test_it_names_the_provider_it_installs_support_for(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'bedrock.prod', '--model' => 'openai.gpt-oss-120b'], ['interactive' => false]);

        self::assertStringContainsString('Installing support for AWS Bedrock — this can take a minute…', $this->unwrappedDisplay($commandTester));
    }

    /**
     * @return iterable<string, array{string, string, list<string>}>
     */
    public static function bridgeInstallCases(): iterable
    {
        yield 'bedrock on chat completions borrows the generic bridge' => ['bedrock.prod', 'openai.gpt-oss-120b', ['bedrock.prod', 'generic']];
        yield 'bedrock on messages needs nothing more' => ['bedrock.prod', 'anthropic.claude-opus-4-8', ['bedrock.prod']];
        yield 'any other platform installs its own bridge alone' => ['openai', 'openai.gpt-oss-120b', ['openai']];
    }

    public function test_it_writes_nothing_for_a_bedrock_model_that_names_no_vendor(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'bedrock.prod', '--model' => 'claude-opus-4-8'], ['interactive' => false]);

        self::assertSame(Command::INVALID, $exitCode);
        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_it_says_what_a_hand_written_platform_needs_instead(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'higgsfield', '--model' => 'our-model', '--env-var' => 'HIGGSFIELD_API_KEY'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'needs an "api_secret" beside the api_key, which "init" does not ask for',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_writes_nothing_for_a_platform_it_cannot_configure(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'transformersphp', '--model' => 'our-model', '--env-var' => 'TRANSFORMERS_API_KEY'],
            ['interactive' => false],
        );

        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_it_still_installs_the_bridge_of_a_platform_whose_block_it_cannot_write(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'lmstudio', '--model' => 'our-model'], ['interactive' => false]);

        self::assertSame([['lmstudio', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_it_prints_the_block_to_complete_for_a_platform_whose_block_it_cannot_write(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'higgsfield', '--model' => 'our-model'], ['interactive' => false]);

        self::assertStringContainsString("api_secret: '%env(HIGGSFIELD_API_SECRET)%'", $commandTester->getDisplay());
    }

    public function test_it_prints_the_block_with_the_model_it_was_given_trimmed(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'higgsfield', '--model' => ' our-model '], ['interactive' => false]);

        self::assertStringContainsString("model: our-model\n", $commandTester->getDisplay());
    }

    public function test_it_prints_the_block_as_yaml_ready_to_paste(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'higgsfield'], ['interactive' => false]);

        self::assertStringContainsString(
            <<<'YAML'
                provider: higgsfield
                platform:
                    higgsfield:
                        api_key: '%env(HIGGSFIELD_API_KEY)%'
                        api_secret: '%env(HIGGSFIELD_API_SECRET)%'
                model: '<model id>'
                YAML,
            $commandTester->getDisplay(),
        );
    }

    public function test_the_block_it_prints_reads_back_the_model_it_was_given_as_a_string(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'lmstudio', '--model' => '.inf'], ['interactive' => false]);

        preg_match('/^"?provider"?: .*/ms', $commandTester->getDisplay(), $block);
        self::assertSame(
            ['provider' => 'lmstudio', 'platform' => ['lmstudio' => ['host_url' => 'http://127.0.0.1:1234']], 'model' => '.inf'],
            Yaml::parse($block[0] ?? ''),
        );
    }

    public function test_the_configuration_it_writes_reads_back_the_model_it_was_given_as_a_string(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'openai', '--model' => '.nan'], ['interactive' => false]);

        self::assertSame(
            ['provider' => 'openai', 'platform' => ['openai' => ['api_key' => '%env(OPENAI_API_KEY)%']], 'model' => '.nan', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    #[DataProvider('platformsTheStandaloneBinaryCannotBootCases')]
    public function test_it_refuses_a_platform_the_standalone_binary_cannot_boot(string $provider): void
    {
        $commandTester = $this->commandTester();

        self::assertSame(Command::INVALID, $commandTester->execute(['--provider' => $provider, '--model' => 'our-model'], ['interactive' => false]));
    }

    #[DataProvider('platformsTheStandaloneBinaryCannotBootCases')]
    public function test_it_installs_no_bridge_for_a_platform_the_standalone_binary_cannot_boot(string $provider): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => $provider, '--model' => 'our-model'], ['interactive' => false]);

        self::assertSame([], $this->recordingBridgeInstaller->installations);
    }

    #[DataProvider('platformsTheStandaloneBinaryCannotBootCases')]
    public function test_it_offers_no_block_to_paste_for_a_platform_the_standalone_binary_cannot_boot(string $provider): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => $provider, '--model' => 'our-model'], ['interactive' => false]);

        self::assertStringNotContainsString('platform:', $commandTester->getDisplay());
    }

    public function test_it_says_why_the_standalone_binary_cannot_boot_a_platform_wrapping_others(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'failover.prod', '--model' => 'our-model'], ['interactive' => false]);

        self::assertStringContainsString(
            '"failover.prod" wraps other platforms through a rate limiter service, which only a Symfony application defines',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_says_a_platform_wrapping_others_cannot_boot_before_asking_for_an_instance(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'cache', '--model' => 'our-model'], ['interactive' => false]);

        self::assertStringContainsString(
            '"cache" wraps other platforms through the serializer service, which only a Symfony application defines',
            $this->unwrappedDisplay($commandTester),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function platformsTheStandaloneBinaryCannotBootCases(): iterable
    {
        yield 'failover, named without an instance' => ['failover'];
        yield 'failover, named with one' => ['failover.prod'];
        yield 'cache' => ['cache.prod'];
    }

    public function test_it_puts_the_model_it_was_given_into_the_block(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'lmstudio', '--model' => 'qwen3-coder'], ['interactive' => false]);

        self::assertStringContainsString('model: qwen3-coder', $commandTester->getDisplay());
    }

    public function test_it_leaves_a_placeholder_for_the_model_it_was_not_given(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'lmstudio'], ['interactive' => false]);

        self::assertStringContainsString("model: '<model id>'", $commandTester->getDisplay());
    }

    public function test_it_refuses_an_instance_keyed_platform_named_without_an_instance(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_shows_the_instance_syntax_when_the_instance_is_missing(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'openresponses', '--model' => 'our-model', '--env-var' => 'TOKEN'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'use "openresponses.<instance>", for example "openresponses.my_gateway"',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_writes_nothing_for_an_instance_keyed_platform_named_without_an_instance(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_it_writes_a_numbered_instance_other_than_zero(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.42', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(
            [
                'provider' => 'generic.42',
                'platform' => ['generic' => [42 => ['base_url' => 'https://gw.example', 'api_key' => '%env(GATEWAY_TOKEN)%']]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_names_the_missing_platform_even_when_a_base_url_is_given(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => '.gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'names no platform before the dot',
            $this->unwrappedDisplay($commandTester),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function textThatIsNotPlain(): iterable
    {
        yield 'a provider carrying a terminal escape sequence' => [['--provider' => "generic.\e]0;pwned\x07gateway", '--model' => 'our-model', '--env-var' => 'TOKEN'], 'The provider must not hold a control character, a line break or a bidirectional override.', "\e]0;pwned"];
        yield 'a provider carrying an eight-bit control' => [['--provider' => "generic.\u{9B}2Jgateway", '--model' => 'our-model', '--env-var' => 'TOKEN'], 'The provider must not hold a control character, a line break or a bidirectional override.', "\u{9B}"];
        yield 'a hand-written platform carrying a terminal escape sequence' => [['--provider' => "azure.x\e]0;pwned\x07y", '--model' => 'our-model', '--env-var' => 'TOKEN'], 'The provider must not hold a control character, a line break or a bidirectional override.', "\e]0;pwned"];
        yield 'a model carrying a workflow command line' => [['--provider' => 'bedrock.x', '--model' => "gpt\n::stop-commands::pwned", '--env-var' => 'TOKEN'], 'The model must not hold a control character, a line break or a bidirectional override.', "\n::stop-commands::"];
        yield 'a model reversing its direction' => [['--provider' => 'openai', '--model' => "gpt\u{202E}denwp", '--env-var' => 'TOKEN'], 'The model must not hold a control character, a line break or a bidirectional override.', "\u{202E}"];
        yield 'a model for a hand-written platform carrying an eight-bit control' => [['--provider' => 'higgsfield', '--model' => "gpt\u{9B}2J\u{202E}rev", '--env-var' => 'TOKEN'], 'The model must not hold a control character, a line break or a bidirectional override.', "\u{9B}"];
        yield 'a model for a hand-written platform that is not UTF-8' => [['--provider' => 'higgsfield', '--model' => "caf\xE9", '--env-var' => 'TOKEN'], 'The model must be valid UTF-8 text.', "\xE9"];
    }

    /**
     * @param array<string, string> $input
     */
    #[DataProvider('textThatIsNotPlain')]
    public function test_it_refuses_a_provider_or_model_that_is_not_plain_text_before_quoting_it(array $input, string $refusal, string $rawText): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute($input, ['interactive' => false]);

        self::assertSame(Command::INVALID, $commandTester->getStatusCode());
        self::assertSame(1, substr_count($this->unwrappedDisplay($commandTester), $refusal));
        self::assertStringNotContainsString($rawText, $commandTester->getDisplay());
        self::assertStringNotContainsString('Downloading', $commandTester->getDisplay());
        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_the_summary_quotes_an_accented_provider_and_model_as_written(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.équipe', '--model' => "modèle\tété", '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString('generic.équipe', $this->unwrappedDisplay($commandTester));
        self::assertStringContainsString("modèle\tété", $commandTester->getDisplay());
        self::assertSame(
            ['provider' => 'generic.équipe', 'platform' => ['generic' => ['équipe' => ['base_url' => 'https://gw.example', 'api_key' => '%env(TOKEN)%']]], 'model' => "modèle\tété", 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_refuses_an_instance_name_the_config_cannot_be_read_back_with(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.0', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
        self::assertStringContainsString(
            'cannot be read back with: "0" is read back as a list entry, not a name.',
            $this->unwrappedDisplay($commandTester),
        );
    }

    #[DataProvider('instanceNamesTheYamlLibraryDecides')]
    public function test_it_never_writes_an_instance_name_the_config_cannot_be_read_back_with(string $instance): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.'.$instance, '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        if (Command::INVALID === $exitCode) {
            self::assertStringContainsString('cannot be read back with', $this->unwrappedDisplay($commandTester));

            return;
        }

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertSame(
            ['provider' => 'generic.'.$instance, 'platform' => ['generic' => [$instance => ['base_url' => 'https://gw.example', 'api_key' => '%env(TOKEN)%']]], 'model' => 'our-model', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function instanceNamesTheYamlLibraryDecides(): iterable
    {
        yield 'infinity' => ['.inf'];
        yield 'not-a-number' => ['.nan'];
        yield 'infinity in capitals' => ['.INF'];
        yield 'the merge key' => ['<<'];
    }

    public function test_it_names_the_stray_instance_before_the_base_url_rule(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'ollama.x', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'takes a single connection block',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_refuses_an_instance_the_container_would_read_as_a_parameter(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.%gw%', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
        self::assertStringContainsString(
            'would be read as a container parameter',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_refuses_an_instance_named_by_an_environment_placeholder_without_writing_anything(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.%env(GATEWAY)%', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(
            [Command::INVALID, true, [], false],
            [
                $exitCode,
                str_contains($this->unwrappedDisplay($commandTester), 'uses an instance name holding "%...%"'),
                $this->recordingBridgeInstaller->installations,
                file_exists($this->configFile()),
            ],
            $commandTester->getDisplay(),
        );
    }

    public function test_it_refuses_a_missing_base_url_when_the_prompt_reaches_end_of_input(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([]);

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN'],
        );

        self::assertSame(Command::INVALID, $exitCode);
        self::assertStringContainsString('requires a base URL', $this->unwrappedDisplay($commandTester));
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('consoleMarkupCases')]
    public function test_it_reports_a_value_holding_console_markup_as_written(array $options, string $expected): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute($options, ['interactive' => false]);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString($expected, $this->unwrappedDisplay($commandTester));
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function consoleMarkupCases(): iterable
    {
        yield 'a model naming an unknown colour' => [['--provider' => 'openai', '--model' => 'a<fg=nope>model', '--env-var' => 'TOKEN'], 'a<fg=nope>model'];
        yield 'a provider naming an unknown colour' => [['--provider' => 'generic.x<fg=nope>y', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'], 'generic.x<fg=nope>y'];
        yield 'a provider holding a known tag is not swallowed' => [['--provider' => 'generic.x<info>y', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'], 'generic.x<info>y'];
    }

    public function test_it_says_the_bridge_is_downloading_before_the_wait(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'Installing support for your OpenAI-compatible gateway — this can take a minute…',
            $this->unwrappedDisplay($commandTester),
        );
    }

    #[DataProvider('resolvedValueCases')]
    public function test_it_lists_the_values_it_resolved(string $label, string $value): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            \sprintf('%s %s', $label, $value),
            $this->unwrappedDisplay($commandTester),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function resolvedValueCases(): iterable
    {
        yield 'the provider it configured' => ['Provider', 'generic.my_gateway'];
        yield 'the model it wrote' => ['Model', 'our-model'];
        yield 'the variable the key is read from' => ['API key variable', 'GATEWAY_TOKEN'];
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('refusedProviderCases')]
    public function test_it_installs_no_bridge_for_a_provider_it_refuses(array $options): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute($options, ['interactive' => false]);

        self::assertSame([], $this->recordingBridgeInstaller->installations);
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function refusedProviderCases(): iterable
    {
        yield 'an instance-keyed platform with no instance' => [['--provider' => 'generic', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example']];
        yield 'an instance name yaml cannot key by' => [['--provider' => 'generic.0', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example']];
        yield 'an environment variable name that is not one' => [['--provider' => 'generic.gw', '--model' => 'our-model', '--env-var' => '9TOKEN', '--base-url' => 'https://gw.example']];
        yield 'a base url read as a container parameter' => [['--provider' => 'generic.gw', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example/%v%']];
        yield 'a required base url left empty' => [['--provider' => 'albert', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => '']];
    }

    public function test_it_refuses_the_provider_before_asking_anything_else(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['generic']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('Which model should the auditor use?', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_refuses_a_base_url_the_container_would_read_as_a_parameter(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example/%v%'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
        self::assertStringContainsString(
            'would be read as a container parameter',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_writes_a_percent_encoded_base_url_escaped_for_the_container(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example/v1%2Fx%3Fy'],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'generic.my_gateway', 'platform' => ['generic' => ['my_gateway' => ['base_url' => 'https://gw.example/v1%%2Fx%%3Fy', 'api_key' => '%env(TOKEN)%']]], 'model' => 'our-model', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_still_refuses_an_env_placeholder_inside_a_base_url(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://%env(GATEWAY_HOST)%/v1'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_accepts_a_base_url_that_is_an_env_placeholder(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => '%env(GATEWAY_URL)%'],
            ['interactive' => false],
        );

        self::assertSame(
            [
                'provider' => 'generic.my_gateway',
                'platform' => ['generic' => ['my_gateway' => ['base_url' => '%env(GATEWAY_URL)%', 'api_key' => '%env(TOKEN)%']]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_refuses_an_instance_the_container_cannot_name_a_service_by(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => "generic.o'brien", '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
        self::assertStringContainsString(
            'a service name cannot contain',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_refuses_zero_as_an_instance_name(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.0', '--model' => 'our-model', '--env-var' => 'TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_refuses_a_provider_naming_no_platform_before_the_dot(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => '.anthropic', '--model' => 'claude-opus-5', '--env-var' => 'TOKEN'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'names no platform before the dot',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_writes_a_hyphenated_instance_under_the_key_symfony_will_use(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my-gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(
            [
                'provider' => 'generic.my_gateway',
                'platform' => ['generic' => ['my_gateway' => ['base_url' => 'https://gw.example', 'api_key' => '%env(GATEWAY_TOKEN)%']]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_refuses_a_flat_platform_given_an_instance(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'anthropic.prod', '--model' => 'claude-opus-5', '--env-var' => 'ANTHROPIC_API_KEY'],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_says_to_drop_the_instance_from_a_flat_platform(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'anthropic.prod', '--model' => 'claude-opus-5', '--env-var' => 'ANTHROPIC_API_KEY'],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'drop the instance and use "anthropic"',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_keeps_the_instance_name_as_the_user_typed_it(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.myGateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(
            [
                'provider' => 'generic.myGateway',
                'platform' => ['generic' => ['myGateway' => ['base_url' => 'https://gw.example', 'api_key' => '%env(GATEWAY_TOKEN)%']]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_installs_the_platform_bridge_rather_than_one_named_after_the_instance(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => 'https://gw.example'],
            ['interactive' => false],
        );

        self::assertSame(
            'symfony/ai-generic-platform',
            ComposerBridgeInstaller::packageFor($this->recordingBridgeInstaller->installations[0][0]),
        );
    }

    public function test_it_asks_for_a_base_url_when_the_provider_selects_a_platform_instance(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['generic.my_gateway', 'https://gw.example', 'our-model']);

        $commandTester->execute(['--env-var' => 'GATEWAY_TOKEN']);

        self::assertSame(
            [
                'provider' => 'generic.my_gateway',
                'platform' => ['generic' => ['my_gateway' => ['base_url' => 'https://gw.example', 'api_key' => '%env(GATEWAY_TOKEN)%']]],
                'model' => 'our-model',
                'audit' => ['report_static_findings' => true],
            ],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_writes_nothing_when_a_required_base_url_is_answered_empty(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['generic.my_gateway', '']);

        $commandTester->execute([]);

        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_it_refuses_an_empty_base_url_rather_than_writing_a_config_that_cannot_boot(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--env-var' => 'GATEWAY_TOKEN', '--base-url' => ''],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_says_a_base_url_is_required_when_none_is_given(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'albert', '--model' => 'our-model', '--env-var' => 'ALBERT_API_KEY', '--base-url' => '  '],
            ['interactive' => false],
        );

        self::assertStringContainsString(
            'requires a base URL, so nothing was written',
            $this->unwrappedDisplay($commandTester),
        );
    }

    public function test_it_writes_a_local_platform_with_its_endpoint_and_no_credential(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['ollama', 'http://localhost:11434', 'llama3.2']);

        $commandTester->execute([]);

        self::assertSame(
            ['provider' => 'ollama', 'platform' => ['ollama' => ['endpoint' => 'http://localhost:11434']], 'model' => 'llama3.2', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_never_asks_for_a_key_to_store_when_it_wrote_no_credential(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['ollama', 'http://localhost:11434', 'llama3.2']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('Paste the API key', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_writes_the_endpoint_and_the_credential_when_both_are_given(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'ollama', '--model' => 'llama3.2', '--endpoint' => 'https://ollama.com', '--env-var' => 'OLLAMA_API_KEY'],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'ollama', 'platform' => ['ollama' => ['endpoint' => 'https://ollama.com', 'api_key' => '%env(OLLAMA_API_KEY)%']], 'model' => 'llama3.2', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_refuses_a_platform_that_declares_no_default_endpoint_when_none_is_given(): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'ollama', '--model' => 'llama3.2'], ['interactive' => false]);

        self::assertSame(Command::INVALID, $exitCode);
    }

    public function test_it_writes_nothing_when_it_refuses_the_missing_endpoint(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'ollama', '--model' => 'llama3.2'], ['interactive' => false]);

        self::assertFileDoesNotExist($this->configFile());
    }

    public function test_it_drops_the_credential_when_asked_to_write_none(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'generic.my_gateway', '--model' => 'our-model', '--base-url' => 'https://gw.example', '--no-api-key' => true],
            ['interactive' => false],
        );

        self::assertSame(
            ['provider' => 'generic.my_gateway', 'platform' => ['generic' => ['my_gateway' => ['base_url' => 'https://gw.example']]], 'model' => 'our-model', 'audit' => ['report_static_findings' => true]],
            Yaml::parseFile($this->configFile()),
        );
    }

    public function test_it_leaves_the_api_key_row_out_when_the_configuration_carries_no_credential(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(
            ['--provider' => 'ollama', '--model' => 'llama3.2', '--endpoint' => 'http://localhost:11434'],
            ['interactive' => false],
        );

        self::assertSame([false, true], [str_contains($this->unwrappedDisplay($commandTester), 'API key variable'), str_contains($this->unwrappedDisplay($commandTester), 'Provider ollama Model llama3.2')]);
    }

    #[DataProvider('inapplicableOptionCases')]
    public function test_it_refuses_an_option_the_platform_does_not_take(string $option, string $value): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(
            ['--provider' => 'anthropic', '--model' => 'claude-opus-5', $option => $value],
            ['interactive' => false],
        );

        self::assertSame(Command::INVALID, $exitCode);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function inapplicableOptionCases(): iterable
    {
        yield 'an endpoint for a platform declaring none' => ['--endpoint', 'http://localhost:11434'];
        yield 'an omitted key for a platform requiring one' => ['--no-api-key', '1'];
    }

    public function test_it_offers_to_keep_the_default_endpoint_when_the_platform_carries_one(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['deepgram', 'nova-3', 'DEEPGRAM_API_KEY', '', '']);

        $commandTester->execute([]);

        self::assertStringContainsString('or leave it empty to keep the default', $this->unwrappedDisplay($commandTester));
    }

    public function test_it_offers_no_such_default_for_the_platform_that_declares_none(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['ollama', 'http://localhost:11434', 'llama3.2']);

        $commandTester->execute([]);

        self::assertStringNotContainsString('or leave it empty to keep the default', $this->unwrappedDisplay($commandTester));
    }

    #[DataProvider('platformsTheBundleDoesNotDeclare')]
    public function test_it_refuses_a_platform_the_bundled_ai_bundle_does_not_declare(string $provider): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => $provider, '--model' => 'llama-4-scout'], ['interactive' => false]);

        self::assertSame(
            [Command::INVALID, [], false],
            [$exitCode, $this->recordingBridgeInstaller->installations, is_file($this->configFile())],
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function platformsTheBundleDoesNotDeclare(): iterable
    {
        yield 'meta, which symfony/ai-bundle 0.14 dropped' => ['meta'];
        yield 'a misspelled platform' => ['antropic'];
        yield 'an undeclared platform named with an instance' => ['meta.prod'];
    }

    public function test_it_names_the_platforms_it_knows_when_refusing_one_the_bundle_does_not_declare(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'meta', '--model' => 'llama-4-scout'], ['interactive' => false]);

        self::assertStringContainsString(
            '"meta" is not a platform the bundled symfony/ai-bundle declares, so nothing was written and no bridge was installed. Pick one of albert, amazeeai, anthropic,',
            $this->unwrappedDisplay($commandTester),
        );
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('handWrittenPlatformsNamingAnUnusableInstance')]
    public function test_a_hand_written_platform_refuses_an_instance_the_written_path_refuses(array $options, string $refusal): void
    {
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute([...$options, '--model' => 'our-model'], ['interactive' => false]);

        self::assertSame(
            [Command::INVALID, [], true],
            [$exitCode, $this->recordingBridgeInstaller->installations, str_contains($this->unwrappedDisplay($commandTester), $refusal)],
            $commandTester->getDisplay(),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, string}>
     */
    public static function handWrittenPlatformsNamingAnUnusableInstance(): iterable
    {
        yield 'an instance YAML reads back as a list entry' => [['--provider' => 'azure.0'], 'uses an instance name the config file cannot be read back with'];
        yield 'an instance the container reads as a parameter' => [['--provider' => 'azure.%gw%'], 'would be read as a container parameter'];
        yield 'an instance no service can be named after' => [['--provider' => "azure.o'brien"], 'a character a service name cannot contain'];
        yield 'an instance on a platform taking a single block' => [['--provider' => 'lmstudio.x'], 'takes a single connection block and names no instance'];
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('handWrittenPlatformsGivenTwoThingsToRefuse')]
    public function test_a_hand_written_platform_names_what_comes_first_when_two_things_are_refused(array $options, string $refusal, string $laterRefusal): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute($options, ['interactive' => false]);

        self::assertSame(
            [true, false],
            [str_contains($this->unwrappedDisplay($commandTester), $refusal), str_contains($this->unwrappedDisplay($commandTester), $laterRefusal)],
            $commandTester->getDisplay(),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function handWrittenPlatformsGivenTwoThingsToRefuse(): iterable
    {
        yield 'the instance before the model' => [['--provider' => 'higgsfield.x', '--model' => "caf\xE9"], 'takes a single connection block and names no instance', 'The model must be valid UTF-8 text.'];
        yield 'the model before the variable name' => [['--provider' => 'higgsfield', '--model' => "caf\xE9", '--env-var' => 'NOT-A-NAME'], 'The model must be valid UTF-8 text.', 'is not a valid environment variable name'];
    }

    public function test_a_hand_written_platform_refuses_a_key_pasted_as_the_variable_name_without_echoing_it(): void
    {
        $pastedKey = 'sk-ant-api03-PASTEDKEYPASTEDKEYPASTEDKEY1234';
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute(['--provider' => 'higgsfield', '--model' => 'our-model', '--env-var' => $pastedKey], ['interactive' => false]);

        self::assertSame(
            [Command::INVALID, [], false, true],
            [
                $exitCode,
                $this->recordingBridgeInstaller->installations,
                str_contains($commandTester->getDisplay(), $pastedKey),
                str_contains($this->unwrappedDisplay($commandTester), 'is not a valid environment variable name'),
            ],
        );
    }

    public function test_a_hand_written_platform_still_accepts_a_valid_variable_name(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute(['--provider' => 'higgsfield', '--model' => 'our-model', '--env-var' => ' HIGGSFIELD_API_KEY '], ['interactive' => false]);

        self::assertSame([['higgsfield', $this->dataHome.'/symfony-security-auditor']], $this->recordingBridgeInstaller->installations);
    }

    public function test_a_run_that_cannot_ask_configures_anthropic_when_no_provider_is_given(): void
    {
        $this->commandTester()->execute([], ['interactive' => false]);

        self::assertSame('anthropic', $this->configuredValue('provider'));
    }

    public function test_it_configures_anthropic_when_the_input_ends_before_any_answer(): void
    {
        $exitCode = $this->commandTester()->execute([]);

        self::assertSame([Command::SUCCESS, 'anthropic'], [$exitCode, $this->configuredValue('provider')]);
    }

    public function test_it_says_that_it_continues_without_interaction_when_the_input_ends_before_any_answer(): void
    {
        $commandTester = $this->commandTester();

        $commandTester->execute([]);

        self::assertStringContainsString('> No answer was given: init continues as with --no-interaction. Installing support for Anthropic', $this->unwrappedDisplay($commandTester));
    }

    /**
     * @param list<string> $answers
     */
    #[DataProvider('answersThatNameNoProvider')]
    public function test_once_the_input_ended_it_prints_what_a_run_that_cannot_ask_prints(array $answers): void
    {
        $unasked = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());
        $unasked->execute([], ['interactive' => false]);
        (new Filesystem())->remove($this->configFile());
        $ended = $this->commandTester(recordingConnectionTestRunner: new RecordingConnectionTestRunner());
        $ended->setInputs($answers);

        $ended->execute([]);

        self::assertStringEndsWith('init continues as with --no-interaction.'.$this->unwrappedDisplay($unasked), $this->unwrappedDisplay($ended));
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function answersThatNameNoProvider(): iterable
    {
        yield 'no answer' => [[]];
        yield 'an empty answer' => [['']];
    }

    public function test_it_configures_anthropic_when_the_input_ends_after_an_empty_answer(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['']);

        $exitCode = $commandTester->execute([]);

        self::assertSame([Command::SUCCESS, 'anthropic'], [$exitCode, $this->configuredValue('provider')]);
    }

    public function test_it_stops_asking_an_input_that_keeps_answering_nothing(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['', '', '', 'openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame('anthropic', $this->configuredValue('provider'));
    }

    public function test_away_from_a_terminal_it_still_takes_the_third_answer(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs(['', '', 'openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame('openai', $this->configuredValue('provider'));
    }

    public function test_it_stops_asking_which_provider_an_input_that_keeps_answering_nothing(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Cloud->value, '', '', '', 'vertexai', 'gemini-3-pro', '']);

        $commandTester->execute([]);

        self::assertSame('anthropic', $this->configuredValue('provider'));
    }

    public function test_it_configures_anthropic_when_the_input_ends_before_the_provider_is_named(): void
    {
        $commandTester = $this->commandTester();
        $commandTester->setInputs([ModelAccess::Subscription->value]);

        $exitCode = $commandTester->execute([]);

        self::assertSame([Command::SUCCESS, 'anthropic'], [$exitCode, $this->configuredValue('provider')]);
    }

    public function test_at_a_terminal_it_asks_again_for_as_long_as_the_answer_is_empty(): void
    {
        $standardInput = self::createStub(StandardInputInterface::class);
        $standardInput->method('isTerminal')->willReturn(true);
        $commandTester = $this->commandTester(standardInput: $standardInput);
        $commandTester->setInputs(['', '', '', 'openai', 'gpt-5.4', '']);

        $commandTester->execute([]);

        self::assertSame('openai', $this->configuredValue('provider'));
    }

    public function test_a_run_that_cannot_ask_leaves_an_existing_configuration_untouched(): void
    {
        (new Filesystem())->dumpFile($this->configFile(), "model: keep-me\n");
        $commandTester = $this->commandTester();

        $exitCode = $commandTester->execute([], ['interactive' => false]);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString('Aborted; the existing configuration was left untouched (use --force to overwrite).', $this->unwrappedDisplay($commandTester));
        self::assertSame(['model' => 'keep-me'], Yaml::parseFile($this->configFile()));
        self::assertSame([], $this->recordingBridgeInstaller->installations);
    }

    /**
     * @param list<string> $pulledModels
     */
    private function commandTester(?PricedModelListInterface $pricedModelList = null, ?RecordingConnectionTestRunner $recordingConnectionTestRunner = null, array $pulledModels = [], StandardInputInterface $standardInput = new StandardInput()): CommandTester
    {
        $pulledModelList = self::createStub(PulledModelListInterface::class);
        $pulledModelList->method('pulledModels')->willReturn($pulledModels);
        $xdgConfigPathResolver = new XdgConfigPathResolver($this->configHome, null, null, $this->dataHome);
        $initCommand = new InitCommand(
            $xdgConfigPathResolver,
            new StandaloneConfigFactory(),
            new YamlStandaloneConfigWriter(),
            $this->recordingBridgeInstaller,
            new FilesystemCredentialStore($xdgConfigPathResolver),
            pricedModelList: $pricedModelList,
            connectionTestRunner: $recordingConnectionTestRunner,
            pulledModelList: $pulledModelList,
            standardInput: $standardInput,
        );

        return new CommandTester($initCommand);
    }

    private function anthropicConfigurationWithEverythingInitDoesNotWrite(): string
    {
        return "provider: anthropic\nplatform:\n    anthropic: { api_key: '%env(ANTHROPIC_API_KEY)%' }\nmodel: claude-opus-4-8\nattacker_model: claude-opus-4-8\nreviewer_model: claude-haiku-4-5\naudit:\n    escalation:\n        enabled: true\n        cheap_model: claude-haiku-4-5\n    budget:\n        max_cost_usd: 5.0\nprivacy:\n    offline_only: true\nhttp_timeout: 900\n";
    }

    private function unwrappedDisplay(CommandTester $commandTester): string
    {
        return (string) preg_replace('/\s+/', ' ', $commandTester->getDisplay());
    }

    private function configuredValue(string $key): mixed
    {
        $configuration = Yaml::parseFile($this->configFile());
        self::assertIsArray($configuration);

        return $configuration[$key] ?? null;
    }

    private function configFile(): string
    {
        return $this->configHome.'/symfony-security-auditor/config.yaml';
    }

    /**
     * @throws UnreadableCredentialStoreException
     */
    public function test_it_replaces_a_credential_file_it_cannot_parse_when_storing_the_key(): void
    {
        (new Filesystem())->dumpFile($this->configHome.'/symfony-security-auditor/credentials.json', 'not json{');

        $commandTester = $this->commandTester();
        $commandTester->setInputs(['openai', 'gpt-5.4', 'openai-test-key-pasted-at-init']);
        $commandTester->execute([]);

        self::assertSame('openai-test-key-pasted-at-init', $this->storedCredential('OPENAI_API_KEY'));
    }

    public function test_it_explains_when_the_terminal_cannot_hide_the_key(): void
    {
        $commandTester = $this->commandTesterThatCannotHideInput();
        $commandTester->setInputs(['openai', 'gpt-5.4']);

        self::assertSame(Command::SUCCESS, $commandTester->execute([]));
        $display = $this->unwrappedDisplay($commandTester);

        self::assertStringContainsString('cannot hide what you type', $display);
        self::assertStringContainsString('export OPENAI_API_KEY before auditing', $display);
    }

    /**
     * @throws UnreadableCredentialStoreException
     */
    public function test_it_stores_nothing_when_the_terminal_cannot_hide_the_key(): void
    {
        $commandTester = $this->commandTesterThatCannotHideInput();
        $commandTester->setInputs(['openai', 'gpt-5.4']);

        $commandTester->execute([]);

        self::assertNull($this->storedCredential('OPENAI_API_KEY'));
    }

    private function commandTesterThatCannotHideInput(): CommandTester
    {
        $xdgConfigPathResolver = new XdgConfigPathResolver($this->configHome, null, null, $this->dataHome);

        return new CommandTester(new InitCommand(
            $xdgConfigPathResolver,
            new StandaloneConfigFactory(),
            new YamlStandaloneConfigWriter(),
            $this->recordingBridgeInstaller,
            new FilesystemCredentialStore($xdgConfigPathResolver),
            credentialPrompt: new UnhideableCredentialPrompt(),
        ));
    }
}
