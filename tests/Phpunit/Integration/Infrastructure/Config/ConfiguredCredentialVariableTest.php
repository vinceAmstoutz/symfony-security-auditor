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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Infrastructure\Config;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ConfiguredCredentialVariable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ConfiguredProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\XdgConfigPathResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\WorkloadIdentity\WorkloadIdentityFederation;

final class ConfiguredCredentialVariableTest extends TestCase
{
    private Filesystem $filesystem;

    private string $configHome;

    #[Override]
    protected function setUp(): void
    {
        $this->filesystem = new Filesystem();
        $this->configHome = sys_get_temp_dir().'/ssa-configured-variable-'.bin2hex(random_bytes(6));
    }

    #[Override]
    protected function tearDown(): void
    {
        $this->filesystem->remove($this->configHome);
    }

    public function test_it_names_the_variable_the_configuration_reads_the_key_from(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertSame('ANTHROPIC_API_KEY', $this->configuredCredentialVariable()->name());
    }

    public function test_it_names_the_variable_behind_a_credential_file(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(file:ANTHROPIC_API_KEY_FILE)%'\n");

        self::assertSame('ANTHROPIC_API_KEY_FILE', $this->configuredCredentialVariable()->name());
    }

    #[DataProvider('configurationsNamingNoVariable')]
    public function test_it_names_no_variable_when_the_configuration_points_at_none(string $config): void
    {
        $this->writeConfig($config);

        self::assertNull($this->configuredCredentialVariable()->name());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function configurationsNamingNoVariable(): iterable
    {
        yield 'a literal key' => ["platform:\n    anthropic:\n        api_key: 'anthropic-test-key-literal'\n"];
        yield 'a provider needing no key' => ["platform:\n    ollama:\n        host_url: 'http://localhost:11434'\n"];
        yield 'no platform block' => ["model: 'claude-opus-5'\n"];
        yield 'a platform block that is not a map' => ["platform: 'anthropic'\n"];
        yield 'unparsable yaml' => ["platform:\n  - [\n"];
        yield 'a document that is not a map' => ["- just\n- a list\n"];
    }

    public function test_it_names_no_variable_before_a_configuration_exists(): void
    {
        self::assertNull($this->configuredCredentialVariable()->name());
    }

    public function test_it_names_no_variable_when_no_configuration_directory_can_be_resolved(): void
    {
        self::assertNull((new ConfiguredCredentialVariable(new XdgConfigPathResolver(null, null, null)))->name());
    }

    public function test_it_names_no_provider_among_several_platforms_none_selects(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n    openai:\n        api_key: '%env(OPENAI_API_KEY)%'\n");

        self::assertNull($this->configuredCredentialVariable()->provider());
    }

    public function test_it_names_the_only_platform_as_the_provider(): void
    {
        $this->writeConfig("platform:\n    openai:\n        api_key: '%env(OPENAI_API_KEY)%'\n");

        self::assertEquals(new ConfiguredProvider('openai', takesApiKey: true, apiKeyVariable: 'OPENAI_API_KEY'), $this->configuredCredentialVariable()->provider());
    }

    public function test_the_anthropic_provider_signs_in_through_the_federation_the_run_uses(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertEquals(
            new ConfiguredProvider('anthropic', takesApiKey: true, apiKeyVariable: 'ANTHROPIC_API_KEY', federatedCredential: 'workload identity federation (rule fdrl_rule)'),
            $this->federatedConfiguredCredentialVariable()->provider(),
        );
    }

    public function test_another_provider_selected_beside_an_anthropic_block_does_not_sign_in_through_the_federation(): void
    {
        $this->writeConfig("provider: openai\nplatform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n    openai:\n        api_key: '%env(OPENAI_API_KEY)%'\n");

        self::assertEquals(new ConfiguredProvider('openai', takesApiKey: true, apiKeyVariable: 'OPENAI_API_KEY'), $this->federatedConfiguredCredentialVariable()->provider());
    }

    public function test_it_reads_the_cli_the_subscription_runs(): void
    {
        $this->writeConfig("provider: claudecode\nplatform:\n    claudecode: { cli_binary: /opt/claude/bin/claude, effort: low }\nmodel: opus\n");

        self::assertEquals(new ConfiguredProvider('claudecode', 'opus', effort: 'low', cliBinary: '/opt/claude/bin/claude'), $this->configuredCredentialVariable()->provider());
    }

    public function test_it_reads_a_blank_model_as_none(): void
    {
        $this->writeConfig("provider: claudecode\nplatform:\n    claudecode: {}\nmodel: ''\n");

        self::assertNull($this->configuredCredentialVariable()->provider()?->model);
    }

    private function writeConfig(string $contents): void
    {
        $this->filesystem->dumpFile($this->configHome.'/symfony-security-auditor/config.yaml', $contents);
    }

    private function federatedConfiguredCredentialVariable(): ConfiguredCredentialVariable
    {
        return new ConfiguredCredentialVariable(new XdgConfigPathResolver($this->configHome, null, null), workloadIdentityFederation: new WorkloadIdentityFederation('fdrl_rule', 'org-uuid'));
    }

    private function configuredCredentialVariable(): ConfiguredCredentialVariable
    {
        return new ConfiguredCredentialVariable(new XdgConfigPathResolver($this->configHome, null, null));
    }

    public function test_it_names_the_variable_of_the_provider_the_configuration_selects(): void
    {
        $this->writeConfig("provider: openai\nplatform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n    openai:\n        api_key: '%env(OPENAI_API_KEY)%'\n");

        self::assertSame('OPENAI_API_KEY', $this->configuredCredentialVariable()->name());
    }

    public function test_it_names_the_variable_of_the_selected_instance(): void
    {
        $this->writeConfig("provider: generic.gateway\nplatform:\n    generic:\n        default:\n            api_key: '%env(DEFAULT_TOKEN)%'\n        gateway:\n            api_key: '%env(GATEWAY_TOKEN)%'\n");

        self::assertSame('GATEWAY_TOKEN', $this->configuredCredentialVariable()->name());
    }

    public function test_it_names_the_variable_of_an_instance_whose_name_the_configuration_spells_with_a_hyphen(): void
    {
        $this->writeConfig("provider: generic.my_gw\nplatform:\n    generic:\n        my-gw:\n            api_key: '%env(GATEWAY_TOKEN)%'\n");

        self::assertSame('GATEWAY_TOKEN', $this->configuredCredentialVariable()->name());
    }

    public function test_it_names_no_variable_when_the_selected_provider_is_not_configured(): void
    {
        $this->writeConfig("provider: mistral\nplatform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertNull($this->configuredCredentialVariable()->name());
    }

    public function test_the_provider_the_configuration_selects_is_named_over_the_only_platform_it_configures(): void
    {
        $this->writeConfig("provider: mistral\nplatform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertSame('mistral', $this->configuredCredentialVariable()->provider()?->name);
    }

    public function test_a_selected_provider_that_is_not_configured_is_not_a_platform_needing_no_api_key(): void
    {
        $this->writeConfig("provider: mistral\nplatform:\n    claudecode: {}\n");

        self::assertFalse($this->configuredCredentialVariable()->platformNeedsNoApiKey());
    }

    #[DataProvider('blocksWithoutSettings')]
    public function test_a_selected_platform_configured_without_settings_needs_no_api_key(string $yaml): void
    {
        $this->writeConfig($yaml);

        self::assertTrue($this->configuredCredentialVariable()->platformNeedsNoApiKey());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function blocksWithoutSettings(): iterable
    {
        yield 'an empty map' => ["provider: claudecode\nplatform:\n    claudecode: {}\n"];
        yield 'a null' => ["provider: claudecode\nplatform:\n    claudecode: ~\n"];
        yield 'no value' => ["provider: claudecode\nplatform:\n    claudecode:\n"];
        yield 'an instance with no value' => ["provider: generic.gateway\nplatform:\n    generic:\n        gateway:\n"];
    }

    public function test_an_empty_platform_block_is_not_a_platform_needing_no_api_key(): void
    {
        $this->writeConfig("platform: {}\n");

        self::assertFalse($this->configuredCredentialVariable()->platformNeedsNoApiKey());
    }

    public function test_it_ignores_a_blank_provider_selector(): void
    {
        $this->writeConfig("provider: ''\nplatform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertSame('ANTHROPIC_API_KEY', $this->configuredCredentialVariable()->name());
    }

    public function test_it_says_when_the_variable_names_a_credential_file(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(file:ANTHROPIC_API_KEY_FILE)%'\n");

        self::assertTrue($this->configuredCredentialVariable()->placeholder()?->readsFile);
    }

    public function test_it_says_when_the_variable_holds_the_key_itself(): void
    {
        $this->writeConfig("platform:\n    anthropic:\n        api_key: '%env(ANTHROPIC_API_KEY)%'\n");

        self::assertFalse($this->configuredCredentialVariable()->placeholder()?->readsFile);
    }
}
