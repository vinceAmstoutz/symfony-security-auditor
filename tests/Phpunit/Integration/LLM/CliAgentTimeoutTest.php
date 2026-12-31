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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM;

use Override;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Stringable;
use Symfony\AI\Platform\Bridge\ClaudeCode\Factory as ClaudeCodeFactory;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Exception\NegativeTokenCountException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\BackoffSchedule;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentPlatform;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentWorkingDirectory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\InvalidRetryConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\TransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformBinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformResilienceConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RetryPolicy;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\FakeSleeper;

final class CliAgentTimeoutTest extends TestCase
{
    private string $directory;

    #[Override]
    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/ssa-cli-timeout-'.bin2hex(random_bytes(6));
        (new Filesystem())->dumpFile($this->directory.'/claude', "#!/bin/sh\nexec sleep 5\n");
        (new Filesystem())->chmod($this->directory.'/claude', 0o755);
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->directory);
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     */
    public function test_a_cli_call_that_times_out_keeps_the_audited_code_out_of_the_logs_and_the_error(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $errors = [];

            #[Override]
            public function log($level, string|Stringable $message, array $context = []): void
            {
                if (\is_string($context['error'] ?? null)) {
                    $this->errors[] = $context['error'];
                }
            }
        };
        $cliAgentWorkingDirectory = new CliAgentWorkingDirectory();
        $cliAgentPlatform = new CliAgentPlatform(ClaudeCodeFactory::createPlatform($this->directory.'/claude', $cliAgentWorkingDirectory->path, 0.02), $cliAgentWorkingDirectory, []);
        $symfonyAiLLMClient = new SymfonyAiLLMClient(new PlatformBinding($cliAgentPlatform, 'opus', $logger), platformResilienceConfig: new PlatformResilienceConfig(new RetryPolicy(new BackoffSchedule(2)), sleeper: new FakeSleeper()));

        try {
            $symfonyAiLLMClient->complete('system prompt', 'final class AuditedController {}');
            self::fail('The call was expected to time out.');
        } catch (LLMProviderException $llmProviderException) {
            self::assertInstanceOf(TransientLLMFailureException::class, $llmProviderException);
            self::assertStringEndsWith('The CLI agent timed out after 0.02 seconds.', $llmProviderException->getMessage());
            self::assertSame(['The CLI agent timed out after 0.02 seconds.'], array_values(array_unique($logger->errors)));
        }
    }
}
