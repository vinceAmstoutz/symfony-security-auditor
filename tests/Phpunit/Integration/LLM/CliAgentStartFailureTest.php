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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Stringable;
use Symfony\AI\Platform\PlatformInterface;
use Symfony\Component\Process\Exception\ProcessStartFailedException;
use Symfony\Component\Process\Process;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Exception\NegativeTokenCountException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\BackoffSchedule;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\InvalidRetryConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\TransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformBinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformResilienceConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RetryPolicy;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\FakeSleeper;

final class CliAgentStartFailureTest extends TestCase
{
    /**
     * @throws BudgetExceededException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     */
    #[DataProvider('auditedCode')]
    public function test_a_cli_that_cannot_start_keeps_the_audited_code_out_of_the_logs_and_the_error(string $auditedCode): void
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
        $platform = self::createStub(PlatformInterface::class);
        $platform->method('invoke')->willThrowException(new ProcessStartFailedException(
            new Process(['claude', '-p', $auditedCode]),
            'proc_open(): posix_spawn() failed: Resource temporarily unavailable',
        ));
        $symfonyAiLLMClient = new SymfonyAiLLMClient(new PlatformBinding($platform, 'opus', $logger), platformResilienceConfig: new PlatformResilienceConfig(new RetryPolicy(new BackoffSchedule(2)), sleeper: new FakeSleeper()));

        try {
            $symfonyAiLLMClient->complete('system prompt', 'user prompt');
            self::fail('The call was expected to fail.');
        } catch (LLMProviderException $llmProviderException) {
            self::assertInstanceOf(TransientLLMFailureException::class, $llmProviderException);
            self::assertSame('LLM call failed after 2 attempts: The CLI agent could not start: proc_open(): posix_spawn() failed: Resource temporarily unavailable', $llmProviderException->getMessage());
            self::assertSame(['The CLI agent could not start: proc_open(): posix_spawn() failed: Resource temporarily unavailable'], array_values(array_unique($logger->errors)));
        }
    }

    /** @return iterable<string, array{string}> */
    public static function auditedCode(): iterable
    {
        yield 'code that quotes an error itself' => ["final class AuditedController {}\n\nError: quoted by the audited code"];
        yield 'code that is not valid UTF-8' => ["final class AuditedController {} // caf\xE9"];
    }
}
