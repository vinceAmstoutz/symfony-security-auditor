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
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\AI\Platform\Exception\AuthenticationException;
use Symfony\AI\Platform\Exception\InvalidArgumentException as PlatformInvalidArgumentException;
use Symfony\AI\Platform\Exception\MalformedToolCallException;
use Symfony\AI\Platform\Exception\MaxOutputTokensException;
use Symfony\AI\Platform\Exception\RuntimeException as PlatformRuntimeException;
use Symfony\AI\Platform\PlainConverter;
use Symfony\AI\Platform\PlatformInterface;
use Symfony\AI\Platform\Result\DeferredResult;
use Symfony\AI\Platform\Result\InMemoryRawResult;
use Symfony\AI\Platform\Result\RawHttpResult;
use Symfony\AI\Platform\Result\TextResult;
use Symfony\AI\Platform\Result\ToolCall;
use Symfony\AI\Platform\Result\ToolCallResult;
use Symfony\AI\Platform\TokenUsage\TokenUsage;
use Symfony\Contracts\HttpClient\ResponseInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunk\StructuredVulnerabilityCollectionSession;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\BudgetTracker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\CostCalculator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Exception\NegativeTokenCountException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Telemetry\TokenUsageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditBudgetException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidToolRegistryException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMRequestTooLargeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditBudget;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMRequest;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PricingProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\TokenEstimatorInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ToolLLMRequest;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\InvalidRetryConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\MissingAiPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\NonTransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\TransientLLMFailureException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformAccountingConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformBinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformRequestConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformResilienceConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Tool\RecordVulnerabilityToolFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\FakeRateLimiter;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\FakeSleeper;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\MessageCollectingLogger;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\RawUsageExtractor;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\ScriptedDeferredPlatform;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\ScriptedTokenUsagePlatform;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM\Fixture\ThrowingConverter;

/**
 * A call the provider answered but its bridge could not convert (a tool call
 * cut off by the output limit or garbled, an answer reported as an error) is
 * booked against the budget, the token totals and the rate-limit window, at
 * the reported usage when the raw answer carries one. The cut-off is a
 * degraded `length` answer, never retried.
 */
final class SymfonyAiLLMClientBilledFailureTest extends TestCase
{
    private const string MALFORMED_ARGUMENTS = 'Model returned malformed JSON arguments for the "record_vulnerability" tool: "Control character error, possibly incorrectly encoded"';

    private const string REPORTED_USAGE_DEBUG = 'An answer the provider delivered as an error is booked at the usage it reported, since the provider bills the request it accepted';

    private const string ESTIMATED_INPUT_DEBUG = 'An answer the provider delivered as an error is booked at its estimated input tokens, since the provider bills the request it accepted';

    private BudgetTracker $budgetTracker;

    private TokenUsageRecorder $tokenUsageRecorder;

    private FakeRateLimiter $fakeRateLimiter;

    private MessageCollectingLogger $messageCollectingLogger;

    /**
     * @throws InvalidAuditBudgetException
     */
    #[Override]
    protected function setUp(): void
    {
        $this->budgetTracker = new BudgetTracker(AuditBudget::forTokens(1_000_000), new CostCalculator($this->freePricing()));
        $this->tokenUsageRecorder = new TokenUsageRecorder();
        $this->fakeRateLimiter = new FakeRateLimiter();
        $this->messageCollectingLogger = new MessageCollectingLogger();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_ends_a_tool_call_the_output_limit_cut_off_as_a_length_response_without_retrying_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->toolCallCutOffByTheOutputLimit()]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame('length', $llmResponse->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_books_a_tool_call_the_output_limit_cut_off_at_the_usage_the_provider_reported(): void
    {
        $this->client(new ScriptedDeferredPlatform([$this->toolCallCutOffByTheOutputLimit()]))->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame(54096, $this->budgetTracker->tokensUsed());
        self::assertSame([50000, 4096], [$this->tokenUsageRecorder->snapshot()->inputTokens(), $this->tokenUsageRecorder->snapshot()->outputTokens()]);
        self::assertSame([[50000, 4096]], $this->fakeRateLimiter->recorded);
        self::assertContains([self::REPORTED_USAGE_DEBUG, ['stop_reason' => 'length', 'input_tokens' => 50000, 'output_tokens' => 4096]], $this->messageCollectingLogger->records);
        self::assertNotContains(self::ESTIMATED_INPUT_DEBUG, array_column($this->messageCollectingLogger->records, 0));
    }

    /**
     * @param array<string, int> $usage
     *
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    #[DataProvider('usageReportingNoPromptTokensCases')]
    public function test_complete_with_tools_books_a_tool_call_the_output_limit_cut_off_whose_usage_reports_no_prompt_tokens_at_its_estimated_input_tokens(array $usage): void
    {
        $this->client(new ScriptedDeferredPlatform([$this->toolCallCutOffByTheOutputLimit($usage)]))->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame(4103, $this->budgetTracker->tokensUsed());
        self::assertSame([7, 4096], [$this->tokenUsageRecorder->snapshot()->inputTokens(), $this->tokenUsageRecorder->snapshot()->outputTokens()]);
        self::assertSame([[7, 4096]], $this->fakeRateLimiter->recorded);
        self::assertContains([self::REPORTED_USAGE_DEBUG, ['stop_reason' => 'length', 'input_tokens' => 7, 'output_tokens' => 4096]], $this->messageCollectingLogger->records);
    }

    /** @return iterable<string, array{array<string, int>}> */
    public static function usageReportingNoPromptTokensCases(): iterable
    {
        yield 'a completion count alone' => [['completion_tokens' => 4096]];
        yield 'a prompt of zero from a local OpenAI-compatible server' => [['prompt_tokens' => 0, 'completion_tokens' => 4096]];
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_batch_with_tools_ends_a_tool_call_the_output_limit_cut_off_as_a_length_response_booked_at_its_reported_usage(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->toolCallCutOffByTheOutputLimit()]);

        $responses = $this->client($scriptedDeferredPlatform)->completeBatchWithTools([new ToolLLMRequest('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry)], 2, 3);

        self::assertSame('length', $responses[0]->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        self::assertSame(54096, $this->budgetTracker->tokensUsed());
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_retries_a_tool_call_the_model_garbled_and_books_each_billed_attempt_at_its_reported_usage(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->garbledToolCall(), $this->answer('[]', new TokenUsage(promptTokens: 200, completionTokens: 10))]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame('[]', $llmResponse->content());
        self::assertSame(2, $scriptedDeferredPlatform->invocations);
        self::assertSame(550, $this->budgetTracker->tokensUsed());
        self::assertSame([[300, 40], [200, 10]], $this->fakeRateLimiter->recorded);
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_books_a_garbled_tool_call_that_reports_no_usage_at_its_estimated_input_tokens(): void
    {
        $scriptedTokenUsagePlatform = new ScriptedTokenUsagePlatform(
            [new MalformedToolCallException(self::MALFORMED_ARGUMENTS), new TextResult('[]')],
            [new TokenUsage(), new TokenUsage(promptTokens: 20, completionTokens: 5)],
        );

        $this->client($scriptedTokenUsagePlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame(32, $this->budgetTracker->tokensUsed());
        self::assertSame([[7, 0], [20, 5]], $this->fakeRateLimiter->recorded);
        self::assertContains([self::ESTIMATED_INPUT_DEBUG, ['stop_reason' => 'malformed_tool_call', 'estimated_input_tokens' => 7]], $this->messageCollectingLogger->records);
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_an_attempt_that_failed_before_any_answer_came_back_is_not_booked_at_the_usage_of_the_attempt_before_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->garbledToolCall(), new MaxOutputTokensException('cut off')]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame('length', $llmResponse->stopReason());
        self::assertSame(347, $this->budgetTracker->tokensUsed());
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     */
    public function test_complete_books_an_answer_the_bridge_reports_as_an_error_at_the_usage_the_provider_reported(): void
    {
        $this->client(new ScriptedDeferredPlatform([$this->contentFilterFinishReason()]))->complete('sys', 'user');

        self::assertSame(1250, $this->budgetTracker->tokensUsed());
        self::assertSame([[1200, 50]], $this->fakeRateLimiter->recorded);
    }

    /**
     * @throws BudgetExceededException
     * @throws MissingAiPlatformException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_books_an_answer_the_bridge_reports_as_an_error_at_the_usage_the_provider_reported(): void
    {
        $llmResponses = $this->client(new ScriptedDeferredPlatform([$this->contentFilterFinishReason()]))->completeBatch([new LLMRequest('sys', 'user')], 2);

        self::assertSame('content-filter', $llmResponses[0]->stopReason());
        self::assertSame(1250, $this->budgetTracker->tokensUsed());
        self::assertSame([[1200, 50]], $this->fakeRateLimiter->recorded);
    }

    /**
     * @throws InvalidAuditBudgetException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_does_not_retry_a_garbled_tool_call_whose_billed_attempt_spent_the_budget(): void
    {
        $this->budgetTracker = new BudgetTracker(AuditBudget::forTokens(50_000), new CostCalculator($this->freePricing()));
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->garbledToolCall(60_000, 2_000), $this->garbledToolCall(60_000, 2_000), $this->garbledToolCall(60_000, 2_000)]);

        $aborted = false;
        try {
            $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);
        } catch (BudgetExceededException) {
            $aborted = true;
        }

        self::assertTrue($aborted);
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        self::assertSame(62_000, $this->budgetTracker->tokensUsed());
    }

    /**
     * @throws InvalidAuditBudgetException
     * @throws MissingAiPlatformException
     * @throws InvalidTokenUsageException
     * @throws InvalidToolRegistryException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_with_tools_aborts_on_the_budget_a_garbled_retry_spent_after_a_tool_ran(): void
    {
        $this->budgetTracker = new BudgetTracker(AuditBudget::forTokens(50_000), new CostCalculator($this->freePricing()));
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->toolCallRecordingAFinding(), $this->garbledToolCall(), $this->garbledToolCall(60_000, 2_000), $this->garbledToolCall(60_000, 2_000)]);

        $aborted = false;
        try {
            $this->client($scriptedDeferredPlatform)->completeBatchWithTools([new ToolLLMRequest('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry)], 2, 3);
        } catch (BudgetExceededException) {
            $aborted = true;
        }

        self::assertTrue($aborted);
        self::assertSame(3, $scriptedDeferredPlatform->invocations);
        self::assertNotContains('Concurrent tool-using conversation failed after tool execution; keeping recorded tool results', array_column($this->messageCollectingLogger->records, 0));
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     */
    public function test_complete_surfaces_a_gateway_413_whose_json_body_reads_as_an_empty_answer_as_too_large_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusalWithAJsonBody()]);

        $refused = false;
        try {
            $this->client($scriptedDeferredPlatform)->complete('sys', 'user');
        } catch (LLMRequestTooLargeException) {
            $refused = true;
        }

        self::assertTrue($refused);
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     */
    public function test_complete_with_tools_surfaces_a_gateway_413_whose_json_body_reads_as_an_empty_answer_as_too_large_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusalWithAJsonBody()]);

        $refused = false;
        try {
            $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);
        } catch (LLMRequestTooLargeException) {
            $refused = true;
        }

        self::assertTrue($refused);
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws MissingAiPlatformException
     * @throws InvalidTokenUsageException
     * @throws InvalidToolRegistryException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_with_tools_answers_a_gateway_413_whose_json_body_reads_as_an_empty_answer_as_too_large_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusalWithAJsonBody()]);

        $llmResponses = $this->client($scriptedDeferredPlatform)->completeBatchWithTools([new ToolLLMRequest('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry)], 2, 3);

        self::assertTrue($llmResponses[0]->isRequestTooLarge());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws MissingAiPlatformException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_answers_a_gateway_413_whose_json_body_reads_as_an_empty_answer_as_too_large_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusalWithAJsonBody()]);

        $llmResponses = $this->client($scriptedDeferredPlatform)->completeBatch([new LLMRequest('sys', 'user')], 2);

        self::assertTrue($llmResponses[0]->isRequestTooLarge());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @param array<string, mixed> $body
     *
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws LLMRequestTooLargeException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    #[DataProvider('gatewayRefusalsWithoutAnErrorOrChoicesCases')]
    public function test_complete_answers_a_gateway_refusal_whose_json_body_reads_as_an_empty_answer_as_an_empty_response_without_booking_it(int $status, array $body): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal($status, $body)]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->complete('sys', 'user');

        self::assertSame('empty_content', $llmResponse->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     * @throws LLMRequestTooLargeException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_with_tools_answers_a_gateway_refusal_whose_json_body_reads_as_an_empty_answer_as_an_empty_response_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal(404, ['detail' => 'Not Found'])]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry, 3);

        self::assertSame('empty_content', $llmResponse->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_answers_a_gateway_refusal_whose_json_body_reads_as_an_empty_answer_as_an_empty_response_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal(404, ['detail' => 'Not Found']), $this->gatewayRefusal(404, ['detail' => 'Not Found'])]);

        $llmResponses = $this->client($scriptedDeferredPlatform)->completeBatch([new LLMRequest('sys', 'user')], 2);

        self::assertSame('empty_content', $llmResponses[0]->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws InvalidToolRegistryException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_batch_with_tools_answers_a_gateway_refusal_whose_json_body_reads_as_an_empty_answer_as_an_empty_response_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal(404, ['detail' => 'Not Found']), $this->gatewayRefusal(404, ['detail' => 'Not Found']), $this->gatewayRefusal(404, ['detail' => 'Not Found'])]);

        $llmResponses = $this->client($scriptedDeferredPlatform)->completeBatchWithTools([new ToolLLMRequest('sys', 'user', StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), [])->toolRegistry)], 2, 3);

        self::assertSame('empty_content', $llmResponses[0]->stopReason());
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws LLMRequestTooLargeException
     * @throws MissingAiPlatformException
     * @throws TransientLLMFailureException
     */
    public function test_complete_still_aborts_on_a_refusal_the_bridge_named_as_an_authentication_failure_without_booking_it(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal(401, ['error' => ['message' => 'Incorrect API key']], new AuthenticationException('Incorrect API key'))]);

        $aborted = false;
        try {
            $this->client($scriptedDeferredPlatform)->complete('sys', 'user');
        } catch (NonTransientLLMFailureException) {
            $aborted = true;
        }

        self::assertTrue($aborted);
        self::assertSame(1, $scriptedDeferredPlatform->invocations);
        $this->assertNothingWasBooked();
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     * @throws LLMRequestTooLargeException
     * @throws MissingAiPlatformException
     * @throws NonTransientLLMFailureException
     * @throws TransientLLMFailureException
     */
    public function test_complete_still_retries_a_refusal_whose_bridge_message_reads_as_transient(): void
    {
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->gatewayRefusal(403, ['message' => 'busy'], new PlatformRuntimeException('Gateway temporarily unavailable')), $this->answer('[]', new TokenUsage(promptTokens: 20, completionTokens: 5))]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->complete('sys', 'user');

        self::assertSame('[]', $llmResponse->content());
        self::assertSame(2, $scriptedDeferredPlatform->invocations);
        self::assertSame(25, $this->budgetTracker->tokensUsed());
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws InvalidToolRegistryException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     */
    public function test_complete_with_tools_ends_a_conversation_venice_closed_with_empty_text_as_an_empty_answer_booked_at_its_reported_usage(): void
    {
        $structuredVulnerabilityCollectionSession = StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), []);
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->toolCallRecordingAFinding(), $this->veniceEmptyCompletion()]);

        $llmResponse = $this->client($scriptedDeferredPlatform)->completeWithTools('sys', 'user', $structuredVulnerabilityCollectionSession->toolRegistry, 3);

        self::assertSame('empty_content', $llmResponse->stopReason());
        self::assertCount(1, $structuredVulnerabilityCollectionSession->drain());
        self::assertSame([1000, 1], $this->fakeRateLimiter->recorded[1]);
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws InvalidToolRegistryException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     */
    public function test_complete_batch_with_tools_ends_a_conversation_venice_closed_with_empty_text_as_an_empty_answer(): void
    {
        $structuredVulnerabilityCollectionSession = StructuredVulnerabilityCollectionSession::begin(new RecordVulnerabilityToolFactory(), new NullLogger(), []);
        $scriptedDeferredPlatform = new ScriptedDeferredPlatform([$this->toolCallRecordingAFinding(), $this->veniceEmptyCompletion()]);

        $llmResponses = $this->client($scriptedDeferredPlatform)->completeBatchWithTools([new ToolLLMRequest('sys', 'user', $structuredVulnerabilityCollectionSession->toolRegistry)], 2, 3);

        self::assertSame('empty_content', $llmResponses[0]->stopReason());
        self::assertCount(1, $structuredVulnerabilityCollectionSession->drain());
    }

    /**
     * @throws BudgetExceededException
     * @throws InvalidTokenUsageException
     * @throws LLMProviderException
     * @throws NegativeTokenCountException
     * @throws InvalidRetryConfigurationException
     */
    public function test_complete_answers_venice_empty_text_as_an_empty_answer_booked_at_its_reported_usage(): void
    {
        $llmResponse = $this->client(new ScriptedDeferredPlatform([$this->veniceEmptyCompletion()]))->complete('sys', 'user');

        self::assertSame('empty_content', $llmResponse->stopReason());
        self::assertSame(1001, $this->budgetTracker->tokensUsed());
    }

    /** @return iterable<string, array{int, array<string, mixed>}> */
    public static function gatewayRefusalsWithoutAnErrorOrChoicesCases(): iterable
    {
        yield 'a 404 from a wrong base url path' => [404, ['detail' => 'Not Found']];
        yield 'a 403 from a gateway' => [403, ['message' => 'Forbidden']];
        yield 'a 422 from a validation layer' => [422, ['detail' => [['msg' => 'field required']]]];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    private function assertNothingWasBooked(): void
    {
        self::assertSame(0, $this->budgetTracker->tokensUsed());
        self::assertSame(0, $this->tokenUsageRecorder->snapshot()->inputTokens());
        self::assertSame([[0, 0]], $this->fakeRateLimiter->recorded);
    }

    private function gatewayRefusalWithAJsonBody(): DeferredResult
    {
        $payloadTooLarge = self::createStub(ResponseInterface::class);
        $payloadTooLarge->method('getStatusCode')->willReturn(413);
        $payloadTooLarge->method('toArray')->willReturn(['message' => 'Request size limit exceeded']);

        return new DeferredResult(new ThrowingConverter(new PlatformRuntimeException('Response does not contain choices.')), new RawHttpResult($payloadTooLarge), []);
    }

    /**
     * @param array<string, mixed> $body
     */
    private function gatewayRefusal(int $status, array $body, ?RuntimeException $runtimeException = null): DeferredResult
    {
        $refusal = self::createStub(ResponseInterface::class);
        $refusal->method('getStatusCode')->willReturn($status);
        $refusal->method('toArray')->willReturn($body);

        return new DeferredResult(new ThrowingConverter($runtimeException ?? new PlatformRuntimeException('Response does not contain choices.')), new RawHttpResult($refusal), []);
    }

    private function veniceEmptyCompletion(): DeferredResult
    {
        return new DeferredResult(
            new ThrowingConverter(new PlatformInvalidArgumentException('No completions found in the response.'), new RawUsageExtractor()),
            new InMemoryRawResult(['id' => 'chatcmpl-2', 'object' => 'chat.completion', 'model' => 'qwen3-235b', 'choices' => [['index' => 0, 'message' => ['role' => 'assistant', 'content' => ''], 'finish_reason' => 'stop']], 'usage' => ['prompt_tokens' => 1000, 'completion_tokens' => 1, 'total_tokens' => 1001]]),
            [],
        );
    }

    private function toolCallRecordingAFinding(): DeferredResult
    {
        return new DeferredResult(new PlainConverter(new ToolCallResult([new ToolCall('call-1', 'record_vulnerability', [
            'type' => 'sql_injection',
            'severity' => 'high',
            'title' => 'SQL injection',
            'description' => 'desc',
            'file_path' => 'src/A.php',
            'line_start' => 1,
            'line_end' => 2,
            'vulnerable_code' => 'x',
            'attack_vector' => 'x',
            'proof' => 'x',
            'remediation' => 'x',
            'confidence' => 0.9,
        ])])), new InMemoryRawResult(), []);
    }

    /**
     * @param array<string, int>|null $usage
     */
    private function toolCallCutOffByTheOutputLimit(?array $usage = null): DeferredResult
    {
        $chatCompletion = $this->chatCompletion('length', '{"type":"sql_injection","title":"SQL inj', 50000, 4096);

        return new DeferredResult(
            new ThrowingConverter(new MalformedToolCallException(self::MALFORMED_ARGUMENTS), new RawUsageExtractor()),
            new InMemoryRawResult(null === $usage ? $chatCompletion : ['usage' => $usage] + $chatCompletion),
            [],
        );
    }

    private function garbledToolCall(int $promptTokens = 300, int $completionTokens = 40): DeferredResult
    {
        return new DeferredResult(
            new ThrowingConverter(new MalformedToolCallException(self::MALFORMED_ARGUMENTS), new RawUsageExtractor()),
            new InMemoryRawResult($this->chatCompletion('tool_calls', "{'type': 'sql_injection'}", $promptTokens, $completionTokens)),
            [],
        );
    }

    private function contentFilterFinishReason(): DeferredResult
    {
        return new DeferredResult(
            new ThrowingConverter(new PlatformRuntimeException('Unsupported finish reason "content_filter".'), new RawUsageExtractor()),
            new InMemoryRawResult(['choices' => [['index' => 0, 'message' => ['role' => 'assistant', 'content' => null], 'finish_reason' => 'content_filter']], 'usage' => ['prompt_tokens' => 1200, 'completion_tokens' => 50]]),
            [],
        );
    }

    private function answer(string $content, TokenUsage $tokenUsage): DeferredResult
    {
        $deferredResult = new DeferredResult(new PlainConverter(new TextResult($content)), new InMemoryRawResult(), []);
        $deferredResult->getMetadata()->add('token_usage', $tokenUsage);

        return $deferredResult;
    }

    /**
     * @return array<string, mixed>
     */
    private function chatCompletion(string $finishReason, string $arguments, int $promptTokens, int $completionTokens): array
    {
        return [
            'id' => 'chatcmpl-1',
            'object' => 'chat.completion',
            'model' => 'm',
            'choices' => [[
                'index' => 0,
                'message' => ['role' => 'assistant', 'content' => null, 'tool_calls' => [['id' => 'call_1', 'type' => 'function', 'function' => ['name' => 'record_vulnerability', 'arguments' => $arguments]]]],
                'finish_reason' => $finishReason,
            ]],
            'usage' => ['prompt_tokens' => $promptTokens, 'completion_tokens' => $completionTokens, 'total_tokens' => $promptTokens + $completionTokens],
        ];
    }

    private function client(PlatformInterface $platform): SymfonyAiLLMClient
    {
        return new SymfonyAiLLMClient(
            new PlatformBinding($platform, 'm', $this->messageCollectingLogger),
            new PlatformRequestConfig(tokenEstimator: $this->tokenEstimatorByLength()),
            new PlatformResilienceConfig(sleeper: new FakeSleeper(), rateLimiter: $this->fakeRateLimiter),
            new PlatformAccountingConfig($this->tokenUsageRecorder, $this->budgetTracker),
        );
    }

    private function tokenEstimatorByLength(): TokenEstimatorInterface
    {
        return new class implements TokenEstimatorInterface {
            #[Override]
            public function estimateTokens(string $text, string $model): int
            {
                return \strlen($text);
            }
        };
    }

    private function freePricing(): PricingProviderInterface
    {
        return new class implements PricingProviderInterface {
            #[Override]
            public function pricePerMillionInputTokens(string $model): float
            {
                return 0.0;
            }

            #[Override]
            public function pricePerMillionOutputTokens(string $model): float
            {
                return 0.0;
            }

            #[Override]
            public function cacheReadPricePerMillionTokens(string $model): float
            {
                return $this->pricePerMillionInputTokens($model);
            }

            #[Override]
            public function cacheCreationPricePerMillionTokens(string $model): float
            {
                return $this->pricePerMillionInputTokens($model);
            }

            #[Override]
            public function hasModel(string $model): bool
            {
                return true;
            }
        };
    }
}
