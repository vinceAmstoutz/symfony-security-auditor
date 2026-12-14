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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM;

use Symfony\AI\Platform\Message\MessageBag;
use Symfony\AI\Platform\Message\MessageInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\TokenUsageSnapshot;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMResponse;

/**
 * The state of one tool conversation. `$roundsLeft` counts the round in
 * flight; `$askedToRead` tells whether the model called a tool that does not
 * record; `$capRaised` whether `$options` carry the output cap raised for a
 * cut tool call, which no later round raises again. Every change, `$bag`
 * included, returns a new instance.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ConversationState
{
    /**
     * @param array<string, mixed> $options
     */
    public function __construct(
        public MessageBag $bag,
        public array $options,
        public int $input,
        public int $output,
        public int $cacheRead,
        public int $cacheCreation,
        public bool $toolsRan,
        public ?LLMResponse $response,
        public int $estimatedInputTokens,
        public int $roundsLeft = 0,
        public bool $askedToRead = false,
        public bool $capRaised = false,
    ) {}

    /**
     * @param array<string, mixed> $options
     */
    public static function start(MessageBag $messageBag, array $options, int $estimatedInputTokens): self
    {
        return new self($messageBag, $options, 0, 0, 0, 0, false, null, $estimatedInputTokens);
    }

    /**
     * @param array<int, self> $states
     */
    public static function allAnswered(array $states): bool
    {
        foreach ($states as $state) {
            if (!$state->response instanceof LLMResponse) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<int, self> $states
     *
     * @return array<int, self>
     */
    public static function enterRound(array $states, int $round, int $maxToolIterations): array
    {
        return array_map(static fn (self $state): self => $state->withRoundsLeft($maxToolIterations - $round), $states);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function tokenUsage(): TokenUsageSnapshot
    {
        return TokenUsageSnapshot::of($this->input, $this->output, $this->cacheRead, $this->cacheCreation);
    }

    public function withRecordedTokens(int $input, int $output, int $cacheRead, int $cacheCreation): self
    {
        return new self(
            $this->bag,
            $this->options,
            $this->input + $input,
            $this->output + $output,
            $this->cacheRead + $cacheRead,
            $this->cacheCreation + $cacheCreation,
            $this->toolsRan,
            $this->response,
            $this->estimatedInputTokens,
            $this->roundsLeft,
            $this->askedToRead,
            $this->capRaised,
        );
    }

    public function withMessages(MessageInterface ...$messages): self
    {
        $messageBag = $this->bag;
        foreach ($messages as $message) {
            $messageBag = $messageBag->with($message);
        }

        return new self(
            $messageBag,
            $this->options,
            $this->input,
            $this->output,
            $this->cacheRead,
            $this->cacheCreation,
            $this->toolsRan,
            $this->response,
            $this->estimatedInputTokens,
            $this->roundsLeft,
            $this->askedToRead,
            $this->capRaised,
        );
    }

    public function withResponse(LLMResponse $llmResponse): self
    {
        return new self(
            $this->bag,
            $this->options,
            $this->input,
            $this->output,
            $this->cacheRead,
            $this->cacheCreation,
            $this->toolsRan,
            $llmResponse,
            $this->estimatedInputTokens,
            $this->roundsLeft,
            $this->askedToRead,
            $this->capRaised,
        );
    }

    public function withExecutedTools(int $estimatedToolResultTokens, bool $askedToRead): self
    {
        return new self(
            $this->bag,
            $this->options,
            $this->input,
            $this->output,
            $this->cacheRead,
            $this->cacheCreation,
            true,
            $this->response,
            $this->estimatedInputTokens + $estimatedToolResultTokens,
            $this->roundsLeft,
            $this->askedToRead || $askedToRead,
            $this->capRaised,
        );
    }

    /**
     * @param array<string, mixed> $raisedOptions
     */
    public function withRaisedCap(array $raisedOptions): self
    {
        return new self(
            $this->bag,
            $raisedOptions,
            $this->input,
            $this->output,
            $this->cacheRead,
            $this->cacheCreation,
            $this->toolsRan,
            $this->response,
            $this->estimatedInputTokens,
            $this->roundsLeft,
            $this->askedToRead,
            true,
        );
    }

    private function withRoundsLeft(int $roundsLeft): self
    {
        return new self(
            $this->bag,
            $this->options,
            $this->input,
            $this->output,
            $this->cacheRead,
            $this->cacheCreation,
            $this->toolsRan,
            $this->response,
            $this->estimatedInputTokens,
            $roundsLeft,
            $this->askedToRead,
            $this->capRaised,
        );
    }
}
