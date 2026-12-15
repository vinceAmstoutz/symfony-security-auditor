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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\LLM;

use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\OutputCapRaiseDecision;

final class OutputCapRaiseDecisionTest extends TestCase
{
    public function test_a_tool_call_the_cap_cut_off_asks_again_with_twice_the_output_cap(): void
    {
        self::assertSame(
            ['tools' => [], 'max_output_tokens' => 2048],
            (new OutputCapRaiseDecision())->raisedOptions(true, ['tools' => [], 'max_output_tokens' => 1024], false),
        );
    }

    public function test_a_failure_other_than_a_cut_tool_call_keeps_the_output_cap(): void
    {
        self::assertNull((new OutputCapRaiseDecision())->raisedOptions(false, ['tools' => [], 'max_output_tokens' => 1024], false));
    }

    public function test_a_request_that_already_raised_its_cap_does_not_raise_it_again(): void
    {
        self::assertNull((new OutputCapRaiseDecision())->raisedOptions(true, ['tools' => [], 'max_output_tokens' => 2048], true));
    }

    public function test_a_cut_tool_call_of_a_request_capped_with_max_tokens_doubles_that_cap(): void
    {
        self::assertSame(
            ['tools' => [], 'max_tokens' => 1024],
            (new OutputCapRaiseDecision())->raisedOptions(true, ['tools' => [], 'max_tokens' => 512], false),
        );
    }

    public function test_a_cut_answer_of_a_request_without_tools_keeps_the_output_cap(): void
    {
        self::assertNull((new OutputCapRaiseDecision())->raisedOptions(true, ['max_output_tokens' => 1024], false));
    }

    public function test_a_cut_tool_call_of_a_request_without_an_output_cap_has_no_cap_to_raise(): void
    {
        self::assertNull((new OutputCapRaiseDecision())->raisedOptions(true, ['tools' => []], false));
    }
}
