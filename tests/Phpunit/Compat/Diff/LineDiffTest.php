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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Compat\Diff;

use PHPUnit\Framework\TestCase;

final class LineDiffTest extends TestCase
{
    public function test_a_paragraph_wrapped_at_another_width_is_not_a_difference(): void
    {
        $recorded = ['Unchanged.', '  Pick one of albert, anthropic,', '  cerebras, cohere.', 'Unchanged too.'];
        $replayed = ['Unchanged.', '  Pick one of albert, anthropic, cerebras,', '  cohere.', 'Unchanged too.'];

        self::assertSame([], LineDiff::between('stdout.lines', $recorded, $replayed));
    }

    public function test_a_paragraph_once_broken_inside_a_word_is_not_a_difference(): void
    {
        $recorded = ['  The project config declares "sc', '  an.paths", which is refused.'];
        $replayed = ['  The project config declares', '  "scan.paths", which is refused.'];

        self::assertSame([], LineDiff::between('stderr.lines', $recorded, $replayed));
    }

    public function test_a_rewrapped_paragraph_that_loses_a_space_is_reported(): void
    {
        $recorded = ['  Pick one of albert, anthropic,', '  cerebras, cohere.'];
        $replayed = ['  Pick one of albert,anthropic, cerebras,', '  cohere.'];

        self::assertCount(4, LineDiff::between('stdout.lines', $recorded, $replayed));
    }

    public function test_a_rewrapped_paragraph_that_gains_a_space_is_reported(): void
    {
        $recorded = ['  Run auth:set to store', '  the key.'];
        $replayed = ['  Run auth: set to', '  store the key.'];

        self::assertCount(4, LineDiff::between('stdout.lines', $recorded, $replayed));
    }

    public function test_a_rewrapped_paragraph_that_gains_a_word_is_reported_whole(): void
    {
        $recorded = ['  Pick one of albert,', '  cohere.'];
        $replayed = ['  Pick one of albert, cohere,', '  mistral.'];

        self::assertSame(
            ['stdout.lines: +  Pick one of albert, cohere,', 'stdout.lines: +  mistral.', 'stdout.lines: -  Pick one of albert,', 'stdout.lines: -  cohere.'],
            array_map(static fn (Difference $difference): string => $difference->describe(), LineDiff::between('stdout.lines', $recorded, $replayed)),
        );
    }

    public function test_a_line_gained_alone_is_reported_even_when_blank(): void
    {
        self::assertSame(
            ['stdout.lines: +'],
            array_map(static fn (Difference $difference): string => $difference->describe(), LineDiff::between('stdout.lines', ['Done.'], ['Done.', ''])),
        );
    }

    public function test_a_line_lost_alone_is_reported_even_when_blank(): void
    {
        self::assertSame(
            ['stdout.lines: -'],
            array_map(static fn (Difference $difference): string => $difference->describe(), LineDiff::between('stdout.lines', ['First.', '', 'Second.'], ['First.', 'Second.'])),
        );
    }

    public function test_a_rewrapped_paragraph_that_loses_a_blank_line_is_reported(): void
    {
        $recorded = ['  Pick one of albert,', '  cohere.', '', 'Done.'];
        $replayed = ['  Pick one of albert, cohere.', 'Done.'];

        self::assertCount(4, LineDiff::between('stdout.lines', $recorded, $replayed));
    }
}
