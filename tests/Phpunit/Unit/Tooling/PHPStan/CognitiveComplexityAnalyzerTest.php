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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Tooling\PHPStan;

use PhpParser\Node\FunctionLike;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPStan\CognitiveComplexityAnalyzer;

final class CognitiveComplexityAnalyzerTest extends TestCase
{
    use AnalysesSnippetTrait;

    #[DataProvider('functionComplexityCases')]
    public function test_it_scores_a_function(int $expectedComplexity, string $code): void
    {
        self::assertSame($expectedComplexity, (new CognitiveComplexityAnalyzer())->ofFunctionLike(self::firstNode($code, FunctionLike::class)));
    }

    /** @return iterable<string, array{int, string}> */
    public static function functionComplexityCases(): iterable
    {
        yield 'elseif and else each add one without a nesting increment' => [5, <<<'PHP'
            <?php

            function elseIfs(array $items) {
                foreach ($items as $item) {
                    if ($item === 1) {
                    } elseif ($item === 2) {
                    } else {
                    }
                }
            }
            PHP];

        yield 'loops and a catch add one plus their nesting level' => [9, <<<'PHP'
            <?php

            function someFunction($var)
            {
                try {
                    if (true) {
                        for ($i = 0; $i < 10; $i++) {
                            while (true) {
                            }
                        }
                    }
                } catch (\Exception $exception) {
                    if (true) {
                    }
                }
            }
            PHP];

        yield 'a switch adds one whatever its number of cases' => [1, <<<'PHP'
            <?php

            function getWords($number) {
                switch ($number) {
                    case 1:
                        return "one";
                    case 2:
                        return "a couple";
                    default:
                        return "lots";
                }
            }
            PHP];

        yield 'a nested match adds one plus its nesting level' => [3, <<<'PHP'
            <?php

            function nestedMatch(array $items) {
                foreach ($items as $item) {
                    echo match ($item) {
                        1 => 'one',
                        default => 'many',
                    };
                }
            }
            PHP];

        yield 'a nested ternary adds one plus its nesting level' => [3, <<<'PHP'
            <?php

            function greeting()
            {
                if (true) {
                    return true ? 'hey' : 'hou';
                }
            }
            PHP];

        yield 'a do while loop adds one and nests its body' => [3, <<<'PHP'
            <?php

            function drain(array $queue)
            {
                do {
                    if ([] === $queue) {
                    }
                } while (null !== array_pop($queue));
            }
            PHP];

        yield 'a closure adds nothing and nests its body' => [2, <<<'PHP'
            <?php

            function deferred()
            {
                return function () {
                    if (true) {
                    }
                };
            }
            PHP];

        yield 'an arrow function adds nothing and nests its expression' => [2, <<<'PHP'
            <?php

            function flags(array $items)
            {
                return array_map(fn ($item) => $item ? 1 : 2, $items);
            }
            PHP];

        yield 'a continue to an outer loop adds one' => [7, <<<'PHP'
            <?php

            function sumOfPrimes(int $max): int {
                $total = 0;
                for ($i = 1; $i <= $max; ++$i) {
                    for ($j = 2; $j < $i; ++$j) {
                        if ($i % $j == 0) {
                            continue 2;
                        }
                    }
                    $total += $i;
                }
                return $total;
            }
            PHP];

        yield 'a break out of an outer loop adds one, a plain break or continue nothing' => [10, <<<'PHP'
            <?php

            function firstPair(array $rows): void {
                foreach ($rows as $row) {
                    foreach ($row as $cell) {
                        if (null === $cell) {
                            continue;
                        }
                        if (0 === $cell) {
                            break;
                        }
                        break 2;
                    }
                }
            }
            PHP];

        yield 'a goto adds one' => [2, <<<'PHP'
            <?php

            function retry(): void {
                start:
                if (mt_rand(0, 1)) {
                    goto start;
                }
            }
            PHP];

        yield 'a sequence of one boolean operator adds one' => [1, <<<'PHP'
            <?php

            function all($a, $b, $c) {
                return $a && $b && $c;
            }
            PHP];

        yield 'each change of boolean operator starts a new sequence' => [4, <<<'PHP'
            <?php

            function mixed($a, $b, $c, $d) {
                if ($a && $b || $c) {
                }
                return $c or $d;
            }
            PHP];

        yield 'a parenthesized operand of the same operator continues the sequence' => [2, <<<'PHP'
            <?php

            function both($a, $b, $c, $d) {
                return ($a and ($b and $c)) && $d;
            }
            PHP];
    }
}
