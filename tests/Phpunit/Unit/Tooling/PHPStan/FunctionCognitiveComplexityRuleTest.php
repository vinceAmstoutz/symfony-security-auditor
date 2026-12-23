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

use PHPStan\ShouldNotHappenException;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPStan\FunctionCognitiveComplexityRule;

final class FunctionCognitiveComplexityRuleTest extends TestCase
{
    use AnalysesSnippetTrait;

    private const string METHOD_OF_COMPLEXITY_THREE = <<<'PHP'
        <?php

        final class Sample
        {
            public function firstTruthy(array $items): mixed
            {
                foreach ($items as $item) {
                    if ($item) {
                        return $item;
                    }
                }

                return null;
            }
        }
        PHP;

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_method_over_the_maximum_is_reported(): void
    {
        self::assertSame(
            ['ssa.functionCognitiveComplexity' => 'Method firstTruthy() has a cognitive complexity of 3; the maximum allowed is 2. Split it into smaller ones with descriptive names.'],
            self::findingsOf(new FunctionCognitiveComplexityRule(2), self::METHOD_OF_COMPLEXITY_THREE),
        );
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_method_at_the_maximum_is_accepted(): void
    {
        self::assertSame([], self::findingsOf(new FunctionCognitiveComplexityRule(3), self::METHOD_OF_COMPLEXITY_THREE));
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_function_over_the_maximum_is_reported(): void
    {
        self::assertSame(
            ['ssa.functionCognitiveComplexity' => 'Function firstTruthy() has a cognitive complexity of 3; the maximum allowed is 2. Split it into smaller ones with descriptive names.'],
            self::findingsOf(
                new FunctionCognitiveComplexityRule(2),
                <<<'PHP'
                    <?php

                    function firstTruthy(array $items): mixed
                    {
                        foreach ($items as $item) {
                            if ($item) {
                                return $item;
                            }
                        }

                        return null;
                    }
                    PHP,
            ),
        );
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_closure_is_measured_with_its_enclosing_function_only(): void
    {
        self::assertSame(
            [],
            self::findingsOf(
                new FunctionCognitiveComplexityRule(0),
                <<<'PHP'
                    <?php

                    $firstTruthy = static function (array $items): mixed {
                        foreach ($items as $item) {
                            if ($item) {
                                return $item;
                            }
                        }

                        return null;
                    };
                    PHP,
            ),
        );
    }
}
