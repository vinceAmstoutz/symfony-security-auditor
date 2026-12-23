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
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPStan\ClassCognitiveComplexityRule;

final class ClassCognitiveComplexityRuleTest extends TestCase
{
    use AnalysesSnippetTrait;

    private const string CLASS_OF_COMPLEXITY_FOUR = <<<'PHP'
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

            public function toInt(bool $flag): int
            {
                return $flag ? 1 : 0;
            }
        }
        PHP;

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_class_whose_methods_add_up_over_the_maximum_is_reported(): void
    {
        self::assertSame(
            ['ssa.classCognitiveComplexity' => 'This class has a cognitive complexity of 4; the maximum allowed is 3. Move part of its logic to a collaborator.'],
            self::findingsOf(new ClassCognitiveComplexityRule(3), self::CLASS_OF_COMPLEXITY_FOUR),
        );
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_class_at_the_maximum_is_accepted(): void
    {
        self::assertSame([], self::findingsOf(new ClassCognitiveComplexityRule(4), self::CLASS_OF_COMPLEXITY_FOUR));
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_a_trait_is_not_measured(): void
    {
        self::assertSame([], self::findingsOf(new ClassCognitiveComplexityRule(3), str_replace('final class', 'trait', self::CLASS_OF_COMPLEXITY_FOUR)));
    }

    /**
     * @throws ShouldNotHappenException
     */
    public function test_an_enum_over_the_maximum_is_reported(): void
    {
        self::assertSame(
            ['ssa.classCognitiveComplexity' => 'This enum has a cognitive complexity of 4; the maximum allowed is 3. Move part of its logic to a collaborator.'],
            self::findingsOf(new ClassCognitiveComplexityRule(3), str_replace('final class', 'enum', self::CLASS_OF_COMPLEXITY_FOUR)),
        );
    }
}
