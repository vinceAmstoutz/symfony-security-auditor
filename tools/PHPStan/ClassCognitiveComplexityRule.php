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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPStan;

use Override;
use PhpParser\Node;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Enum_;
use PHPStan\Analyser\Scope;
use PHPStan\Rules\IdentifierRuleError;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\ShouldNotHappenException;

/**
 * @implements Rule<ClassLike>
 */
final readonly class ClassCognitiveComplexityRule implements Rule
{
    public function __construct(
        private int $maximum,
    ) {}

    #[Override]
    public function getNodeType(): string
    {
        return ClassLike::class;
    }

    /**
     * @return list<IdentifierRuleError>
     *
     * @throws ShouldNotHappenException
     */
    #[Override]
    public function processNode(Node $node, Scope $scope): array
    {
        if (!$node instanceof Class_ && !$node instanceof Enum_) {
            return [];
        }

        $complexity = (new CognitiveComplexityAnalyzer())->ofClassLike($node);
        if ($complexity <= $this->maximum) {
            return [];
        }

        return [
            RuleErrorBuilder::message(\sprintf(
                'This %s has a cognitive complexity of %d; the maximum allowed is %d. Move part of its logic to a collaborator.',
                $node instanceof Class_ ? 'class' : 'enum',
                $complexity,
                $this->maximum,
            ))->identifier('ssa.classCognitiveComplexity')->build(),
        ];
    }
}
