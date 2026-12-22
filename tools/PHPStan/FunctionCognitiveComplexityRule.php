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
use PhpParser\Node\FunctionLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PHPStan\Analyser\Scope;
use PHPStan\Rules\IdentifierRuleError;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\ShouldNotHappenException;

/**
 * @implements Rule<FunctionLike>
 */
final readonly class FunctionCognitiveComplexityRule implements Rule
{
    public function __construct(
        private int $maximum,
    ) {}

    #[Override]
    public function getNodeType(): string
    {
        return FunctionLike::class;
    }

    /**
     * @return list<IdentifierRuleError>
     *
     * @throws ShouldNotHappenException
     */
    #[Override]
    public function processNode(Node $node, Scope $scope): array
    {
        if (!$node instanceof ClassMethod && !$node instanceof Function_) {
            return [];
        }

        $complexity = (new CognitiveComplexityAnalyzer())->ofFunctionLike($node);
        if ($complexity <= $this->maximum) {
            return [];
        }

        return [
            RuleErrorBuilder::message(\sprintf(
                '%s %s() has a cognitive complexity of %d; the maximum allowed is %d. Split it into smaller ones with descriptive names.',
                $node instanceof ClassMethod ? 'Method' : 'Function',
                $node->name->toString(),
                $complexity,
                $this->maximum,
            ))->identifier('ssa.functionCognitiveComplexity')->build(),
        ];
    }
}
