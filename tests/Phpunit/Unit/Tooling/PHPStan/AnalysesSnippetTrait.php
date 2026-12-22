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

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PHPStan\Analyser\CollectedDataEmitter;
use PHPStan\Analyser\DependencyTracker;
use PHPStan\Analyser\NodeCallbackInvoker;
use PHPStan\Analyser\Scope;
use PHPStan\Rules\Rule;
use PHPStan\ShouldNotHappenException;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-require-extends TestCase
 */
trait AnalysesSnippetTrait
{
    /**
     * @template TNode of Node
     *
     * @param class-string<TNode> $nodeClass
     *
     * @return TNode
     */
    private static function firstNode(string $code, string $nodeClass): Node
    {
        $node = (new NodeFinder())->findFirstInstanceOf((new ParserFactory())->createForHostVersion()->parse($code) ?? [], $nodeClass);
        self::assertInstanceOf($nodeClass, $node);

        return $node;
    }

    /**
     * @template TNode of Node
     *
     * @param Rule<TNode> $rule
     *
     * @return array<string, string> the message of each finding, keyed by its identifier
     *
     * @throws ShouldNotHappenException
     */
    private static function findingsOf(Rule $rule, string $code): array
    {
        $scope = self::createStubForIntersectionOfInterfaces([Scope::class, NodeCallbackInvoker::class, CollectedDataEmitter::class, DependencyTracker::class]);

        $findings = [];
        foreach ($rule->processNode(self::firstNode($code, $rule->getNodeType()), $scope) as $error) {
            $findings[$error->getIdentifier()] = $error->getMessage();
        }

        return $findings;
    }
}
