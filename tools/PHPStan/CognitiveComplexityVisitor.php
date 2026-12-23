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
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Match_;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Stmt\Break_;
use PhpParser\Node\Stmt\Catch_;
use PhpParser\Node\Stmt\Continue_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Else_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Goto_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeVisitorAbstract;

/**
 * Scores the traversed function by SonarSource's Cognitive Complexity: one
 * per break in the linear flow, plus the nesting level for a structure that
 * nests its body, plus one per sequence of one boolean operator.
 *
 * Derived from tomasvotruba/cognitive-complexity, MIT License, (c) Tomáš Votruba.
 */
final class CognitiveComplexityVisitor extends NodeVisitorAbstract
{
    /** @var list<class-string<Node>> */
    private const array NESTING_FLOW_BREAKS = [
        If_::class,
        Switch_::class,
        Match_::class,
        For_::class,
        Foreach_::class,
        While_::class,
        Do_::class,
        Catch_::class,
        Ternary::class,
    ];

    /** @var list<class-string<Node>> */
    private const array NESTING_SCOPES = [Closure::class, ArrowFunction::class];

    /** @var list<class-string<Node>> */
    private const array FLAT_FLOW_BREAKS = [Else_::class, ElseIf_::class, Goto_::class];

    /** @var list<class-string<Node>> */
    private const array BOOLEAN_OPERATORS = [BooleanAnd::class, BooleanOr::class, LogicalAnd::class, LogicalOr::class];

    private int $complexity = 0;

    private int $nestingLevel = 0;

    /** @var list<class-string<Node>> */
    private array $ancestors = [];

    public function complexity(): int
    {
        return $this->complexity;
    }

    #[Override]
    public function enterNode(Node $node): ?Node
    {
        $this->complexity += $this->incrementOf($node);
        if ($this->opensNestingLevel($node)) {
            ++$this->nestingLevel;
        }

        $this->ancestors[] = $node::class;

        return null;
    }

    #[Override]
    public function leaveNode(Node $node): ?Node
    {
        if ($this->opensNestingLevel($node)) {
            --$this->nestingLevel;
        }

        array_pop($this->ancestors);

        return null;
    }

    private function incrementOf(Node $node): int
    {
        if ($this->isOneOf($node, self::NESTING_FLOW_BREAKS)) {
            return 1 + $this->nestingLevel;
        }

        return $this->isOneOf($node, self::FLAT_FLOW_BREAKS) || $this->jumpsOutOfSeveralLoops($node) || $this->startsBooleanSequence($node) ? 1 : 0;
    }

    private function startsBooleanSequence(Node $node): bool
    {
        return $this->isOneOf($node, self::BOOLEAN_OPERATORS) && $node::class !== end($this->ancestors);
    }

    private function jumpsOutOfSeveralLoops(Node $node): bool
    {
        return ($node instanceof Break_ || $node instanceof Continue_) && $node->num instanceof Expr;
    }

    private function opensNestingLevel(Node $node): bool
    {
        return $this->isOneOf($node, self::NESTING_FLOW_BREAKS) || $this->isOneOf($node, self::NESTING_SCOPES);
    }

    /**
     * @param list<class-string<Node>> $classes
     */
    private function isOneOf(Node $node, array $classes): bool
    {
        foreach ($classes as $class) {
            if ($node instanceof $class) {
                return true;
            }
        }

        return false;
    }
}
