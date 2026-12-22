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

use PhpParser\Node\FunctionLike;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\NodeTraverser;

final readonly class CognitiveComplexityAnalyzer
{
    public function ofClassLike(ClassLike $classLike): int
    {
        return array_sum(array_map($this->ofFunctionLike(...), $classLike->getMethods()));
    }

    public function ofFunctionLike(FunctionLike $functionLike): int
    {
        $visitor = new CognitiveComplexityVisitor();
        (new NodeTraverser($visitor))->traverse([$functionLike]);

        return $visitor->complexity();
    }
}
