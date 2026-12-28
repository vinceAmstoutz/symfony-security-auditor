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
use PHPStan\Analyser\Scope;
use PHPStan\Node\InClassMethodNode;
use PHPStan\Reflection\ExtendedParametersAcceptor;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\IdentifierRuleError;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\ShouldNotHappenException;

/**
 * Refuses an `@internal` class in the native signature of a public interface:
 * the API compatibility check skips every method of that class, those an
 * implementation of the interface calls included.
 *
 * @implements Rule<InClassMethodNode>
 */
final readonly class NoInternalClassInPublicInterfaceRule implements Rule
{
    public function __construct(
        private ReflectionProvider $reflectionProvider,
        private string $sourceDirectory,
    ) {}

    #[Override]
    public function getNodeType(): string
    {
        return InClassMethodNode::class;
    }

    /**
     * @return list<IdentifierRuleError>
     *
     * @throws ShouldNotHappenException
     */
    #[Override]
    public function processNode(Node $node, Scope $scope): array
    {
        $method = $node->getMethodReflection();

        if (!str_starts_with($scope->getFile(), $this->sourceDirectory) || !$node->getClassReflection()->isInterface() || $node->getClassReflection()->isInternal() || $method->isInternal()->yes()) {
            return [];
        }

        $errors = [];
        foreach ($method->getVariants() as $variant) {
            foreach ($this->internalClassesIn($variant) as $internalClass) {
                $errors[] = RuleErrorBuilder::message(\sprintf('Public interface method %s::%s() exposes %s, which is @internal.', $node->getClassReflection()->getNativeReflection()->getShortName(), $method->getName(), $internalClass))
                    ->identifier('ssa.internalClassInPublicInterface')
                    ->tip(\sprintf('Tag the method @internal, or untag %s and tag its internal methods instead.', $internalClass))
                    ->build();
            }
        }

        return $errors;
    }

    /**
     * @return list<string>
     */
    private function internalClassesIn(ExtendedParametersAcceptor $extendedParametersAcceptor): array
    {
        $classNames = $extendedParametersAcceptor->getNativeReturnType()->getReferencedClasses();
        foreach ($extendedParametersAcceptor->getParameters() as $parameter) {
            $classNames = [...$classNames, ...$parameter->getNativeType()->getReferencedClasses()];
        }

        $internalClasses = [];
        foreach (array_unique($classNames) as $className) {
            $classReflection = $this->reflectionProvider->getClass($className);
            if ($classReflection->isInternal()) {
                $internalClasses[] = $classReflection->getNativeReflection()->getShortName();
            }
        }

        return $internalClasses;
    }
}
