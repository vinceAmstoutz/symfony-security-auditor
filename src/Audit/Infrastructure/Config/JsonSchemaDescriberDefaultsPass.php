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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config;

use Override;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Drops, from each JSON schema describer of `symfony/ai-bundle`, the arguments
 * from the first one that points at a service the application does not have,
 * such as `property_info` or `serializer` when FrameworkBundle leaves them
 * disabled, so the describer builds with its constructor defaults instead of
 * receiving `null` for a parameter that does not accept it.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class JsonSchemaDescriberDefaultsPass implements CompilerPassInterface
{
    private const string DESCRIBER_TAG = 'ai.platform.json_schema.describer';

    #[Override]
    public function process(ContainerBuilder $container): void
    {
        foreach (array_keys($container->findTaggedServiceIds(self::DESCRIBER_TAG)) as $serviceId) {
            $definition = $container->getDefinition($serviceId);
            $arguments = $definition->getArguments();
            $firstMissing = array_search(true, array_map(
                static fn (mixed $argument): bool => self::isMissing($container, $argument),
                array_values($arguments),
            ), true);

            if (\is_int($firstMissing)) {
                $definition->setArguments(\array_slice($arguments, 0, $firstMissing));
            }
        }
    }

    private static function isMissing(ContainerBuilder $container, mixed $argument): bool
    {
        return $argument instanceof Reference
            && ContainerInterface::IGNORE_ON_INVALID_REFERENCE === $argument->getInvalidBehavior()
            && !$container->has((string) $argument);
    }
}
