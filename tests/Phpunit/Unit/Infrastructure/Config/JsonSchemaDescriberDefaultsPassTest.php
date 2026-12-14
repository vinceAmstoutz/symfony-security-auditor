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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Config;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use stdClass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Reference;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\JsonSchemaDescriberDefaultsPass;

final class JsonSchemaDescriberDefaultsPassTest extends TestCase
{
    private const string TAG = 'ai.platform.json_schema.describer';

    /**
     * @param array<int|string, mixed> $arguments
     * @param array<int|string, mixed> $expected
     */
    #[DataProvider('describerArguments')]
    public function test_it_drops_the_arguments_of_a_describer_from_the_first_missing_ignored_service(array $arguments, array $expected): void
    {
        $containerBuilder = new ContainerBuilder();
        $containerBuilder->register('present', stdClass::class);
        $containerBuilder->register('describer', stdClass::class)->setArguments($arguments)->addTag(self::TAG);

        (new JsonSchemaDescriberDefaultsPass())->process($containerBuilder);

        self::assertEquals($expected, $containerBuilder->getDefinition('describer')->getArguments());
    }

    /** @return iterable<string, array{array<int|string, mixed>, array<int|string, mixed>}> */
    public static function describerArguments(): iterable
    {
        yield 'every service missing' => [
            [self::ignored('property_info'), self::ignored('property_info.reflection_extractor')],
            [],
        ];
        yield 'missing after a present service and a value' => [
            [self::ignored('present'), ['*'], self::ignored('missing'), self::ignored('present')],
            [self::ignored('present'), ['*']],
        ];
        yield 'named arguments' => [
            ['$first' => self::ignored('present'), '$second' => self::ignored('missing')],
            ['$first' => self::ignored('present')],
        ];
        yield 'every service present' => [
            [self::ignored('present'), 'value'],
            [self::ignored('present'), 'value'],
        ];
        yield 'missing service passed as null on purpose' => [
            [new Reference('missing', ContainerInterface::NULL_ON_INVALID_REFERENCE)],
            [new Reference('missing', ContainerInterface::NULL_ON_INVALID_REFERENCE)],
        ];
    }

    public function test_it_leaves_a_service_that_is_not_a_describer_alone(): void
    {
        $containerBuilder = new ContainerBuilder();
        $containerBuilder->register('other', stdClass::class)->setArguments([self::ignored('missing')]);

        (new JsonSchemaDescriberDefaultsPass())->process($containerBuilder);

        self::assertEquals([self::ignored('missing')], $containerBuilder->getDefinition('other')->getArguments());
    }

    private static function ignored(string $serviceId): Reference
    {
        return new Reference($serviceId, ContainerInterface::IGNORE_ON_INVALID_REFERENCE);
    }
}
