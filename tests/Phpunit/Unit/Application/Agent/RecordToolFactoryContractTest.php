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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionException;
use ReflectionMethod;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\RecordReviewToolFactoryInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\RecordVulnerabilityToolFactoryInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewCollector;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\VulnerabilityCollector;

final class RecordToolFactoryContractTest extends TestCase
{
    /**
     * @param class-string $factory
     * @param class-string $collector
     *
     * @throws ReflectionException
     */
    #[DataProvider('recordToolFactories')]
    public function test_a_custom_record_tool_reaches_only_the_add_method_under_the_compatibility_promise(string $factory, string $collector): void
    {
        self::assertSame(
            [$factory => true, $collector => true, 'methods' => ['add']],
            [$factory => $this->isPublicApi(new ReflectionClass($factory)), $collector => $this->isPublicApi(new ReflectionClass($collector)), 'methods' => $this->publicApiMethodsOf($collector)],
        );
    }

    /**
     * @return iterable<string, array{class-string, class-string}>
     */
    public static function recordToolFactories(): iterable
    {
        yield 'vulnerabilities' => [RecordVulnerabilityToolFactoryInterface::class, VulnerabilityCollector::class];
        yield 'review verdicts' => [RecordReviewToolFactoryInterface::class, ReviewCollector::class];
    }

    /**
     * @param class-string $class
     *
     * @return list<string>
     *
     * @throws ReflectionException
     */
    private function publicApiMethodsOf(string $class): array
    {
        $methods = [];
        foreach ((new ReflectionClass($class))->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            if ($this->isPublicApi($method)) {
                $methods[] = $method->getName();
            }
        }

        return $methods;
    }

    /**
     * @param ReflectionClass<object>|ReflectionMethod $symbol
     */
    private function isPublicApi(ReflectionClass|ReflectionMethod $symbol): bool
    {
        return !str_contains((string) $symbol->getDocComment(), '@internal');
    }
}
