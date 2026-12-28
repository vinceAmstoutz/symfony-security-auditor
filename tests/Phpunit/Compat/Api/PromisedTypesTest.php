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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Compat\Api;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditBudget;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditCost;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\PipelineInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\StageInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\SecretScrubberInterface;

/**
 * Checks that no type `docs/versioning.md` lists as covered by the BC promise
 * is `@internal`: the API compatibility job skips such a type, so a break of
 * it would pass unreported.
 */
final class PromisedTypesTest extends TestCase
{
    private const string VERSIONING = __DIR__.'/../../../../docs/versioning.md';

    public function test_it_reads_the_types_an_entry_lists_and_none_its_explanation_mentions(): void
    {
        $promised = PromisedTypes::in(<<<'MARKDOWN'
            ## Public API: what is covered by the BC promise

            - `Pipeline\PipelineInterface`, `Pipeline\StageInterface`
            - `SecretScrubberInterface`: the bundled `RegexSecretScrubber` implements it.
            - Domain models: `AuditBudget`, `AuditCost`

            ## Internal: what is NOT covered

            - `AuditOrchestrator`
            MARKDOWN);

        self::assertSame([AuditBudget::class, AuditCost::class, PipelineInterface::class, StageInterface::class, SecretScrubberInterface::class], $promised);
    }

    public function test_no_type_listed_as_covered_is_internal(): void
    {
        $promised = PromisedTypes::in((string) file_get_contents(self::VERSIONING));
        $internal = array_values(array_filter(
            $promised,
            static fn (string $type): bool => str_contains((string) (new ReflectionClass($type))->getDocComment(), '@internal'),
        ));

        self::assertNotSame([], $promised);
        self::assertSame([], $internal, 'A type docs/versioning.md lists as covered is not @internal: remove the tag and restore what the last release promised.');
    }
}
