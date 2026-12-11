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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Domain\Model;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersion;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionCeiling;

final class PhpVersionCeilingTest extends TestCase
{
    #[DataProvider('ceilings')]
    public function test_it_admits_a_version_only_below_the_highest_one_the_constraint_allows(string $constraint, string $version, bool $admitted): void
    {
        $phpVersion = PhpVersion::fromString($version);
        self::assertInstanceOf(PhpVersion::class, $phpVersion);

        self::assertSame($admitted, PhpVersionCeiling::of($constraint)?->admits($phpVersion));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function ceilings(): iterable
    {
        yield 'caret allows the rest of its major' => ['^7.4', '7.4.33', true];
        yield 'caret stops at the next major' => ['^7.4', '8.0', false];
        yield 'caret with a patch stops at the next major' => ['^8.1.2', '8.9.9', true];
        yield 'tilde on a minor stops at the next major' => ['~7.4', '8.0', false];
        yield 'tilde on a minor allows its major' => ['~7.4', '7.9', true];
        yield 'tilde on a major stops at the next major' => ['~7', '7.99', true];
        yield 'tilde on a patch stops at the next minor' => ['~8.1.3', '8.2', false];
        yield 'tilde on a patch allows its minor' => ['~8.1.3', '8.1.99', true];
        yield 'minor wildcard stops at the next minor' => ['8.1.*', '8.2', false];
        yield 'minor wildcard allows its minor' => ['8.1.*', '8.1.40', true];
        yield 'major wildcard stops at the next major' => ['7.*', '8.0', false];
        yield 'major wildcard allows its major' => ['7.*', '7.4', true];
        yield 'equal wildcard' => ['=7.4.*', '7.4.1', true];
        yield 'double equal wildcard' => ['==7.4.*', '7.5', false];
        yield 'exact version is its own ceiling' => ['8.1.27', '8.1.27', true];
        yield 'exact version admits nothing above it' => ['8.1.27', '8.1.28', false];
        yield 'exact branch is its first release' => ['8.1', '8.1.1', false];
        yield 'equal version' => ['=8.1.27', '8.1.27', true];
        yield 'double equal version' => ['==8.1.27', '8.1.28', false];
        yield 'v prefix' => ['v8.1.27', '8.1.27', true];
        yield 'less than excludes the bound' => ['<8.0', '8.0', false];
        yield 'less than allows below the bound' => ['<8.0', '7.99.99', true];
        yield 'at most includes the bound' => ['<=8.0.5', '8.0.5', true];
        yield 'at most excludes above the bound' => ['<=8.0.5', '8.0.6', false];
        yield 'a lower bound keeps the upper one' => ['>=7.2 <8.0', '8.0', false];
        yield 'a comma joins bounds' => ['>=7.2,<8.0', '7.4', true];
        yield 'spaces after an operator' => ['>= 7.2, < 8.0', '8.0', false];
        yield 'the lowest of two upper bounds wins' => ['<8.1 <8.0', '8.0', false];
        yield 'the lowest of two upper bounds wins in either order' => ['<8.0 <8.1', '8.0', false];
        yield 'an exclusive bound sits below an inclusive one at the same version' => ['<=8.0 <8.0', '8.0', false];
        yield 'an inclusive bound sits above an exclusive one at the same version' => ['<8.0 <=8.0', '8.0', false];
        yield 'not equal sets no bound' => ['!=7.3.0 <8.0', '7.4', true];
        yield 'the highest alternative wins' => ['^7.4 || ^8.0', '8.5', true];
        yield 'the highest alternative wins in either order' => ['^8.0 || ^7.4', '8.5', true];
        yield 'a single bar joins alternatives' => ['^5.6|^7.0', '7.4', true];
        yield 'an inclusive alternative wins over an exclusive one at the same version' => ['<8.0 || <=8.0', '8.0', true];
        yield 'an exclusive alternative loses to an inclusive one at the same version' => ['<=8.0 || <8.0', '8.0', true];
        yield 'an inclusive alternative below an exclusive one loses' => ['<=7.0 || <8.0', '7.5', true];
        yield 'a bound before a part without one' => ['<8.0 >=7.2', '8.0', false];
        yield 'spaces around the constraint' => [' ^7.4 ', '7.4', true];
    }

    #[DataProvider('constraintsWithoutCeiling')]
    public function test_a_constraint_without_upper_bound_or_unread_has_no_ceiling(string $constraint): void
    {
        self::assertNull(PhpVersionCeiling::of($constraint));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function constraintsWithoutCeiling(): iterable
    {
        yield 'empty' => [''];
        yield 'blank' => ['  '];
        yield 'lower bound only' => ['>=7.4'];
        yield 'greater than only' => ['>8.0'];
        yield 'any' => ['*'];
        yield 'one alternative without upper bound' => ['^7.4 || >=8.0'];
        yield 'unknown syntax' => ['7.4 - 8.0'];
        yield 'stability flag' => ['^7.4@dev'];
        yield 'empty alternative' => ['^7.4 ||'];
        yield 'wildcard behind a comparison' => ['<7.*'];
        yield 'wildcard behind a caret' => ['^7.*'];
        yield 'an unread part beside a bound' => ['<8.0 <7.*'];
    }
}
