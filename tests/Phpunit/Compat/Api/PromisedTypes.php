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

use Symfony\Component\Finder\Finder;

use function Symfony\Component\String\u;

/**
 * The types the "Public API" section of `docs/versioning.md` lists as covered
 * by the BC promise. A type an entry only mentions in its explanation, after
 * the names it lists, is not one of them.
 */
final readonly class PromisedTypes
{
    private const string SOURCES = __DIR__.'/../../../../src';

    private const string ROOT_NAMESPACE = 'VinceAmstoutz\SymfonySecurityAuditor';

    /**
     * @return list<class-string>
     */
    public static function in(string $versioning): array
    {
        $listed = self::listedNames($versioning);

        return array_values(array_filter(
            self::declaredTypes(),
            static fn (string $type): bool => u($type)->endsWith($listed),
        ));
    }

    /**
     * @return list<string> each name as the page writes it, behind a namespace separator
     */
    private static function listedNames(string $versioning): array
    {
        $names = [];
        foreach (u($versioning)->after('## Public API')->before("\n## ")->split("\n") as $line) {
            $entry = $line->trimPrefix('- ');
            $listed = $entry->startsWith('`') ? $entry->before(': ') : $entry->after(': ');
            preg_match_all('/`([\w\\\\]+)`/', $listed->toString(), $matches);
            array_push($names, ...array_map(static fn (string $name): string => \sprintf('\%s', $name), $matches[1]));
        }

        return $names;
    }

    /**
     * @return list<class-string>
     */
    private static function declaredTypes(): array
    {
        $types = [];
        foreach (Finder::create()->files()->in(self::SOURCES)->name('*.php')->sortByName() as $file) {
            $type = \sprintf('%s\%s', self::ROOT_NAMESPACE, u($file->getRelativePathname())->trimSuffix('.php')->replace('/', '\\'));
            if (class_exists($type) || interface_exists($type)) {
                $types[] = $type;
            }
        }

        return $types;
    }
}
