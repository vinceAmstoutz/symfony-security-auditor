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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model;

/**
 * The highest PHP version a Composer constraint allows.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class PhpVersionCeiling
{
    private const string ATOM = '/^(\^|~|>=|<=|!=|==|>|<|=)?v?(\d+)(?:\.(\d+|\*))?(?:\.(\d+|\*))?$/';

    private function __construct(
        private PhpVersion $phpVersion,
        private bool $inclusive,
    ) {}

    /**
     * Reads the version constraint syntax of Composer: `^`, `~`, wildcards,
     * exact versions, comparisons, `,` or space for "and", `||` for "or".
     * Returns null when the constraint has no upper bound or uses any other
     * syntax.
     */
    public static function of(string $constraint): ?self
    {
        $normalized = preg_replace('/(>=|<=|!=|==|[<>=^~])\s+/', '$1', trim($constraint)) ?? '';
        $ceilings = array_map(self::ofAlternative(...), self::split('/\s*\|\|?\s*/', $normalized));
        if (\in_array(null, $ceilings, true)) {
            return null;
        }

        return array_reduce($ceilings, static fn (?self $highest, self $ceiling): self => $highest instanceof self && $highest->isAbove($ceiling) ? $highest : $ceiling);
    }

    /**
     * Whether `$phpVersion` lies at or below the ceiling.
     */
    public function admits(PhpVersion $phpVersion): bool
    {
        $comparison = $this->phpVersion->compare($phpVersion);

        return $this->inclusive ? $comparison >= 0 : $comparison > 0;
    }

    private static function ofAlternative(string $alternative): ?self
    {
        $ceiling = null;
        foreach (self::split('/\s*,\s*|\s+/', $alternative) as $atom) {
            if (1 !== preg_match(self::ATOM, $atom, $matches)) {
                return null;
            }

            [$understood, $atomCeiling] = self::ofAtom($matches[1], $matches[2], $matches[3] ?? '', $matches[4] ?? '');
            if (!$understood) {
                return null;
            }

            $ceiling = self::lowest($ceiling, $atomCeiling);
        }

        return $ceiling;
    }

    /**
     * @return list<string>
     */
    private static function split(string $pattern, string $subject): array
    {
        $parts = preg_split($pattern, $subject);

        return false === $parts ? [] : $parts;
    }

    private static function lowest(?self $ceiling, ?self $other): ?self
    {
        if (!$other instanceof self) {
            return $ceiling;
        }

        if (!$ceiling instanceof self) {
            return $other;
        }

        return $ceiling->isAbove($other) ? $other : $ceiling;
    }

    /**
     * @return array{bool, ?self} whether the atom is understood and its ceiling, null when it sets none
     */
    private static function ofAtom(string $operator, string $major, string $minor, string $patch): array
    {
        if (\in_array('*', [$minor, $patch], true)) {
            return \in_array($operator, ['', '=', '=='], true) ? [true, self::ofWildcard((int) $major, $minor)] : [false, null];
        }

        $phpVersion = PhpVersion::of((int) $major, (int) $minor, (int) $patch);

        return match ($operator) {
            '', '=', '==', '<=' => [true, new self($phpVersion, true)],
            '<' => [true, new self($phpVersion, false)],
            '^' => [true, new self($phpVersion->nextMajor(), false)],
            '~' => [true, new self('' === $patch ? $phpVersion->nextMajor() : $phpVersion->nextMinor(), false)],
            default => [true, null],
        };
    }

    private static function ofWildcard(int $major, string $minor): self
    {
        return '*' === $minor
            ? new self(PhpVersion::of($major)->nextMajor(), false)
            : new self(PhpVersion::of($major, (int) $minor)->nextMinor(), false);
    }

    private function isAbove(self $other): bool
    {
        $comparison = $this->phpVersion->compare($other->phpVersion);

        return $comparison > 0 || (0 === $comparison && $this->inclusive && !$other->inclusive);
    }
}
