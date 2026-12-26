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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection;

/**
 * Marks as skipped one plain test of each class whose recorded defect is a data-provider case, so that PHPUnit 12 ranks that class among the defects.
 */
final readonly class ProviderDefectLift
{
    private const int SKIPPED = 1;

    /**
     * @param array<string, string> $plainTestByClass
     */
    public function __construct(
        private array $plainTestByClass,
    ) {}

    /**
     * Null for content that is no result cache and for a result cache that needs no mark.
     */
    public function liftResultCache(string $resultCache): ?string
    {
        $decoded = json_decode($resultCache, true);
        if (!\is_array($decoded) || !\is_array($decoded['defects'] ?? null)) {
            return null;
        }

        $defects = $this->lift($decoded['defects']);
        if ($defects === $decoded['defects']) {
            return null;
        }

        $decoded['defects'] = $defects;

        return (string) json_encode($decoded);
    }

    /**
     * @param array<mixed> $defects
     *
     * @return array<mixed>
     */
    public function lift(array $defects): array
    {
        foreach (array_keys($defects) as $test) {
            $plainTest = $this->plainTestByClass[(string) strstr((string) $test, '::', true)] ?? null;
            if (null !== $plainTest && str_contains((string) $test, ' with data set ')) {
                $defects[$plainTest] ??= self::SKIPPED;
            }
        }

        return $defects;
    }
}
