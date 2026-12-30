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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing;

/**
 * Claude Opus 5.5, the model `init` suggests on every platform whose catalog
 * lists it, whatever vendor prefix or version suffix it is listed with.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class SuggestedModel
{
    private const string ID_PATTERN = '#(?:^|[./])claude-opus-5-5(?:@[a-z0-9-]+)?$#';

    public static function isNamedBy(string $modelId): bool
    {
        return 1 === preg_match(self::ID_PATTERN, $modelId);
    }
}
