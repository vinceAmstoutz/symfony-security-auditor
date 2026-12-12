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
 * Finds a newer release of a configured model's family on the same platform.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
interface NewerModelFinderInterface
{
    public function newerModel(string $platform, string $model): ?NewerModel;
}
