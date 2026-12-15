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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate;

/**
 * The `owner/name` path of the GitHub repository that publishes the releases,
 * the install scripts and the docs. It is not the Composer package name.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class GitHubRepository
{
    public const string PATH = 'vinceAmstoutz/symfony-security-auditor';
}
