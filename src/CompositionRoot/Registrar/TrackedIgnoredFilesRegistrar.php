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

namespace VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar;

use Override;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\GitTrackedIgnoredFiles;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Lists the files git tracks although a `.gitignore` pattern matches them
 * only when `scan.include_tracked_ignored` and `scan.respect_gitignore` are
 * both on; otherwise no git process runs.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class TrackedIgnoredFilesRegistrar implements ServiceRegistrarInterface
{
    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        if (!$bundleConfiguration->scan->respectGitignore || !$bundleConfiguration->scan->includeTrackedIgnored) {
            return;
        }

        $servicesConfigurator->set(GitTrackedIgnoredFiles::class)
            ->private()
            ->args([service('logger')]);
    }
}
