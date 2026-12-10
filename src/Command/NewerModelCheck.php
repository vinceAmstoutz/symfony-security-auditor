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

namespace VinceAmstoutz\SymfonySecurityAuditor\Command;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelFinderInterface;

/**
 * Names a newer release of each configured model's family, each release once.
 * It never changes the configuration.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class NewerModelCheck
{
    private const string LABEL = 'Model';

    private const string NOTICE = '%s. Set %s: in config.yaml to switch to it.';

    public function __construct(
        private NewerModelFinderInterface $newerModelFinder,
    ) {}

    /**
     * @return list<DoctorCheckResult>
     */
    public function check(StandaloneConfig $standaloneConfig): array
    {
        $configuredModels = ConfiguredModels::of($standaloneConfig);
        $results = [];
        foreach ($configuredModels->modelsByKey as $key => $model) {
            $newerModel = $this->newerModelFinder->newerModel($configuredModels->platform, $model);
            if ($newerModel instanceof NewerModel) {
                $results[$newerModel->newer->id] ??= new DoctorCheckResult(self::LABEL, DoctorCheckStatus::Suggestion, \sprintf(self::NOTICE, $newerModel->describe(), $key));
            }
        }

        return array_values($results);
    }
}
