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

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ProviderKey;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfig;

/**
 * The platform a configuration audits on and the model each model key names.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ConfiguredModels
{
    private const array MODEL_KEYS = ['model', 'attacker_model', 'reviewer_model'];

    /**
     * @param array<string, string> $modelsByKey
     */
    private function __construct(
        public string $platform,
        public array $modelsByKey,
    ) {}

    public static function of(StandaloneConfig $standaloneConfig): self
    {
        $provider = $standaloneConfig->platform->activeProvider ?? (string) array_key_first($standaloneConfig->platform->platform);
        $modelsByKey = [];
        foreach (self::MODEL_KEYS as $key) {
            $model = $standaloneConfig->auditConfig[$key] ?? null;
            if (\is_string($model)) {
                $modelsByKey[$key] = $model;
            }
        }

        return new self(ProviderKey::of($provider)->platform, $modelsByKey);
    }

    /**
     * @return list<string>
     */
    public function models(): array
    {
        return array_values(array_unique($this->modelsByKey));
    }
}
