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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config;

/**
 * Reads, from the bundle configuration, the models `audit:run` names newer
 * releases of: none once `notify_new_models` is false.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class NewerModelNoticeConfig
{
    public const string KEY = 'notify_new_models';

    private const array MODEL_KEYS = ['model', 'attacker_model', 'reviewer_model'];

    /**
     * @param array<array-key, mixed> $config
     *
     * @return ?array<string, string> each configured model by the key that names it, null when the notice is off
     */
    public static function modelsByKey(array $config): ?array
    {
        if (false === ($config[self::KEY] ?? true)) {
            return null;
        }

        $modelsByKey = [];
        foreach (self::MODEL_KEYS as $key) {
            if (\is_string($config[$key] ?? null)) {
                $modelsByKey[$key] = $config[$key];
            }
        }

        return $modelsByKey;
    }
}
