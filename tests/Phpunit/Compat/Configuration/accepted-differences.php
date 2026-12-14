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

return [
    [
        'parameters' => ['symfony_security_auditor.cache.reviewer_key_salt'],
        'reason' => 'The reviewer prompt version went from 4 to 6 for the rule that rejects application-local test-only credentials, so the reviewer cache keys no longer match what 1.22.1 cached.',
        'changelog' => '#758',
    ],
    [
        'parameters' => ['symfony_security_auditor.cache.key_salt', 'symfony_security_auditor.cache.cheap_attacker_key_salt'],
        'reason' => 'The attacker prompt version went from 19 to 25 for the Symfony 8.2, advisory and layered-architecture hunts, for links the router builds from the Host header and for the rule that leaves out application-local test-only credentials, so the attacker cache keys no longer match what 1.22.1 cached.',
        'changelog' => '#693',
    ],
    [
        'paths' => ['max_output_tokens'],
        'narrowings' => ['its default changed to {"value":null}'],
        'reason' => 'Left unset, max_output_tokens caps a Claude model at 4096 as before; set, it also caps another model, so the configuration tree tells the two apart.',
        'changelog' => '#742',
    ],
    [
        'paths' => ['audit.fail_on'],
        'narrowings' => ['its default changed to {"value":"high"}'],
        'reason' => 'audit.fail_on defaults to high, so a HIGH-risk report fails the run where 1.x let it pass.',
        'changelog' => '#342',
    ],
    [
        'paths' => ['cache.prompt_caching'],
        'narrowings' => ['it was removed'],
        'reason' => 'cache.prompt_caching, a no-op since 1.7, is removed and its key now fails validation.',
        'changelog' => '#342',
    ],
    [
        'parameters' => ['symfony_security_auditor.audit.fail_on'],
        'reason' => 'audit.fail_on defaults to high.',
        'changelog' => '#342',
    ],
    [
        'parameters' => ['symfony_security_auditor.cache.prompt_caching'],
        'reason' => 'cache.prompt_caching is removed, so its parameter is no longer published.',
        'changelog' => '#342',
    ],
    [
        'parameters' => ['symfony_security_auditor.attacker_max_output_tokens', 'symfony_security_auditor.reviewer_max_output_tokens'],
        'reason' => 'Left unset, max_output_tokens caps a Claude model at 8192 instead of 4096.',
        'changelog' => '#342',
    ],
];
