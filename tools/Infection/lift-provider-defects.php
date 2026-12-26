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

use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection\PlainTests;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection\ProviderDefectLift;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$junitPath = $argv[1] ?? '';
$temporaryDirectory = $argv[2] ?? '';

if (!is_file($junitPath)) {
    fwrite(\STDERR, sprintf('[infection] "%s" is not a JUnit report.%s', $junitPath, \PHP_EOL));

    exit(1);
}

$providerDefectLift = new ProviderDefectLift(PlainTests::in((string) file_get_contents($junitPath)));

$resultCachePaths = glob($temporaryDirectory.'/.phpunit.result.cache.*/test-results');
$resultCachePaths = false === $resultCachePaths ? [] : $resultCachePaths;
$marked = 0;

foreach ($resultCachePaths as $resultCachePath) {
    $lifted = $providerDefectLift->liftResultCache((string) file_get_contents($resultCachePath));
    if (null !== $lifted) {
        file_put_contents($resultCachePath, $lifted);
        ++$marked;
    }
}

fwrite(\STDOUT, sprintf('[infection] Marked %d of %d result caches: the class of a data-provider defect runs first.%s', $marked, count($resultCachePaths), \PHP_EOL));
