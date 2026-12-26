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

use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPUnit\LineCoverageGate;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPUnit\LineCoverageVerdict;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$cloverPath = $argv[1] ?? '';
$verdict = is_file($cloverPath) ? (new LineCoverageGate(100.0))->verdict((string) file_get_contents($cloverPath)) : null;

if (!$verdict instanceof LineCoverageVerdict) {
    fwrite(\STDERR, sprintf('[coverage] "%s" is not a Clover report with project metrics.%s', $cloverPath, \PHP_EOL));

    exit(1);
}

fwrite($verdict->passed ? \STDOUT : \STDERR, $verdict->message);

exit($verdict->passed ? 0 : 1);
