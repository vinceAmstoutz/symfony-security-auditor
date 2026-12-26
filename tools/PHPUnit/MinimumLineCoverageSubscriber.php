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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPUnit;

use Override;
use PHPUnit\Event\Application\Finished;
use PHPUnit\Event\Application\FinishedSubscriber;

final readonly class MinimumLineCoverageSubscriber implements FinishedSubscriber
{
    public function __construct(
        private ?string $cloverPath,
        private float $minimumCoverage,
    ) {}

    #[Override]
    public function notify(Finished $finished): void
    {
        if (null === $this->cloverPath || !is_file($this->cloverPath)) {
            fwrite(\STDOUT, \sprintf('%s[coverage] gate inactive — run with --coverage-clover to enforce the %.2f%% minimum.%s', \PHP_EOL, $this->minimumCoverage, \PHP_EOL));

            return;
        }

        $verdict = (new LineCoverageGate($this->minimumCoverage))->verdict((string) file_get_contents($this->cloverPath));
        if (!$verdict instanceof LineCoverageVerdict) {
            return;
        }

        if (!$verdict->passed) {
            fwrite(\STDERR, $verdict->message);

            exit(1);
        }

        fwrite(\STDOUT, $verdict->message);
    }
}
