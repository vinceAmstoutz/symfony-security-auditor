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
 * A configured model and the newer release of its family the catalog lists.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class NewerModel
{
    public function __construct(
        public PricedModel $current,
        public PricedModel $newer,
    ) {}

    /**
     * Names the newer release and how its input price compares, when the
     * current model has one.
     */
    public function describe(): string
    {
        return \sprintf('%s is a newer release of %s%s', $this->newer->id, $this->current->id, $this->inputPriceChange());
    }

    private function inputPriceChange(): string
    {
        if (0.0 >= $this->current->inputPrice) {
            return '';
        }

        $change = (int) round(($this->newer->inputPrice / $this->current->inputPrice - 1) * 100);

        return match (true) {
            0 > $change => \sprintf(', at %d%% less per input token', -$change),
            0 < $change => \sprintf(', at %d%% more per input token', $change),
            default => ', at the same input price',
        };
    }
}
