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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM;

/**
 * Decides whether a failed request is asked again with a raised output cap:
 * only a tool call the cap cut off qualifies. A request is raised once at most.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class OutputCapRaiseDecision
{
    public function __construct(
        private OutputCapRaise $outputCapRaise = new OutputCapRaise(),
    ) {}

    /**
     * @param array<string, mixed> $options
     *
     * @return array<string, mixed>|null
     */
    public function raisedOptions(bool $toolCallCut, array $options, bool $capRaised): ?array
    {
        if (!$toolCallCut || $capRaised) {
            return null;
        }

        return $this->outputCapRaise->raised($options);
    }
}
