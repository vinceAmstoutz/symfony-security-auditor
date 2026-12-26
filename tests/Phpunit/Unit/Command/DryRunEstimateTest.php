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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Command;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\StringInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Style\SymfonyStyle;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditCostException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AgentRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditCost;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DryRunEstimate;

final class DryRunEstimateTest extends TestCase
{
    /**
     * @throws InvalidAuditCostException
     */
    public function test_a_reviewer_figure_is_compared_to_no_attacker_input_when_the_estimate_holds_none(): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditCost = AuditCost::of(100, 10, 0.01, 'claude-opus-5', [
            AgentRole::Reviewer->value => ['model' => 'claude-opus-5', 'input_tokens' => 100, 'output_tokens' => 10, 'estimated_cost_usd' => 0.01],
        ]);

        (new DryRunEstimate(false))->render(new SymfonyStyle(new StringInput(''), $bufferedOutput), $auditCost);

        $flattened = preg_replace('/\s+(?:\/\/\s+)?/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('No LLM call was made. Prompt-cache discounts or warm caches usually make a real run cheaper.', $flattened);
    }
}
