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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage;

use Override;
use Psr\Clock\ClockInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\BuiltInStageName;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionRequirement;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\UnsupportedPhpVersionFinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\StageInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PhpVersionRequirementReaderInterface;

/**
 * Reports a project whose declared PHP version no longer receives security
 * fixes, without a model call.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class PhpSupportStage implements StageInterface
{
    public function __construct(
        private PhpVersionRequirementReaderInterface $phpVersionRequirementReader,
        private ClockInterface $clock,
    ) {}

    #[Override]
    public function name(): string
    {
        return BuiltInStageName::PhpSupport->value;
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    #[Override]
    public function process(AuditContext $auditContext): void
    {
        $phpVersionRequirement = $this->phpVersionRequirementReader->read($auditContext->projectPath());
        if (!$phpVersionRequirement instanceof PhpVersionRequirement) {
            return;
        }

        $finding = UnsupportedPhpVersionFinding::for($phpVersionRequirement, $this->clock->now());
        if ($finding instanceof Vulnerability) {
            $auditContext->addVulnerability($finding);
        }
    }
}
