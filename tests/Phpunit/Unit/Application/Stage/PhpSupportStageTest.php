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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Stage;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\PhpSupportStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditContextException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionRequirement;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PhpVersionRequirementReaderInterface;

final class PhpSupportStageTest extends TestCase
{
    public function test_it_is_named_php_support(): void
    {
        self::assertSame('php_support', $this->stage(null, '2026-12-11')->name());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_project_declaring_an_end_of_life_php_gets_a_validated_finding(): void
    {
        $auditContext = AuditContext::forProject(sys_get_temp_dir());

        $this->stage(new PhpVersionRequirement('8.1.*', 'composer.json', 'require.php', 5), '2026-01-01')->process($auditContext);

        self::assertSame(['PHP 8.1 no longer receives security fixes'], array_values(array_map(static fn (Vulnerability $vulnerability): string => $vulnerability->title(), $auditContext->validatedVulnerabilities())));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_the_stage_checks_support_on_the_day_it_runs(): void
    {
        $auditContext = AuditContext::forProject(sys_get_temp_dir());

        $this->stage(new PhpVersionRequirement('8.1.*', 'composer.json', 'require.php', 5), '2025-12-31')->process($auditContext);

        self::assertSame([], $auditContext->vulnerabilities());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_project_declaring_no_php_version_gets_no_finding(): void
    {
        $auditContext = AuditContext::forProject(sys_get_temp_dir());

        $this->stage(null, '2026-12-11')->process($auditContext);

        self::assertSame([], $auditContext->vulnerabilities());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_it_reads_the_audited_project(): void
    {
        $phpVersionRequirementReader = $this->createMock(PhpVersionRequirementReaderInterface::class);
        $phpVersionRequirementReader->expects(self::once())->method('read')->with(sys_get_temp_dir())->willReturn(null);

        (new PhpSupportStage($phpVersionRequirementReader, new MockClock('2026-12-11')))->process(AuditContext::forProject(sys_get_temp_dir()));
    }

    private function stage(?PhpVersionRequirement $phpVersionRequirement, string $today): PhpSupportStage
    {
        $phpVersionRequirementReader = self::createStub(PhpVersionRequirementReaderInterface::class);
        $phpVersionRequirementReader->method('read')->willReturn($phpVersionRequirement);

        return new PhpSupportStage($phpVersionRequirementReader, new MockClock($today));
    }
}
