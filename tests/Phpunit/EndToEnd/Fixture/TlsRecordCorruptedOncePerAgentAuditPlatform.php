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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\EndToEnd\Fixture;

use Override;
use Symfony\AI\Platform\Model;
use Symfony\AI\Platform\ModelCatalog\ModelCatalogInterface;
use Symfony\AI\Platform\PlatformInterface;
use Symfony\AI\Platform\Result\DeferredResult;
use Symfony\AI\Platform\Tool\Tool;
use Symfony\Component\HttpClient\Exception\TransportException;

/**
 * Test double: answers like {@see ScriptedAuditPlatform}, except that the first
 * attacker call and the first reviewer call each fail on a TLS record the
 * gateway could not authenticate.
 */
final class TlsRecordCorruptedOncePerAgentAuditPlatform implements PlatformInterface
{
    private const array RECORDING_TOOLS = ['record_vulnerability', 'record_review'];

    private readonly ScriptedAuditPlatform $scriptedAuditPlatform;

    /** @var list<string> */
    private array $agentsAlreadyCut = [];

    public function __construct()
    {
        $this->scriptedAuditPlatform = new ScriptedAuditPlatform();
    }

    /**
     * @param array<array-key, mixed>|string|object $input
     * @param array<string, mixed>                  $options
     */
    #[Override]
    public function invoke(Model|string $model, array|string|object $input, array $options = []): DeferredResult
    {
        $recordingTool = $this->recordingToolOf($options);
        if (null !== $recordingTool && !\in_array($recordingTool, $this->agentsAlreadyCut, true)) {
            $this->agentsAlreadyCut[] = $recordingTool;

            throw new TransportException('OpenSSL SSL_read: OpenSSL/3.0.13: error:0A0003FC:SSL routines::sslv3 alert bad record mac, errno 0 for "https://llm-gateway.loc/v1/chat/completions".');
        }

        return $this->scriptedAuditPlatform->invoke($model, $input, $options);
    }

    #[Override]
    public function getModelCatalog(): ModelCatalogInterface
    {
        return $this->scriptedAuditPlatform->getModelCatalog();
    }

    /**
     * @param array<string, mixed> $options
     */
    private function recordingToolOf(array $options): ?string
    {
        $tools = \is_array($options['tools'] ?? null) ? $options['tools'] : [];
        foreach ($tools as $tool) {
            if ($tool instanceof Tool && \in_array($tool->getName(), self::RECORDING_TOOLS, true)) {
                return $tool->getName();
            }
        }

        return null;
    }
}
