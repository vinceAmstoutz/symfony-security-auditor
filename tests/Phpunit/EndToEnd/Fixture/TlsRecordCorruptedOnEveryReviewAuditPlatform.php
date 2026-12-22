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
 * Test double: answers like {@see ScriptedAuditPlatform}, except that every
 * reviewer call fails on a TLS record the gateway could not authenticate.
 */
final readonly class TlsRecordCorruptedOnEveryReviewAuditPlatform implements PlatformInterface
{
    private ScriptedAuditPlatform $scriptedAuditPlatform;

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
        if ($this->isReviewerTurn($options)) {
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
    private function isReviewerTurn(array $options): bool
    {
        $tools = \is_array($options['tools'] ?? null) ? $options['tools'] : [];

        return [] !== array_filter($tools, static fn (mixed $tool): bool => $tool instanceof Tool && 'record_review' === $tool->getName());
    }
}
