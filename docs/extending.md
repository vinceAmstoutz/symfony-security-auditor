# Extending symfony-security-auditor

All extension points are PHP interfaces. Wire your implementations via `config/services.yaml`; no bundle internals need to be modified.

Extension points need the Symfony bundle: the standalone binary takes configuration only. To move from the binary, follow [Switching Between the Standalone Binary and the Bundle](switching-standalone-bundle.md).

## Table of Contents

- [1. Custom LLM Client](#1-custom-llm-client)
- [2. Custom Pipeline Stage](#2-custom-pipeline-stage)
- [3. Custom Report Output](#3-custom-report-output)
- [4. Other Pluggable Ports](#4-other-pluggable-ports)
- [5. Schema-Enforced Collection (`audit.structured_collection`)](#5-schema-enforced-collection-auditstructured_collection)

> See also: [Architecture](architecture.md) · [Configuration](configuration.md) · [FAQ](faq.md) · [Troubleshooting](troubleshooting.md)

## 1. Custom LLM Client

**Interface**: `VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface`

```php
interface LLMClientInterface
{
    public function complete(string $systemPrompt, string $userMessage): LLMResponse;

    public function completeWithTools(
        string $systemPrompt,
        string $userMessage,
        ToolRegistry $toolRegistry,
        int $maxToolIterations,
    ): LLMResponse;

    public function model(): string;
}
```

`completeWithTools()` drives an autonomous tool-using conversation: as long as the model emits tool calls (and the iteration cap is not reached), the client executes them via the supplied `ToolRegistry` (also under `Audit\Domain\Port\Tool\`) and feeds the results back. What the auditor reads from it depends on the collection mode:

- **Structured collection** (`audit.structured_collection` and `audit.reviewer_structured_collection`, both on by default): the registry holds the `record_vulnerability` (attacker) or `record_review` (reviewer) tool. The findings and verdicts are what the model records through it. A client that supports tools offers the model every definition `$toolRegistry->definitions()` returns and runs each call through `$toolRegistry->execute()`; its answer text is then not read.
- **A client that ignores the tools**, as the stub below does by delegating to `complete()`: _since 1.22_, while a client has never read the recording tool's definition nor called it, its answers are read the way the JSON path reads them and the run warns once: `The LLM client never offered the record_vulnerability tool to the model, so its answers are read as JSON; set audit.structured_collection: false for a client that ignores tools.` (`record_review` and `audit.reviewer_structured_collection` for the reviewer). Once it has done either, in any turn, it counts as offering the tools for the rest of the run, so a client that builds the tool schemas once and keeps them is read as before. For the attacker, an empty answer means no findings and a JSON array carries them (a lone finding object is read as that one finding); for the reviewer, a JSON object (an array of them, keyed by `id`, for a batch) carries the verdict; any other answer records the chunk or the finding as errored. The structured prompts ask for tool calls, not JSON, so run such a client with both keys set to `false`, whose prompts ask for the JSON it must return.
- **JSON path** (both keys `false`): `complete()` answers with the JSON array of findings or the verdict object. `completeWithTools()` is only called with `audit.tools_enabled` or `audit.reviewer_tools_enabled`, to offer the investigation tools (`read_file`, `grep`, …); a client that does not support tools may delegate it to `complete()`.

The default implementation (`SymfonyAiLLMClient`) delegates to `symfony/ai`'s `PlatformInterface`. Replace it when you need direct HTTP calls, custom retry logic, or a provider that `symfony/ai` does not support.

`LLMResponse` is an immutable value object built via its `of()` factory, with the token counts grouped into a `TokenUsageSnapshot`:

```php
LLMResponse::of(
    content: string,      // raw text from the model
    model: string,
    stopReason: string,
    tokenUsageSnapshot: TokenUsageSnapshot::of(inputTokens: int, outputTokens: int),
);
```

> The legacy `LLMResponse::create(content, inputTokens, outputTokens, model, stopReason)` factory is **deprecated since 1.13** and removed in the next `MAJOR`; use `of()` in new code.

Key read methods: `content()`, `stopReason()`, `parseJson(): array` (strips a markdown fence wrapping the whole answer, then JSON-decodes; when prose surrounds several JSON blocks it takes the last one at the top level that decodes to an object or to a list holding one), `isEmpty(): bool`, `totalTokens(): int`, and, _since 1.21_, `isDegraded(): bool` (the answer was cut short, see below), `isRequestTooLarge(): bool` (a batch client's refusal of a prompt too large for the model) and `reportedModel(): ?string`, set with `withReportedModel()` (the model the provider says answered, which a gateway can pick on its own).

### Contract

_Since 1.21_, the auditor reads more from your client than the answer itself:

- **Stop reasons.** `LLMResponse::isDegraded()` treats an answer with one of these stop reasons as cut short: `length` (the output token limit), `content-filter` (a content filter withheld it), `max_tool_iterations` (a tool loop that still asked to read more on the closing request after its last round), `empty_content` (no content at all) and `request_too_large` (see below). A degraded answer is never cached and the files or findings it covered are recorded as errored, so the next run retries them. Normalise the provider's raw `finish_reason` to these values (OpenAI's `content_filter` is `content-filter`, Anthropic's `max_tokens` is `length`), since any other value counts as a complete answer.
- **An answer at the tool-call limit.** _Since 1.22_, mark a `completeWithTools()` answer that ended on its last allowed round, after the model called a tool that does not record, with `LLMResponse::withReachedToolCap()`. A chunk it answered with no finding is then recorded as analyzed but left out of the cache, so the next run looks again instead of replaying a partial look as safe.
- **A prompt the model cannot fit.** When the provider refuses a prompt as larger than the model's window (`context_length_exceeded`, HTTP `413`), throw `Audit\Domain\Exception\LLMRequestTooLargeException` from `complete()` or `completeWithTools()`. `LLMRequestTooLargeException::fromProviderRejection($previous)` wraps the provider's error. The attacker then splits the chunk in two and analyzes each half. The reviewer records that finding as errored or splits its batch; any other `LLMProviderException` aborts the audit. A `BatchCapableLLMClientInterface` client cannot throw for one request of a batch, so it answers that request with an `LLMResponse` whose stop reason is `request_too_large` and whose content carries the refusal.
- **Token usage.** _Since 1.22_, the usage each answer reports in its `TokenUsageSnapshot` is booked for you: it counts toward the report's token totals and cost block and toward `audit.budget`, which is checked before and after each call, so a run that spends the budget stops with exit `2`. Report the usage the provider bills, cache reads and writes included when it reports them. `audit.budget.max_tokens` always applies; `audit.budget.max_cost_usd` applies only to a model the pricing catalog prices, since the cost is priced under the model the answer names: one it has no price for, such as `acme-secure-v2` below, counts as $0 and the run warns once per such model that the cost cap cannot be enforced for it. `audit.rate_limit` throttles the bundled client only.
- **Transient failures.** `audit.retry` drives the bundled `symfony/ai` client only. A custom client retries what it can recover from (a `429`, a `5xx`, a connection cut off mid-response) itself and throws an `LLMProviderException` only once that fails, since that ends the audit.

### Implementation

```php
// src/Llm/AcmeLlmClient.php
namespace App\Llm;

use Symfony\Contracts\HttpClient\Exception\ClientExceptionInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\LLMRequestTooLargeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\TokenUsageSnapshot;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMResponse;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\Tool\ToolRegistry;

final class AcmeLlmClient implements LLMClientInterface
{
    public function __construct(
        private readonly \Symfony\Contracts\HttpClient\HttpClientInterface $http,
        private readonly string $apiKey,
    ) {}

    public function complete(string $systemPrompt, string $userMessage): LLMResponse
    {
        try {
            $body = $this->http->request('POST', 'https://api.acme.ai/v1/complete', [
                'headers' => ['Authorization' => 'Bearer ' . $this->apiKey],
                'json' => [
                    'system' => $systemPrompt,
                    'user'   => $userMessage,
                    'model'  => $this->model(),
                ],
            ])->toArray();
        } catch (ClientExceptionInterface $clientException) {
            if (413 === $clientException->getResponse()->getStatusCode()) {
                throw LLMRequestTooLargeException::fromProviderRejection($clientException);
            }

            // Retry a 429 with backoff before giving up: see "Transient failures" above.
            throw new LLMProviderException($clientException->getMessage(), previous: $clientException);
        }

        return LLMResponse::of(
            content:    $body['choices'][0]['text'],
            model:      $this->model(),
            stopReason: $this->stopReason($body['choices'][0]['finish_reason']),
            tokenUsageSnapshot: TokenUsageSnapshot::of(
                inputTokens:  $body['usage']['prompt_tokens'],
                outputTokens: $body['usage']['completion_tokens'],
            ),
        );
    }

    public function completeWithTools(
        string $systemPrompt,
        string $userMessage,
        ToolRegistry $toolRegistry,
        int $maxToolIterations,
    ): LLMResponse {
        // Simplest stub: ignore tools and delegate to single-shot completion.
        return $this->complete($systemPrompt, $userMessage);
    }

    public function model(): string
    {
        return 'acme-secure-v2';
    }

    private function stopReason(string $finishReason): string
    {
        return match ($finishReason) {
            'content_filter' => 'content-filter',
            'max_tokens' => 'length',
            default => $finishReason,
        };
    }
}
```

### Wire

The bundle registers two named clients (`security_auditor.attacker_client` and `security_auditor.reviewer_client`) that are injected into `AttackerAgent` and `ReviewerAgent` directly. To replace both with your client, alias the interface and override those two arguments:

```yaml
# config/services.yaml
services:
    App\Llm\AcmeLlmClient:
        arguments:
            $apiKey: '%env(ACME_API_KEY)%'

    security_auditor.attacker_client:
        alias: App\Llm\AcmeLlmClient
        public: true

    security_auditor.reviewer_client:
        alias: App\Llm\AcmeLlmClient
        public: true
```

With `audit.escalation.enabled`, the cheap first pass runs on a third client, `security_auditor.cheap_attacker_client`, which the bundle builds on the symfony/ai platform with `audit.escalation.cheap_model` whatever the other two are: replace it as well, or the cheap pass still sends the code to that platform and stops the run when there is none. _Since 1.22_ its usage is booked like theirs and `audit:run` notes before the run starts that the cheap pass stays on that platform when either of them is replaced and this one is not. Its answers are cached apart from the main pass's, under `security_auditor.cheap_attacker_cache` rather than `AttackerCacheInterface`, so a cheap answer is never served to the expensive model: to keep them in your own store, point that id at an `AttackerCacheInterface` service of its own.

```yaml
# config/services.yaml
services:
    security_auditor.cheap_attacker_client:
        alias: App\Llm\AcmeLlmClient
        public: true
```

To replace the client for every consumer that type-hints `LLMClientInterface` directly:

```yaml
# config/services.yaml
services:
    VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface:
        alias: App\Llm\AcmeLlmClient
```

## 2. Custom Pipeline Stage

**Interface**: `VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\StageInterface`

```php
interface StageInterface
{
    public function process(AuditContext $context): void;
    public function name(): string;
}
```

`AuditContext` is the mutable bag that flows through every stage. Relevant API:

| Method | Effect |
| --- | --- |
| `projectPath(): string` | read-only, set at construction |
| `auditId(): string` | read-only |
| `projectFiles(): list<ProjectFile>` | files collected by `IngestionStage` |
| `setProjectFiles(array $files): void` | replace the file list |
| `mapping(): SymfonyMapping\|null` | routing/controller map from `MappingStage` |
| `setMapping(SymfonyMapping $m): void` | set or replace the mapping |
| `vulnerabilities(): array<string, Vulnerability>` | keyed by id |
| `addVulnerability(Vulnerability $v): void` | add a new finding |
| `replaceVulnerability(Vulnerability $v): void` | overwrite an existing id |
| `removeVulnerability(string $id): void` | drop a finding by id; an unknown id is ignored |
| `validatedVulnerabilities(): array<string, Vulnerability>` | reviewer-validated subset |
| `setMeta(string $key, mixed $value): void` | arbitrary stage-to-stage data |
| `getMeta(string $key, mixed $default = null): mixed` | read stage metadata |

### Implementation: deduplication stage

```php
// src/Pipeline/Stage/DeduplicationStage.php
namespace App\Pipeline\Stage;

use Symfony\Component\DependencyInjection\Attribute\AsTaggedItem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\StageInterface;

#[AsTaggedItem(priority: -100)]
final class DeduplicationStage implements StageInterface
{
    public function name(): string
    {
        return 'deduplication';
    }

    public function process(AuditContext $context): void
    {
        $seen = [];

        foreach ($context->vulnerabilities() as $id => $vuln) {
            $key = $vuln->filePath() . ':' . $vuln->lineStart() . ':' . $vuln->type()->value;

            if (array_key_exists($key, $seen)) {
                // Keep the one with higher confidence; drop the lower-confidence duplicate.
                $existing = $context->vulnerabilities()[$seen[$key]];
                if ($vuln->confidence() > $existing->confidence()) {
                    $context->removeVulnerability($seen[$key]);
                    $seen[$key] = $id;
                } else {
                    $context->removeVulnerability($id);
                }
                continue;
            }

            $seen[$key] = $id;
        }
    }
}
```

> To drop a finding, call `removeVulnerability()` with its id. To keep a finding out of a downstream consumer without deleting it, store a skip-list in metadata with `setMeta()` instead.

### Wire: append after AuditStage

`AuditPipeline` collects stages via the `symfony_security_auditor.pipeline_stage` tag. The bundle registers `StageInterface` for autoconfiguration, so when your services are autoconfigured (`autoconfigure: true`, as in the `_defaults` of a Symfony application's `services.yaml`) a service definition is enough.

Stages run by descending priority, then in service registration order. The built-in stages have priority `0`. An application's own services are registered before the bundle's, so a stage left at priority `0` runs before `IngestionStage`. The `#[AsTaggedItem(priority: -100)]` on the class above gives it a negative priority, which appends it after the built-in stages:

```yaml
# config/services.yaml
services:
    _defaults:
        autowire: true
        autoconfigure: true

    App\Pipeline\Stage\DeduplicationStage: ~
```

Without autoconfiguration, or to set the priority in configuration instead of on the class, tag the service yourself:

```yaml
services:
    App\Pipeline\Stage\DeduplicationStage:
        tags:
            - { name: symfony_security_auditor.pipeline_stage, priority: -100 }
```

## 3. Custom Report Output

`AuditReport` is produced by `AuditReport::fromContext(AuditContext $context)` at the end of the pipeline. It contains only reviewer-validated vulnerabilities.

Available read methods:

```php
$report->auditId(): string
$report->projectPath(): string
$report->startedAt(): \DateTimeImmutable
$report->completedAt(): \DateTimeImmutable
$report->durationSeconds(): float
$report->filesScanned(): int
$report->cost(): AuditCost                           // tokens + estimated USD
$report->coverage(): array<string, mixed>            // per-file coverage metadata
$report->vulnerabilities(): list<Vulnerability>      // validated only
$report->totalVulnerabilities(): int
$report->vulnerabilitiesBySeverity(VulnerabilitySeverity $s): list<Vulnerability>
$report->vulnerabilitiesByType(VulnerabilityType $t): list<Vulnerability>
$report->riskScore(): int                            // sum of severity scores
$report->riskLevel(): string                         // SAFE|LOW|MEDIUM|HIGH|CRITICAL
$report->toArray(): array<string, mixed>             // fully serializable; includes 'cost' key
```

`Vulnerability::toArray()` keys: `id`, `type`, `category`, `owasp`, `severity`, `severity_score`, `title`, `description`, `file`, `line_start`, `line_end`, `vulnerable_code`, `attack_vector`, `proof`, `remediation`, `confidence`, `reviewer_validated`, `detected_at`, `synthesized_poc`.

### Built-in formats

Every format is its own class implementing `ReportRendererInterface` (`format(): string` + `render(AuditReport): string`). One class per format keeps each renderer small and independently testable. The bundle ships nine:

- `ConsoleReportRenderer` (`console`): human-readable terminal output (templates in `Report/Template/*.txt`).
- `ExecutiveSummaryReportRenderer` (`executive`): stakeholder-facing view: risk level and severity/type/hotspot distributions, without the per-finding technical detail the `console` format carries.
- `JsonReportRenderer` (`json`): pretty-printed `AuditReport::toArray()`.
- `SarifReportRenderer` (`sarif`): SARIF 2.1.0, consumable by GitHub Code Scanning and GitLab Security Dashboard. The only renderer implementing `BaselineSuppressingReportRendererInterface`: a baselined finding is kept in `results` with a `suppressions` entry instead of being dropped (see [Configuration](configuration.md) → `audit.baseline`).
- `HtmlReportRenderer` (`html`): self-contained HTML page (templates in `Report/Template/*.html`).
- `MarkdownReportRenderer` (`markdown`): Markdown suitable for PR comments and wikis.
- `JunitReportRenderer` (`junit`): JUnit XML, one failed test case per finding, for CI test-report panels (e.g. GitLab merge-request widgets on every tier).
- `GithubAnnotationsReportRenderer` (`github`): one GitHub Actions `::error`/`::warning`/`::notice` workflow-command annotation per finding, for inline findings on a pull request's Files Changed view.
- `GithubCommentReportRenderer` (`github-comment`): the grade, normalized score and most severe findings (capped at 10 rows) as a pull-request comment body, with a hidden marker so a workflow can find and update its own previous comment instead of piling up new ones.

Each renderer is tagged `symfony_security_auditor.report_renderer` (via the `ReportRendererInterface` `instanceof` autoconfiguration in `config/services.php`). `Command\ReportWriter` receives the tagged iterator, indexes the renderers by their `format()` key and dispatches the selected `--format` to the matching one, throwing `UnsupportedOutputFormatException` if no renderer advertises that key. When the resolved renderer additionally implements `BaselineSuppressingReportRendererInterface`, `ReportWriter` calls `renderWithSuppressions(AuditReport, list<string> $baselinedFingerprints)` instead of `render()`, so that format can mark specific findings as suppressed rather than relying on the caller to drop them beforehand.

Trigger them via `audit:run --format=console|executive|json|sarif|html|markdown|junit|github|github-comment` (see [`ci.md`](ci.md) for SARIF upload and GitHub annotation workflows).

### Adding a new format

1. Add a case to `Command\OutputFormat` with the wire value.
2. Add a `<Name>ReportRenderer` class implementing `ReportRendererInterface`, returning that same wire value from `format()` and building the output in `render()` (see any bundled renderer for the shape).
3. Register the service in `config/services.php`: autoconfiguration tags it and `ReportWriter` picks it up automatically; no `match` arm to edit.

`AuditReport` is a plain value object: once the pipeline completes you may also inject it directly into any consumer (custom command, controller, event listener) and serialize it however fits your output target without going through a renderer.

## 4. Other Pluggable Ports

Beyond the seams above, these Domain ports and the two record tool factories can each be implemented and aliased in `config/services.yaml` to override the bundled behaviour (see [`docs/versioning.md`](versioning.md) for the full BC-protected list):

- `StaticPreScannerInterface`: supply your own deterministic risk-marker scan (default: `RegexStaticPreScanner`, or set `audit.static_prescan.enabled: false` for the null scanner). Project-specific markers can also be added without a new class via `scan.custom_risk_patterns`.
- `CodeSlicerInterface`: control how files are trimmed before the LLM (default: `NullCodeSlicer`; enable the bundled `RegexCodeSlicer` with `audit.code_slicing.enabled: true`).
- `GitChangedFilesResolverInterface`: change how `--since` resolves the changed-file set (default: `ProcessGitChangedFilesResolver`, backed by `git diff`).
- `BatchCapableLLMClientInterface`: an opt-in extension of `LLMClientInterface` for clients that resolve several prompts concurrently; the reviewer uses it when `audit.reviewer_max_concurrent > 1`.
- `RecordVulnerabilityToolFactoryInterface`: builds the schema-enforced tool used in `audit.structured_collection` mode (default: `RecordVulnerabilityToolFactory` returning `RecordVulnerabilityTool`). Swap the factory if you want to enrich the tool's schema (extra fields, tighter enums) without forking the agent: every provider that supports tool use will validate calls against the schema you publish. _Since 1.22_ a tool you publish should implement `Tool\RecordingToolInterface`, the marker `RecordVulnerabilityTool` carries: a conversation whose last allowed tool round calls a recording tool has concluded, where a last round that only reads reads as a model that never stopped exploring. A recording tool answers a call it took in with `RecordingToolInterface::RECORDED` and a call it refuses with any other text (`Error: …`), which the model reads and may retry from: a last round of refused calls has not concluded. A chunk whose model never made a refused call again in full (the same file and either the same title or the same type and line, a field one call leaves out never counting as agreeing with the other) is recorded as errored and left out of the cache, since the finding it carried is lost. A tool that does not implement the marker still runs on the last round as the turn's recording tool, as in 1.21.0, but its refusals go untracked and only a `RECORDED` answer concludes a last round.
- `RecordReviewToolFactoryInterface`: the same seam for the reviewer, building the `record_review` tool used in `audit.reviewer_structured_collection` mode (default: `RecordReviewToolFactory` returning `RecordReviewTool`). A custom tool of either factory records a payload with the `add()` method of the collector `create()` receives, the only collector method [under the BC promise](versioning.md#record-tool-factories-extension-points).
- `SecretScrubberInterface`: `scrub(string $content): string`, applied to every file before its content reaches the LLM (default: `RegexSecretScrubber`; `NullSecretScrubber` when `scan.secret_scrubbing.enabled: false`). Only the bundled scrubber also reads the file's path, to redact every string literal of a Symfony secrets-vault key file (`*.decrypt.private.php`); a custom implementation sees the content alone. Implement it for redaction the bundled patterns cannot express, e.g. calling out to a dedicated secret-detection engine. Extra PCRE patterns alone do not need a class: use `scan.secret_scrubbing.additional_patterns`.
- `AdvisoryDatabaseInterface`: `lookup(string $packageName, string $installedVersion): array` backing the attacker's `lookup_advisory` tool (default: `ComposerAuditAdvisoryDatabase` running `composer audit`; `InMemoryAdvisoryDatabase` is the offline fallback). Implement it to query an internal vulnerability feed or a commercial advisory service.
- `PricingProviderInterface`: per-model USD prices for cost estimation (default: `ModelsDevPricingProvider` reading the `symfony/models-dev` catalog). Also implement `CacheAwarePricingProviderInterface` if your source knows cache-read/cache-write rates (the cost report then prices cached tokens at their discounted rate) and `ServingPlatformPricingProviderInterface` if it knows which rates belong to the platform serving the audit (a model the provider reports answering a call is then billed as that model only when that platform prices it). Implement for private model deployments or negotiated pricing.
- `RateLimiterInterface`: `acquire()` / `record()` / `pauseUntil()` around every LLM call (default: `NullRateLimiter`, or `TokenBucketRateLimiter` when any `audit.rate_limit.*` key is set). Implement it to coordinate quota out-of-process (Redis, file lock) across parallel CI jobs sharing one API key.
- `TokenEstimatorInterface`: `estimateTokens(string $text, string $model)` used for pre-flight budgeting and rate-limit sizing (default: `ResolvingTokenEstimator`, which picks the per-provider heuristic matching the model id). To tune a single provider instead of the whole port, register a service implementing the Infrastructure-level `ProviderTokenEstimatorInterface`: the bundle registers that interface for autoconfiguration, so an autoconfigured service is tagged `symfony_security_auditor.token_estimator` and joins the resolver's candidate list (without autoconfiguration, add that tag yourself). The resolver asks each candidate in turn and the first whose `supports()` accepts the model wins; an application's own services are registered before the bundle's, so yours is asked before the built-in estimators.
- `SecurityConfigParserInterface`: extracts the route access-control map and firewall rules from raw security configuration content (default: `SymfonyYamlSecurityConfigParser`, a real `symfony/yaml` parse). Implement it when your project encodes access control outside standard YAML, e.g. PHP or XML security config, or a custom DSL. _Since 1.21._ Also implement `ProductionAwareSecurityConfigParserInterface` (`isLoadedInProduction(string $relativePath): bool`) when your parser knows which configuration files the application loads in production: `MappingStage` then reads only those, so a rule in a test override or a file nothing imports never marks a route as covered. A parser without it is handed every configuration file. _Since 1.22._ Also implement `LoadOrderAwareSecurityConfigParserInterface` (`loadRank(string $relativePath): int`) when your parser knows the order in which the application loads those files: the first matching `access_control` rule applies, so `MappingStage` hands you the files by ascending rank, then by path (the default parser ranks `config/packages/prod/` after the rest). A parser without it is handed the files in the order the scan lists them.
- `ControllerAccessControlParserInterface`, `VoterCapabilityParserInterface`, `FormBindingParserInterface`: the deterministic AST extractions (`#[IsGranted]`/`denyAccessUnlessGranted`, voter attributes, form field-to-entity bindings) that feed the `SymfonyMapping` given to the attacker (defaults: the `PhpParser*` implementations in `Infrastructure/Scan/`). Implement one when your project encodes access control in a custom idiom the bundled parser cannot see.
- `ProgressReporterInterface`: `report(string $event, array $context)` for every progress event the pipeline emits (defaults: `ConsoleProgressReporter` on a TTY, `PlainProgressReporter` otherwise, `LoggerProgressReporter` for logs). Implement it to stream audit progress to a dashboard, metrics system, or chat webhook; the stable event names are the cases of the `Audit\Domain\Model\ProgressEvent` enum. _Since 1.22_ the `attacker.chunk.completed` context carries a `reason` (a short sentence) next to `status: errored` when the chunk failed for a reason worth showing. _Since 1.23_ a failed chunk's context also lists the files it left unanalyzed under `files`.
- `ReviewerFeedbackProviderInterface`: `feedback(): ReviewerFeedback` supplying the maintainer-trusted false-positive feedback injected into the reviewer prompt (default: the baseline-backed `ReviewerFeedbackHolder`, composed with `FilesystemTriageMemoryStore` via `CompositeReviewerFeedbackProvider` when `audit.triage_memory: true`). Implement it to source feedback from elsewhere: a shared team knowledge base, a ticketing system's "won't fix" list.
- `TriageMemoryRecorderInterface`: `record(string $type, string $file, string $title, int $line, string $reason)` called whenever the reviewer rejects a finding with a non-empty `reviewer_notes` explanation (default: `NullTriageMemoryRecorder`, or `FilesystemTriageMemoryStore` when `audit.triage_memory: true`). Implement it to persist rejections somewhere other than the local filesystem (a shared cache reachable by every CI runner, for example), so the cross-run memory survives across ephemeral containers.
- `AttackerSkillPromptRendererInterface`: `render(array $presentTypes, bool $emitAll): string` builds the attacker's skill-block text for a set of `ProjectFileType`s (default: `AttackerSkillRegistry`, the same registry the real attack loop renders from). `--dry-run`'s cost estimate sizes each chunk's system prompt from the `AttackerPromptBuilderInterface` it is wired with, which renders the skill blocks through this registry; only an estimate built without a prompt builder calls this renderer itself, once per chunk, to size the skill-prompt overhead, mirroring how `stable_system_prompt` changes what a real run actually sends. `$emitAll` bypasses the `$presentTypes` filter and renders every registered skill: the shape `stable_system_prompt: true` needs, since it holds the system prompt fixed across chunks to keep provider prompt caching effective.

## 5. Schema-Enforced Collection (`audit.structured_collection`)

By default (`audit.structured_collection: true`), the attacker is given a `record_vulnerability` tool with a strict JSON-Schema input and the prompt instructs it to make one tool call per finding. The provider validates each call against the schema before the agent ever sees it, so bare strings, wrapper objects and missing required fields are structurally impossible. A provider that does not enforce the schema gets the same check from the tool (`RequiredArguments`, read from the tool's own `required` list): a call missing a required key is answered with an `Error: …` text to retry from and is never recorded.

Setting `audit.structured_collection: false` falls back to the legacy JSON-array prompt path. The tightened prompt still forbids the common drift shapes (`["dev", "test", {...}]`, `{"vulnerabilities": [...]}`), but enforcement is then prompt-based rather than schema-based. Keep this fallback for models without tool-use support or when you specifically want the JSON path.

Internals:

- `RecordVulnerabilityTool` (Infrastructure) implements the Domain port `ToolInterface`; its `parametersSchema` mirrors the `Vulnerability` shape and enumerates `VulnerabilityType::cases()` / `VulnerabilitySeverity::cases()`, so adding a new case in Domain auto-propagates to the tool.
- `VulnerabilityCollector` (Application) accumulates the validated payloads during the conversation and is drained by `AttackerAgent` after each chunk.
- `RecordVulnerabilityToolFactoryInterface` (Application) is the seam if you want to publish a richer schema; `RecordReviewToolFactoryInterface` is its counterpart for the reviewer's verdicts.

Provider coverage:

| Provider  | Tool input validation                                      |
| --------- | ---------------------------------------------------------- |
| Anthropic | Strict (already used by the agent for investigation tools) |
| OpenAI    | Strict (`strict: true`)                                    |
| Mistral   | Validated                                                  |
| Ollama    | Validated, only on tool-capable models                     |

When the flag is off, the JSON-array path runs with the tightened prompt that forbids object wrappers and env-name array elements. That path remains the safety net for environments without provider-side tool validation.
