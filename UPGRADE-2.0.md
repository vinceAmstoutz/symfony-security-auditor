# Upgrading to 2.0

> [!NOTE]
>
> 2.0 is in development on the [`2.x` branch](https://github.com/vinceAmstoutz/symfony-security-auditor/tree/2.x) and will be the next stable release after 1.25. This guide lists every breaking change known so far and grows until 2.0 ships.

Full detail for each item is in [`CHANGELOG.md`](CHANGELOG.md). The policy these changes follow is in [`docs/versioning.md`](docs/versioning.md).

## Standalone binary

Most users have nothing to change:

1. Run `self-update` once 2.0 is released.
2. If CI gates on the audit, read [`audit.fail_on` now defaults to `high`](#auditfail_on-now-defaults-to-high) and [Exit code `4`](#exit-code-4-the-audit-produced-no-verdict).
3. If your configuration still sets `cache.prompt_caching`, delete it ([details](#cacheprompt_caching-is-removed)).

## Symfony bundle

Raise the constraint to `^2.0` in `composer.json` and run `composer update vinceamstoutz/symfony-security-auditor`. Then check the same three points as the standalone binary. The [PHP API](#php-api) changes matter only if you override a service or implement one of the bundle's interfaces.

## At a glance

| What changed | Do you need to act? |
| --- | --- |
| `audit.fail_on` defaults to `high` | Only if a HIGH-risk audit must keep passing CI |
| `max_output_tokens` defaults to `8192` | No |
| `cache.prompt_caching` removed | Yes, if the key is still in your configuration |
| Exit code `4` when the audit produced no verdict | Only if CI branches on `1` |
| `*::create()` factories removed | Bundle only: if you call them |
| `PricingProviderInterface` widened | Bundle only: if you implement it |
| Eight Domain ports now `@internal` | Bundle only: if you implement one |
| Batch client signatures take value objects | Bundle only: if you implement a batch-capable client |

## Configuration

### `audit.fail_on` now defaults to `high`

A report whose aggregate risk level is HIGH now exits `1` and fails CI. Through 1.x only `CRITICAL` did.

```yaml
symfony_security_auditor:
    audit:
        fail_on: 'critical' # restores the 1.x gate
```

`--fail-on=critical` does the same for a single run. This flip was announced in `docs/versioning.md` throughout 1.x.

### `max_output_tokens` now defaults to `8192`

Only the _unconfigured_ experience changes: a Claude model gets `8192` output tokens per call when the key is unset, where 1.x sent `4096`. To keep the 1.x cap:

```yaml
symfony_security_auditor:
    max_output_tokens: 4096
```

The cap moved because on a current Claude model `max_tokens` bounds thinking and response text together, so `4096` left less room for a full finding than the number suggests. Another model still gets a cap only when you set one.

### `cache.prompt_caching` is removed

The key had no effect since 1.7. It is now rejected rather than ignored, so **leave it in place and your configuration fails to validate**:

```text
Unrecognized option "prompt_caching" under "symfony_security_auditor.cache"
```

Delete it. For a longer Anthropic cache window, set `cache_retention: long` on the `anthropic` platform in `config/packages/ai.yaml`; OpenAI and Gemini cache automatically.

## CLI

### Exit code `4`: the audit produced no verdict

| Code | Meaning                                                              |
| ---- | -------------------------------------------------------------------- |
| `0`  | Completed, below the `fail_on` threshold and at or above `min_score` |
| `1`  | Completed and a gate tripped                                         |
| `2`  | Budget aborted                                                       |
| `3`  | Incomplete under `--fail-on-incomplete`, unchanged                   |
| `4`  | **New**: no verdict was produced                                     |

An abort that happens after findings were already validated still writes the partial report, so a `4` from that path means "output incomplete" rather than "output absent". The other causes write nothing at all, so a step that reads the report on a `4` must tolerate a missing file.

`4` covers an invalid `project-path`, an option value the console rejects, conflicting options, an LLM provider abort and any unhandled exception. All of them returned `1` through 1.x, making a crashed auditor indistinguishable from a working one reporting real vulnerabilities.

**A scan that found no file to audit also moved from `1` to `4`.** Nothing was examined, so no verdict exists to trip a gate. A mistyped `project-path` that does not exist already exits `4`, so a path that exists but matches no file is the same mistake. If your pipeline treats `1` as "block the merge, notify the security team", an empty scan no longer lands in that bucket: it is a tool-health signal now. Both codes remain non-zero, so a build that failed before still fails.

A job that gates on findings still checks `1` and needs no change. A job that wants to alert on tool health should check `4`. The GitHub Action's `exit-code` output surfaces it unchanged.

## PHP API

### Removed: the wide `create()` factories

Deprecated since 1.13. Pass the value objects to `of()` instead:

| Removed | Replacement | Takes |
| --- | --- | --- |
| `Vulnerability::create()` | `Vulnerability::of()` | `VulnerabilityClassification`, `CodeLocation`, `VulnerabilityNarrative` |
| `SymfonyMapping::create()` | `SymfonyMapping::of()` | `ProjectFileInventory`, `AccessControlMap` |
| `LLMResponse::create()` | `LLMResponse::of()` | `TokenUsageSnapshot` |

### Removed: `CacheAwarePricingProviderInterface`

Its two methods moved onto `PricingProviderInterface`, which every implementation must now satisfy:

```php
public function cacheReadPricePerMillionTokens(string $model): float;
public function cacheCreationPricePerMillionTokens(string $model): float;
```

If your pricing source has no cache rates, return `$this->pricePerMillionInputTokens($model)` from both: that reproduces the 1.x behaviour of a non-Claude model. `CostCalculator` no longer carries the Anthropic `0.1x`/`1.25x` heuristic, so a provider that returns the base input rate for Claude models will price cache traffic higher than 1.x did; return the real rates (the bundled `ModelsDevPricingProvider` does) to keep the discount.

### Narrowed: which Domain ports the BC promise covers

`docs/versioning.md` now [enumerates the covered ports](docs/versioning.md#domain-ports-extension-points) instead of covering the whole `src/Audit/Domain/Port/` directory. These eight are now `@internal` and may change in a `MINOR`:

- `AttackerPromptBuilderInterface`, `ReviewerPromptBuilderInterface`
- `AttackerCacheInterface`, `ContextAwareAttackerCacheInterface`, `ReviewerCacheInterface`
- `ReviewerFeedbackSnapshotInterface`
- `BatchCapableLLMClientInterface`, `ToolBatchCapableLLMClientInterface`

Nothing about them stopped working. Implement them if they are useful to you, but pin the bundle's minor version if you do.

### Changed: batch client signatures take value objects

Following from the demotion above:

```php
// 1.x
public function completeBatch(array $requests, int $maxConcurrent): array;
// $requests: list<array{system: string, user: string}>

// 2.0
public function completeBatch(array $requests, int $maxConcurrent): array;
// $requests: list<LLMRequest>
```

`completeBatchWithTools()` likewise takes `list<ToolLLMRequest>`: the same three fields (`system`, `user`, `tools`) as constructor arguments. The `LLMRequest::listFromArrays()` / `ToolLLMRequest::listFromArrays()` adapters are gone.
