# Versioning & Backward Compatibility

`symfony-security-auditor` follows [Semantic Versioning 2.0.0](https://semver.org) from `1.0.0` onward.

For its PHP API surface it additionally adheres to the [Symfony Backward Compatibility promise](https://symfony.com/doc/current/contributing/code/bc.html): code tagged `@internal` is exempt and any breaking change to covered API goes through the [deprecation cycle](#deprecation-policy) below. A deprecated element keeps working until at least the next `MAJOR`.

> See also: [Configuration](configuration.md) · [Extending](extending.md) · [Architecture](architecture.md) · [CHANGELOG](../CHANGELOG.md)

## Semantic Versioning

| Version bump | Meaning |
| --- | --- |
| `MAJOR` | Removes or changes the contract of any public API element (see "Public API" below). |
| `MINOR` | Adds public API in a backward-compatible way (new config keys, new ports, new commands). |
| `PATCH` | Bug fixes and internal changes only: no public API additions or removals. |

Every `MAJOR` release ships a migration note in [`CHANGELOG.md`](../CHANGELOG.md) explaining what changed and how to adapt.

## Public API: what is covered by the BC promise

Everything below is part of the public API and **will not break in a `MINOR` or `PATCH` release**.

### Bundle configuration

Every key under `symfony_security_auditor:` documented in [`docs/configuration.md`](configuration.md):

- `model`, `attacker_model`, `reviewer_model`, `max_output_tokens`, `attacker_max_output_tokens`, `reviewer_max_output_tokens`, `provider_json_mode`, `cli_agent` with its `platform`, `cli_binary` and `effort` (_since 1.23_), `notify_new_models` (_since 1.24_)
- `scan.included_paths`, `scan.respect_gitignore`, `scan.include_tracked_ignored` (_since 1.22_), `scan.include_dotfiles` (_since 1.22_), `scan.max_file_size_kb`, `scan.secret_scrubbing.enabled`, `scan.secret_scrubbing.additional_patterns`, `scan.custom_risk_patterns`, `scan.import_sarif`
- `profile`
- `audit.max_iterations`, `audit.min_confidence`, `audit.reviewer_batch_size`, `audit.tools_enabled`, `audit.report_static_findings` (_since 1.23_), `audit.tools_scope` (_since 1.22_), `audit.structured_collection`, `audit.reviewer_structured_collection`, `audit.stable_system_prompt`, `audit.max_tool_iterations`, `audit.reviewer_tools_enabled`, `audit.reviewer_max_tool_iterations`, `audit.reviewer_max_concurrent`, `audit.attacker_max_concurrent`, `audit.static_prescan.enabled`, `audit.static_prescan.lean_mode`, `audit.chunking.strategy`, `audit.code_slicing.enabled`, `audit.code_slicing.min_lines_before_slicing`, `audit.poc_synthesis.enabled`, `audit.poc_synthesis.severity_floor`, `audit.fix_synthesis.enabled`, `audit.fix_synthesis.severity_floor`, `audit.escalation.enabled`, `audit.escalation.cheap_model`, `audit.baseline`, `audit.triage_memory`, `audit.fail_on`, `audit.min_score`, `audit.fail_on_incomplete`, `audit.format`, `audit.output`, `audit.report_path_prefix`, `audit.since_closure`, `audit.excluded_types`, `audit.included_types`, `audit.custom_skills`, `audit.retry.max_attempts`, `audit.retry.initial_delay_ms`, `audit.retry.backoff_multiplier`, `audit.retry.jitter_ratio`, `audit.budget.max_tokens`, `audit.budget.max_cost_usd`, `audit.rate_limit.requests_per_minute`, `audit.rate_limit.input_tokens_per_minute`, `audit.rate_limit.output_tokens_per_minute`
- `cache.enabled`, `cache.dir`, `cache.prompt_caching` (the last is **deprecated since 1.7**, still accepted but ignored; see [Deprecation policy](#deprecation-policy))
- `privacy.offline_only`

Default values for these keys are also part of the contract. Changing a default is a `MAJOR` change.

> **Planned default change.** `audit.fail_on` ships with the default `critical` (only a `CRITICAL` aggregate risk level fails the build), which preserves the historical exit-code behaviour. The default is **planned to become `high`** in the next `MAJOR` release so a HIGH-risk audit fails CI by default. Pin `audit.fail_on: critical` (or `high`) explicitly now to make your intent immune to that change.

### CLI surface

- The command name `audit:run` and its `audit` alias (both the bundle and the standalone CLI accept either).
- The `project-path` argument.
- The `--format` (`-f`) and `--output` (`-o`) options, including the values accepted by `--format` (`console`, `executive`, `json`, `sarif`, `html`, `markdown`, `junit`, `github`, `github-comment`; the last added in 1.19). Since 1.23, without `--format`, an `audit.format` written or left at `console` yields to the extension of the output file, which picks the format (`.html` or `.htm`, `.json`, `.sarif` or `.sarif.json`, `.md`, `.xml`). 1.22 wrote the console report to such a file: `--format console` keeps it.
- The `--baseline` and `--generate-baseline` options (baseline suppression of accepted findings).
- The `--fail-on` option (CI gate threshold; overrides `audit.fail_on`), including its accepted values (`safe`, `low`, `medium`, `high`, `critical`).
- The `--min-score` option (since 1.19): a second, independent CI gate on the normalized 0-100 score. The audit exits `1` when either gate trips.
- The `--fail-on-incomplete` option (since 1.21; exits `3` when some file could not be fully analyzed and no gate tripped) and its negation `--no-fail-on-incomplete` (since 1.22), which switches a configured `audit.fail_on_incomplete` off for one run.
- The `--no-output` option (since 1.22): it prints the report instead of writing it, which switches a configured `audit.output` off for one run; it cannot be combined with `--output`.
- Exit codes (see [CLI Reference → Exit codes](configuration.md#exit-codes)):
  - `0`: audit ran to its end; aggregate risk level is below the `fail_on` threshold (default `critical`, so `SAFE`/`LOW`/`MEDIUM`/`HIGH` by default) and, when `--min-score` is given, the normalized score is at or above it.
  - `1`: aggregate risk level is at or above the `fail_on` threshold (default `critical`), the normalized score is below `--min-score`, no file in scope could be analyzed and nothing was found (since 1.21), or the audit itself failed, including (since 1.23) an audit on a subscription that never started because the CLI is not logged in or would bill an API key in place of the subscription.
  - `2`: the audit budget could not be honored. Either it aborted mid-run because the configured token or cost budget was exceeded (partial report still emitted), or it never started because an unpriced model makes `audit.budget.max_cost_usd` unenforceable and either the user declined the interactive confirmation or the run is non-interactive (no report emitted in that case).
  - `3` (since 1.21): `--fail-on-incomplete` is set, no gate tripped and some file could not be fully analyzed.
- The command name `audit:diff` (see [CLI Reference → `audit:diff`](configuration.md#auditdiff-comparing-two-reports)), its `previous-report` and `current-report` arguments, its `--format` option (`console` or `json`) and its exit codes (`0` on a successful comparison, `1` when a report file is missing or is not valid JSON).
- The command name `audit:trend` (see [CLI Reference → `audit:trend`](configuration.md#audittrend-tracking-findings-across-reports)), its `reports` argument, its `--format` option (`console`, `json` or `html`), its JSON output shape (the `points` array) and its exit codes (`0` on a successful trend, `1` when fewer than two reports are given or a report file is missing or is not valid JSON).
- The command name `audit:baseline` (see [CLI Reference → `audit:baseline`](configuration.md#auditbaseline-maintaining-the-accepted-finding-baseline)), its arguments, options and exit codes.

### Standalone executable & XDG configuration

The standalone tool is a supported install method alongside the bundle. The following surface is BC-protected:

- The published per-platform binary assets and their release-asset names (`symfony-security-auditor-{linux-x86_64,linux-aarch64,macos-x86_64,macos-arm64}` and `symfony-security-auditor-windows-x86_64.exe`), each accompanied by a `.sha256` checksum, plus the `install.sh` (Linux/macOS) and `install.ps1` (Windows) installer contracts and their `SSA_VERSION` / `SSA_INSTALL_DIR` / `SSA_INIT` environment variables.
- The `init` command name and its `--provider`, `--model`, `--reviewer-model` (since 1.23), `--effort` (since 1.23), `--env-var`, `--base-url`, `--endpoint`, `--deployment` (since 1.23), `--no-api-key` and `--force` options (`--effort` accepted by the subscription providers `claudecode` and `codex`; `--deployment` by `azure`; `--base-url` accepted by the platforms `init` can write a block for that declare one: `albert`, `amazeeai`, `generic` and `openresponses`; `--endpoint` by the platforms naming the same field that way: `deepgram`, `elevenlabs`, `minimax`, `ollama`, `together` and `venice`; `--no-api-key` by the platforms whose `api_key` the bundle leaves optional: `bedrock`, `deepgram`, `elevenlabs`, `generic`, `ollama` and `openresponses`). The standalone exposes the **identical** `audit:run` command (and its `audit` alias), arguments, options and exit-code surface listed above.
- The `self-update` command name and its `--check` and `--snapshot` (since 1.22) options (see [CLI Reference → `self-update`](configuration.md#self-update-updating-the-standalone-binary)).
- The `doctor` command name, its `--check-connection` option (since 1.23) and its exit-code contract (`0` when every check passes or only warns, `1` when any check fails; see [CLI Reference → `doctor`](configuration.md#doctor-preflight-environment-check)).
- The `auth:set`, `auth:status` and `auth:remove` command names and their `--env-var` option, which names the variable to store, report on or forget and otherwise defaults to the one the configuration reads. `auth:status` carries an exit-code contract: `0` when a key resolves for that variable or, since 1.23, when the configured platform needs no key (a subscription, a local model), `1` when none does, `2` when no variable is configured and none is named with `--env-var`, or the name given is not a valid environment variable name (see [CLI Reference → Storing the key on this machine](configuration.md#storing-the-key-on-this-machine)).
- The `auth:test` command name (since 1.23) and its exit-code contract: `0` when the configured provider answers one short test request, `1` when it does not (see [CLI Reference → Storing the key on this machine](configuration.md#storing-the-key-on-this-machine)).
- The `SSA_NO_UPDATE_CHECK` environment variable, which disables the interactive "update available" notice (see [CLI Reference → Update notifications](configuration.md#update-notifications)).
- The configuration path contract. On Linux/macOS the XDG Base Directory spec: the config file `$XDG_CONFIG_HOME/symfony-security-auditor/config.yaml` (falling back to `~/.config/…`), the credential store `credentials.json` beside it in that same directory, the cache directory `$XDG_CACHE_HOME/symfony-security-auditor` (→ `~/.cache/…`) and the bridge data directory `$XDG_DATA_HOME/symfony-security-auditor` (→ `~/.local/share/…`). On Windows the native app-data directories: `%APPDATA%` for config and `%LOCALAPPDATA%` for cache and bridges (XDG variables still win when set).
- The standalone `config.yaml` shape: the bundle configuration keys **without** the `symfony_security_auditor:` root wrapper, plus the standalone-only top-level `platform:` block (passed verbatim to `symfony/ai-bundle`), the optional `provider:` selector and the optional `http_timeout:` (since 1.21; the seconds a request may wait for the provider to send anything, default `600`). Removing or renaming these keys is a `MAJOR`.

The bundle remains a fully supported install method; neither method is deprecated by the other.

### GitHub Action

- The composite action defined by `action.yml` at the repository root, its input names (`mode`, `project-path`, `format`, `output`, `baseline`, `generate-baseline`, `since`, `fail-on`, `min-score`, `fail-on-incomplete`, `comment-pr`, `update-badge`, `badge-path`, `extra-args`, `php-version`, `setup-php`, `install-dependencies`, `working-directory`, `review-suggestions` (since 1.23)) and its output names (`exit-code`, `report-path`, `complete`, `findings-count`, `highest-severity`, `grade`, `badge-path`, `comment-url`). New inputs/outputs may be added in a `MINOR`; renaming or removing one is a `MAJOR`. The Marketplace `name` (`Symfony Security Auditor`) is also stable.
- **Version pinning.** Consumers pin the action to an exact release tag (`uses: vinceamstoutz/symfony-security-auditor@1.24.3`), matching the tag format used on Packagist. Bump the pin when upgrading. There is intentionally no floating `v1` tag: the `uses:` ref and the config-schema URL both point at the same release tag, so a given pin always resolves to one immutable release. At release time, `bin/castor release:bump X.Y.Z` rewrites every pinned location in one shot. The `Release Guard` workflow fails the tag push if any pin does not match the tag.

### Domain models

- `SymfonyMapping` stays public and fully working. Four of its accessors are **deprecated since 1.19** in favour of the framework-neutral `ApplicationSecurityMap`, reachable via `SymfonyMapping::toApplicationSecurityMap()`:

  | Deprecated                   | Replacement                             |
  | ---------------------------- | --------------------------------------- |
  | `voterCapabilities()`        | `authorizationRules()`                  |
  | `firewallRules()`            | `perimeterRules()`                      |
  | `controllersWithoutVoters()` | `entrypointsWithoutAuthorizationRule()` |
  | `hasVoterForEntity()`        | `hasAuthorizationRuleForModel()`        |

  Every other `SymfonyMapping` accessor (and `AuditContext::mapping()`) is undeprecated and keeps its signature for all of `1.x`. `AuditContext` gains `securityMap()` returning the neutral model. Removing `SymfonyMapping` is a `MAJOR` step.

### Output schemas

- The **JSON report schema** produced by `--format=json`. Keys present today remain present; new keys may be added in `MINOR` releases. The `cwe` key on each finding (added alongside the pre-existing `owasp` key) is one such additive `MINOR` change: no existing key was removed or renamed. Each entry in `vulnerabilities[]` also carries a `fingerprint` key (since 1.13; the same stable per-finding identity `Vulnerability::fingerprint()` already used by baseline suppression), consumed by `audit:diff` to compare two reports. Each entry additionally carries a `cvss` object (`version`, `vector`, `base_score`): a heuristic CVSS v4.0 base-metric estimate derived from the finding's type and severity (another additive `MINOR` change). The report root also carries `score` (a normalized 0-100 health score, since 1.19) and `grade` (its `A`-`F` letter, since 1.19) beside the unchanged `risk_score` and `risk_level`; both are additive. Since 1.21 it also carries `complete`, `false` whenever some file could not be fully analyzed (a scan or LLM call failed, or the run was aborted; the `coverage` array holds the detail) and for a `--dry-run`, which analyzes no file (additive as well). Since 1.21 it also carries `scope`: `{"since": <git ref>|null, "paths": [<--path scopes>]}`, the `--since` reference and `--path` scopes the run looked at, which `audit:diff`, `audit:trend` and `audit:baseline --prune` read to tell a deleted file from one the run never looked at (additive too). Each `cost.by_model` entry, still keyed by the configured model, also carries `billed_models` since 1.21: the models its calls were billed as, which differ from the configured one when the provider reports another model answering (another additive key). Since 1.22 the root also carries `files_discovered`: how many files the scan found before a `--since` diff narrowed them, `0` for a run whose scan found no file to audit and so has no verdict, which tells it from a `--since` run whose diff left nothing changed although both list `files_scanned: 0` (additive too). Since 1.22 the root also carries `suppressed_fingerprints`: the fingerprints of the findings the run found but the report leaves out because the baseline accepted them or `audit.excluded_types` / `audit.included_types` mutes them, each under the fingerprint a report lists the finding under, one entry per occurrence (an empty list when nothing was left out), which `audit:diff` and `audit:trend` read to keep such a finding unverified rather than fixed. Beside it, the root carries `suppressed_baseline_fingerprints`, in the same order the baseline fingerprint that left each of them out, which differs when the baseline entry holds the finding under the type the attacker reported before the reviewer corrected it or under a type it was reported as before its own existed (the finding's own fingerprint for a muted type), which `audit:baseline --prune` reads to keep the entries of findings the report hides. Both are additive. Since 1.23 `cost` also carries `interrupted_calls`: how many calls were cut before their answer ended, `0` when none was, which makes the reported cost a minimum (additive too).
- The **SARIF 2.1.0 output** produced by `--format=sarif`. The `runs[].tool.driver.name`, `informationUri` and `version` fields are stable. The `version` is sourced dynamically from installed Composer metadata, so it tracks the package version automatically. Each rule's `properties.tags` array additionally carries a `external/cwe/cwe-<n>` tag. Each result's `properties` carries the CVSS estimate as `security-severity` (the numeric score GitHub Code Scanning ranks by) plus a `cvssV4_0Vector`. Since 1.21 each run also carries `invocations[0].executionSuccessful`, `false` for an incomplete audit, with the reason as an `error`-level `toolExecutionNotifications` entry. Since 1.23, with `audit.fix_synthesis` enabled, a result whose suggested fix reads whole as a unified diff also carries it as a `fixes` entry (additive: a result without such a fix has no `fixes` key).

### Domain ports (extension points)

All interfaces under `src/Audit/Domain/Port/` plus the documented Domain pipeline interfaces. Implementing one of these in your own application and overriding the alias in `config/services.yaml` is a supported integration path:

- `LLMClientInterface`
- `BatchCapableLLMClientInterface`: opt-in extension of `LLMClientInterface` for clients that resolve several prompts concurrently. Consumers check `instanceof` and fall back to looping `complete()`, so it never breaks an existing client.
- `AttackerPromptBuilderInterface`, `ReviewerPromptBuilderInterface`
- `ProjectFileScannerInterface`: the bundled `ProjectFileScanner` also implements `ReadSharingProjectFileScannerInterface` and `ProbingProjectFileScannerInterface` (since 1.22), so a run reads and scrubs each file once and tells whether a directory holding no `composer.json` holds a file without reading one; both companions are `@internal` and outside this promise, so a custom scanner keeps working without them.
- `ScopedProjectFileScannerInterface`: opt-in extension of `ProjectFileScannerInterface` for scanners that can be told which paths to scan, so that the `--path` values of a run are scanned in place of the configured scope. Consumers check `instanceof` and otherwise keep the result of `scan()` narrowed to the paths, as before, so it never breaks an existing scanner.
- `SkippedFileReportingProjectFileScannerInterface`: opt-in extension of `ProjectFileScannerInterface` (since 1.22) for scanners that know which files they matched and still left out, because they were over the size limit, could not be read, or read as another file's name, or as more than one text, once their invalid UTF-8 bytes are repaired. `IngestionStage` checks `instanceof` and lists each in the report's `coverage` under the `scan` stage: a file over the size limit or unreadable as `skipped`, which informs and gates nothing (the report stays complete, as it did when such a file was dropped); a file left out for an ambiguous name or content as `errored`, which leaves the report incomplete. A scanner that does not implement it keeps working and reports nothing.
- `AttackerCacheInterface`
- `ReviewerCacheInterface`: host applications may implement this and alias it to back the reviewer-verdict cache with their own store (Redis, a shared filesystem, …).
- `StaticPreScannerInterface`: host applications may implement this and alias it to supply their own deterministic risk-marker scan.
- `CodeSlicerInterface`: implement and alias to control how files are trimmed before reaching the LLM.
- `GitChangedFilesResolverInterface`: implement and alias to change how `--since` resolves the changed-file set.
- `AdvisoryDatabaseInterface`: host applications may implement this and alias it to swap the CVE feed (Snyk, internal database, …). See [`docs/extending.md`](extending.md).
- `SecretScrubberInterface`: the scanner hands every file to `scrub()`. The bundled `RegexSecretScrubber` also implements `PathAwareSecretScrubberInterface` (since 1.22) to read the file's path as well; that companion is `@internal` and outside this promise, so a custom scrubber keeps working through `scrub()` alone.
- `PricingProviderInterface`
- `CacheAwarePricingProviderInterface`: opt-in extension of `PricingProviderInterface` for providers that expose real per-model prompt-cache rates. `CostCalculator` checks `instanceof` and falls back to the base input rate, so it never breaks an existing pricing provider.
- `ServingPlatformPricingProviderInterface`: opt-in extension of `PricingProviderInterface` (since 1.21) for providers that know the platform the audit runs against. `CostCalculator` bills the model a provider reports answering a call as that model only when `hasServingPlatformPrice()` is `true`; without the interface it falls back to `hasModel()`, so it never breaks an existing pricing provider.
- `ProductionAwareSecurityConfigParserInterface`: opt-in extension of `SecurityConfigParserInterface` (since 1.21) for parsers that know which configuration files the application loads in production. `MappingStage` checks `instanceof ProductionAwareSecurityConfigParserInterface` and reads access control and firewalls only from those files; a parser that does not implement it keeps reading every configuration file.
- `LoadOrderAwareSecurityConfigParserInterface`: opt-in extension of `ProductionAwareSecurityConfigParserInterface` (since 1.22) for parsers that know the order in which the application loads those files, since it applies the first matching `access_control` rule. `MappingStage` checks `instanceof LoadOrderAwareSecurityConfigParserInterface` and reads the files by `loadRank()`, then by path; a parser that does not implement it is handed the files in the order the scan lists them.
- `TokenEstimatorInterface`
- `AttackerSkillPromptRendererInterface`: host applications may implement this and alias it to control how the attacker's skill-block text is rendered for a set of file types. See [`docs/extending.md`](extending.md).
- `RateLimiterInterface`: host applications may implement this and alias it to swap the throttling strategy (e.g. cross-process Redis-backed bucket). See [`docs/extending.md`](extending.md).
- Configuration value objects in `Audit\Domain\Configuration\*` (BundleConfiguration and per-layer VOs)
- Domain models: `AuditBudget`, `AuditCost`, `TokenUsageSnapshot`
- Domain exceptions: `LLMProviderException` (signals non-transient platform failure; callers may catch this to detect misconfigured or retired models) and its subclass `LLMRequestTooLargeException` (since 1.21; a prompt the model cannot fit, which a custom `LLMClientInterface` throws to have the chunk split; see [`docs/extending.md`](extending.md#contract))
- `Tool\ToolInterface`, `Tool\RecordingToolInterface` (since 1.22), `Tool\ToolRegistryFactoryInterface`
- `Pipeline\PipelineInterface`, `Pipeline\StageInterface`, `Pipeline\CoverageRecorderInterface`

### Record tool factories (extension points)

Two interfaces under `Audit\Application\Agent\` are extension points too. Each builds the tool the model records its answers through. Override its alias to publish your own schema:

- `RecordVulnerabilityToolFactoryInterface`: the attacker's `record_vulnerability` tool, whose payloads go to `VulnerabilityCollector::add()`.
- `RecordReviewToolFactoryInterface`: the reviewer's `record_review` tool, whose payloads go to `ReviewCollector::add()`.

`add()` is the only method of the two collectors under the promise. Their constructors and every other method are `@internal`: the agents build the collectors and read them back.

### Domain models and exceptions

- Value objects and enums under `src/Audit/Domain/Model/`: `Vulnerability`, `AuditReport`, `AuditContext`, `VulnerabilitySeverity`, `VulnerabilityType`, etc. Their public accessors are stable.
- Enums under `src/Audit/Domain/Model/` may gain cases in a MINOR release, as classes may gain constants; removing or renaming a case is a MAJOR. Code that `match`es on one keeps a `default` arm. The API compatibility job does not fail on such a case.
- Domain exception classes: callers may rely on the exception types thrown by public methods.

### Programmatic entry point

`Audit\Application\UseCase\RunAuditUseCase` is the documented programmatic entry point for driving an audit from PHP. Its single public method `execute()` is BC-protected.

### Bundle class

`VinceAmstoutz\SymfonySecurityAuditor\SymfonySecurityAuditorBundle` is referenced from `config/bundles.php`. Its existence and FQCN are stable.

## Experimental features

A feature marked **experimental** is shipped for early feedback and is **not** covered by the BC promise above: its commands, options, tool names and schemas may change or be removed in any release, including a `MINOR` or `PATCH` one, without a deprecation cycle. The changelog still records every change to it.

- `mcp:serve` (the Model Context Protocol server; see [CLI Reference → `mcp:serve`](configuration.md#mcpserve-model-context-protocol-server)), its `audit` tool and that tool's input schema.

## Internal: what is NOT covered

Anything tagged `@internal` may be refactored, renamed, or removed in any `MINOR` release. This includes:

- All concrete classes under `Audit/Application/Agent/` and `Audit/Application/Pipeline/` (`AttackerAgent`, `ReviewerAgent`, `EscalatingAttackerAgent`, `AuditOrchestrator`, `VulnerabilityFactory`, `PoCSynthesizer`, `AuditPipeline`, `IngestionStage`, `MappingStage`, `AuditStage`, `PoCSynthesisStage`), except the `add()` method of `VulnerabilityCollector` and `ReviewCollector` (see [Record tool factories](#record-tool-factories-extension-points)).
- `Audit\Application\UseCase\EstimateAuditCostUseCase`: the `--dry-run` estimator. `RunAuditUseCase` above is the only BC-protected entry point; this one is a collaborator of `AuditCommand` and its constructor changes whenever the estimate gains a new input.
- All concrete adapters under `Audit/Infrastructure/`: `SymfonyAiLLMClient`, `ProjectFileScanner`, `AttackerPromptBuilder`, `ReviewerPromptBuilder`, `FilesystemAttackerCache`, `NullAttackerCache`, `ComposerAuditAdvisoryDatabase`, `InMemoryAdvisoryDatabase`, `SymfonyProcessComposerAuditRunner`, `ReadFileTool`, `GrepTool`, `ListFilesTool`, `LookupAdvisoryTool`, `SymfonyToolRegistryFactory`, `ReportRenderer`.
- Command-internal collaborators: `AuditCommandInput`, `AuditPresenter`, `ReportWriter`, `AuditExitCodeResolver`.
- Prompt template files under `src/Audit/Infrastructure/Prompt/` and `src/Audit/Infrastructure/Report/Template/`.
- Private constants and methods on any class.

If you find yourself depending on an internal class, please open an issue. We will either promote it to public API or provide a stable replacement.

## Deprecation policy

When a public-API element needs to be removed:

1. It is marked as deprecated in a `MINOR` release. The deprecation appears in [`CHANGELOG.md`](../CHANGELOG.md) under `### Deprecations 💀`, with a clear migration path.
2. The deprecated element keeps working for at least the rest of the current `MAJOR` cycle.
3. Removal happens in the next `MAJOR` release at the earliest, listed under `### Breaking Changes 💥` in the changelog.

Every deprecated public-API element emits a **runtime deprecation** for the rest of the current `MAJOR` cycle, so callers find it in their deprecation log and CI (`failOnDeprecation`) before the removal lands, not as a hard fatal on the day they upgrade. Config keys use the Config component's `setDeprecated()`; PHP methods, classes and arguments use `trigger_deprecation('vinceamstoutz/symfony-security-auditor', '<since>', '<message>')` (from `symfony/deprecation-contracts`). The `@deprecated` PHPDoc tag is added alongside it for static analysis and IDE hints. The only deprecations documented in the changelog _without_ a runtime trigger are those with no runtime call site to attach one to.

> [!WARNING]
>
> The **resolved root package version** must stay below the oldest not-yet-removed deprecation. `staabm/phpstan-todo-by`'s `todoBy.sfDeprecation` rule reads it through `Composer\InstalledVersions` and reports every `trigger_deprecation()` whose since-version it satisfies, so a root version at or above `1.13` fails PHPStan (and every `Tests + Mutation` leg with it, since Infection runs PHPStan as its static-analysis tool).
>
> CI therefore pins `COMPOSER_ROOT_VERSION: 1.0.x-dev` in `.github/workflows/ci.yaml` rather than relying on Composer to guess. The guess depends on the checked-out branch name and on tags being reachable. It holds for neither on a depth-1 detached-HEAD checkout. `extra.branch-alias` alone is not enough, because an alias only applies when its key matches the branch Composer manages to infer. The `Lint` job asserts the resolved version before running PHPStan, so a drift reports itself instead of surfacing as three unexplained deprecation errors.
>
> The pin is deliberately not rewritten by `bin/castor release:bump`: raising it to the release actually in development would reintroduce the failure. It can track reality once the deprecations below it are removed in a `MAJOR`.

### Currently deprecated

- **`cache.prompt_caching`** (since 1.7): it once set `cache_control: ephemeral` on every LLM call, but current `symfony/ai` bridges no longer read that option. Anthropic caching is driven by `cache_retention` on the platform in `ai.yaml` (default `short`) and OpenAI/Gemini cache automatically. The key is still accepted and emits a Symfony deprecation when set; it has no effect. Remove it from your config and, if you want a longer Anthropic cache window, set `cache_retention: long` on the `anthropic` platform in `ai.yaml`. Scheduled for removal in the next `MAJOR`.
- **`Vulnerability::create()`, `SymfonyMapping::create()` and `LLMResponse::create()`** (since 1.13): superseded by the value-object factories `Vulnerability::of()`, `SymfonyMapping::of()` and `LLMResponse::of()` (taking `VulnerabilityClassification`/`CodeLocation`/`VulnerabilityNarrative`, `ProjectFileInventory`/`AccessControlMap` and `TokenUsageSnapshot` respectively). The old methods still work, delegate to the new factories and emit a runtime deprecation when called. Scheduled for removal in the next `MAJOR`.
- **A `scan.custom_risk_patterns` bucket that names no file type** (since 1.22): a bucket is matched against a file's type as written, so `controlers` or `Controller` never matches a file and its patterns never run. Such a bucket is still accepted: `audit:run` prints a notice naming it and the file types; loading the configuration emits a deprecation. Key the patterns by a file type (`controller`, `voter`, `php`, …; see the list under [`scan.*`](configuration.md#scan-file-discovery)). An unknown bucket will be refused in `2.0`.
- **An `audit:run --output` file name without extension while no format is chosen** (since 1.23): without `--format`, while `audit.format` is written or left at `console`, the extension of the output file picks the report format, so a name such as `report` or `csv` names none. It still gets the console report: `audit:run` warns before the audit runs. Give the file an extension (`.html`, `.json`, `.sarif`, `.md`, `.xml`) or choose the format with `--format`. Such a name will be refused in `2.0`.

## Branches & maintenance

`main` holds **exactly the latest release**: nothing lands on it except a release merge. Development happens on version branches, so the default branch a reader lands on always documents a version they can install.

There is one branch per `MAJOR`, plus `main`:

| Branch | Role         | Takes                                             |
| ------ | ------------ | ------------------------------------------------- |
| `main` | released     | Release merges only. Always equals the newest tag |
| `1.x`  | current      | Fixes and features for the next 1.x release       |
| `2.x`  | next `MAJOR` | Breaking work for a `MAJOR` not yet released      |

A `<N>.x` branch lives for the whole life of that `MAJOR`. It carries fixes and features while the `MAJOR` is current. Once the next one ships, it keeps the same name and becomes that line's maintenance branch: bug fixes only, then security fixes only. There are no per-`MINOR` branches: a fix for 1.19 ships as 1.20 from `1.x` rather than being backported.

Base a change on the branch matching its nature: ordinary work goes to the current `<N>.x`, anything breaking goes to the next `MAJOR`'s. Fixes are merged forward (`1.x` into `2.x`), so they are never applied twice and the next `MAJOR` never regresses behind the current line.

At any release, the `<N>.x` branch is merged into `main` and tagged there: open a `chore: release X.Y.Z` pull request from `<N>.x` (promoting the changelog and bumping every version pin with `bin/castor release:prepare X.Y.Z Codename`, which ends with the same `bin/castor release:check X.Y.Z` the Release Guard workflow runs on the tag) against `main`. **Merge it with a regular merge commit: the one exception to ["always squash-merge"](../CLAUDE.md#pull-requests).** `main` is meant to end up with `<N>.x`'s exact commit SHAs, matching every release before this one (e.g. 1.18.0's PR #226); a regular merge is the only method that preserves them. Squash-merging collapses `<N>.x`'s commits into one new SHA absent from `<N>.x`, so the two branches permanently diverge in commit identity and need a cherry-pick-back reconciliation after every release. Rebase-merging is worse: it replays every commit `<N>.x` has accumulated since it last diverged from `main` with a fresh SHA apiece, which (a) causes that same divergence and (b) re-runs CI's `Commit Lint` job (which lints the full commit range on every push to `main`) over that entire replayed history, so one old commit whose scope has since fallen out of `commitlint.config.mjs`'s `scope-enum` turns the release push red for a commit nobody can amend. A regular merge lands `main` exactly on `<N>.x`'s tip (plus one merge commit), so `<N>.x` needs no cherry-pick afterward: it already has every commit, unchanged. Once the release commit lands, the [Auto Release](../.github/workflows/auto-release.yaml) workflow tags it `X.Y.Z`, generates a `What's Changed` summary from the merged pull requests since the previous tag and drafts the GitHub Release, dispatching the binary-build workflow immediately against that draft; that workflow publishes the release once every binary is attached, so nobody has to publish it by hand. Its `push` trigger only fires going forward, so it cannot cover a release commit that already landed on `main` before the workflow existed (or before the workflow's `if:` could match it); for that case, dispatch it manually with the `version` `workflow_dispatch` input. It always tags and diffs against `main`'s history regardless of which ref the dispatch itself runs from. It leaves the release a draft unless its `publish` input is set.

Every push to `1.x` also republishes the `snapshot` pre-release through the [Snapshot](../.github/workflows/snapshot.yaml) workflow, which builds the binaries with the release workflow, versions them `X.Y.Z+N.g<sha>` after the last `1.Y.Z` tag and moves the `snapshot` tag once every asset is attached (see [Snapshots](configuration.md#snapshots)). A snapshot is not a release and carries no compatibility promise of its own: the `self-update --snapshot` option and `SSA_VERSION=snapshot` are covered, what a given snapshot contains is not.

Because `main` is the default branch, a pull request opens against it by default even though almost nothing should land there directly. **Retarget the base** to the development branch: `1.x` for ordinary work, `2.x` for breaking work. The [Pull request target](../.github/workflows/pr-target.yaml) check enforces that the base branch matches the target declared in the pull-request description.

Additions are still marked _Since X.Y_ (see [Documenting Additions](../CONTRIBUTING.md#documenting-additions)) so a reader can tell which release introduced a key or option.

> [!IMPORTANT]
>
> Documentation on `main` describes the latest release, so everything it documents is available in the version you get from Packagist or the installer. Each addition is marked _Since X.Y_ so you can tell when it appeared; if one carries a version later than the one you have installed, upgrade to get it.

## LLM model identifiers

Model identifiers passed to `model:`, `attacker_model:`, or `reviewer_model:` are free-form strings forwarded to `symfony/ai`. Their meaning, behavior, pricing and availability are owned by the LLM provider, not by this bundle. If a provider deprecates a model, this bundle does not consider that a BC break. Pin the identifier you want in your configuration.

## Reporting BC breaks

If you find a change between two `1.x` releases that breaks one of the public API elements listed above, please [open an issue](https://github.com/vinceamstoutz/symfony-security-auditor/issues/new) with a minimal reproduction. It is a bug and will be fixed in a patch release.
