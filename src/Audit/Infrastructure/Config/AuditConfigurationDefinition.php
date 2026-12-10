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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config;

use Symfony\Component\Config\Definition\Builder\NodeBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AuditOrchestrator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\ConfigurationNotices;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFileType;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityType;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\ProjectFileScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RetryPolicy;

/**
 * @internal
 */
final readonly class AuditConfigurationDefinition
{
    public const string REFUSES_ENV_PLACEHOLDER = 'refuses_env_placeholder';

    public function defineChildren(NodeBuilder $nodeBuilder): void
    {
        $this->defineModelNodes($nodeBuilder);
        $this->defineScanNode($nodeBuilder);
        $this->defineAuditNode($nodeBuilder);
        $this->defineCacheNode($nodeBuilder);
        $this->definePrivacyNode($nodeBuilder);
    }

    private function defineModelNodes(NodeBuilder $nodeBuilder): void
    {
        $nodeBuilder
                ->append((new OptionalModelNodeDefinition('model', null))
                    ->defaultValue('claude-opus-5-5')
                    ->cannotBeEmpty()
                    ->info('Model name for both Attacker and Reviewer. Must be supported by the configured platform.'))
                ->enumNode('profile')
                    ->values(['fast', 'balanced', 'thorough'])
                    ->defaultValue('balanced')
                    ->attribute(self::REFUSES_ENV_PLACEHOLDER, true)
                    ->info('One-knob preset bundling the cost/speed/depth levers; any explicitly configured key always wins over the profile. `fast`: one attacker iteration, lean pre-scan (marker-bearing files only), code slicing on, up to 4 concurrent attacker and reviewer calls. `balanced` (default): identical to configuring nothing. `thorough`: balanced plus PoC synthesis for high-severity validated findings.')
                ->end()
                ->append($this->modelOverrideNode('attacker_model', 'attacker_model cannot be an empty string; omit the key or set it to null to fall back to "model".')
                    ->info('Override: dedicated model for the Attacker role. Falls back to `model` when null.'))
                ->append($this->modelOverrideNode('reviewer_model', 'reviewer_model cannot be an empty string; omit the key or set it to null to fall back to "model".')
                    ->info('Override: dedicated model for the Reviewer role. Falls back to `model` when null.'))
                ->append((new NullableIntegerNodeDefinition('max_output_tokens'))
                    ->defaultNull()
                    ->min(1)
                    ->info("Maximum output tokens per LLM call for both Attacker and Reviewer. A Claude model gets it, 4096 when unset, as symfony/ai's `max_output_tokens` on a platform whose bridge translates it and as `max_tokens` elsewhere; another model gets it only when it is set and only on a platform whose bridge translates it, since its cap also counts the reasoning tokens. A tool call it cuts off is asked again with twice the cap, once per conversation, which keeps the raised cap; a raised cap the provider refuses ends the call as the answer the cap cut off. Without it, symfony/ai's Anthropic bridge would apply a much smaller default (~1000) that silently truncates findings."))
                ->append((new NullableIntegerNodeDefinition('attacker_max_output_tokens'))
                    ->defaultNull()
                    ->min(1)
                    ->info('Override: dedicated max output tokens for the Attacker role. Falls back to `max_output_tokens` when null. Useful when the attacker needs more headroom for detailed `record_vulnerability` tool-call arguments.'))
                ->append((new NullableIntegerNodeDefinition('reviewer_max_output_tokens'))
                    ->defaultNull()
                    ->min(1)
                    ->info('Override: dedicated max output tokens for the Reviewer role. Falls back to `max_output_tokens` when null.'))
                ->booleanNode('provider_json_mode')
                    ->defaultFalse()
                    ->info('Opt into the provider-native JSON mode by sending `response_format: {type: json_object}` on every LLM call. Sent only to a Claude/Anthropic-dialect model (its name contains `claude`) a gateway serves, never on the `anthropic` and `bedrock` platforms, which have no JSON-object mode for Claude, and currently a no-op for every other model, for the same bridge-compatibility reason as `max_output_tokens`. Default false. The prompt contract ("Return ONLY the JSON array") remains authoritative.')
                ->end()
                ->booleanNode(NewerModelNoticeConfig::KEY)
                    ->defaultTrue()
                    ->info('Name, at most once a week on an interactive `audit:run` whose report a person reads (console, executive, HTML or Markdown), a newer release of the family of `model`, `attacker_model` or `reviewer_model` that the pricing catalog lists on the same platform, each release once. It never changes the configuration. Set to false to stop these notices.')
                ->end()
                ->arrayNode('cli_agent')
                    ->addDefaultsIfNotSet()
                    ->info("Run the audit on a subscription instead of an API key, through a coding agent's CLI installed on the machine (`claude` for `claudecode`, `codex` for `codex`), in place of the `symfony/ai` platform the application configures. The CLI runs with its own tools off and outside the project, and the attacker and the reviewer answer in JSON. Needs `symfony/ai-claude-code-platform` or `symfony/ai-codex-platform`.")
                    ->children()
                        ->enumNode('platform')
                            ->values([null, ...array_keys(CliAgentPlatforms::FACTORIES)])
                            ->defaultNull()
                            ->info('The CLI to run on: `claudecode` (a Claude subscription) or `codex` (a ChatGPT subscription). Null, the default, keeps the `symfony/ai` platform.')
                        ->end()
                        ->append((new TextNodeDefinition('cli_binary'))
                            ->defaultNull()
                            ->info('Path to the CLI when it is not on the `PATH`.'))
                        ->enumNode('effort')
                            ->values([null, ...CliAgentPlatforms::EFFORT_LEVELS])
                            ->defaultNull()
                            ->info('_Since 1.23._ The effort the CLI runs at: `low`, `medium`, `high`, `xhigh` or `max`, passed to Claude Code as `--effort` and to Codex as `model_reasoning_effort`. Null, the default, leaves the CLI at its own default.')
                        ->end()
                    ->end()
                ->end()
        ;
    }

    private function defineScanNode(NodeBuilder $nodeBuilder): void
    {
        $nodeBuilder
                ->arrayNode('scan')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->arrayNode('included_paths')
                            ->info('Project-relative directories and files that define the scan surface — the sole scoping knob. Defaults to the Symfony Flex skeleton (src/, config/, templates/, public/index.php) plus the root dotenv files (.env, .env.local, .env.dev, .env.test, .env.prod, .env.dist). Anything outside this list is silently skipped, including vendor/, node_modules/, var/, tests/, migrations/, build artefacts, IDE folders, and any other top-level tree; so are the dot files, dot directories and version-control directories (.git, .svn, .hg, .bzr, CVS, _darcs) inside a listed directory, unless include_dotfiles asks for the dot ones. Tighten or extend the list to match non-standard layouts; the audit only inspects what is listed here.')
                            ->scalarPrototype()->end()
                            ->defaultValue(ProjectFileScanner::DEFAULT_INCLUDED_PATHS)
                        ->end()
                        ->booleanNode('respect_gitignore')
                            ->defaultTrue()
                            ->info('When true, files ignored by the project .gitignore are excluded from the scan. Default true — matches the host project intent (committed code only) and avoids analyzing generated/cached artefacts. Set false for full-tree scans (rare).')
                        ->end()
                        ->booleanNode('include_tracked_ignored')
                            ->defaultFalse()
                            ->info('Effective only with respect_gitignore: true. When true, a file git tracks (committed with `git add -f`, or before its .gitignore rule existed) is audited although a .gitignore pattern matches it: a .gitignore rule only keeps untracked files out of a repository. Runs `git ls-files` in the project through the Symfony Process component, and falls back to skipping those files, with a warning, when git cannot answer. Default false — every file the .gitignore matches is skipped, tracked or not, and no git process runs.')
                        ->end()
                        ->booleanNode('include_dotfiles')
                            ->defaultFalse()
                            ->info('When true, the directories of included_paths are read with their dot files and dot directories too (src/Controller/.helpers.php, templates/admin/.row.html.twig, src/.legacy/), so code loaded from such a file is audited. Version-control directories (.git, .svn, .hg, .bzr, CVS, _darcs) stay out either way. Default false — a directory walk skips every dot file, dot directory and version-control directory, and records nothing about them.')
                        ->end()
                        ->integerNode('max_file_size_kb')
                            ->defaultValue(ProjectFileScanner::DEFAULT_MAX_FILE_SIZE_KB)
                            ->min(1)
                            ->info('Skip files larger than this size, in kilobytes.')
                        ->end()
                        ->arrayNode('import_sarif')
                            ->info("Paths to SARIF 2.1.0 report files produced by other SAST tools (Psalm, PHPStan, Progpilot, Semgrep, …) whose results are imported as additional deterministic risk markers: each result becomes a `sarif:<tool>:<rule>` marker at its file and line, focusing the attacker on the external tool's concrete leads. Relative paths resolve against the audited project root. Imports apply even when audit.static_prescan.enabled is false; results pointing outside the scan surface are dropped. A missing or malformed file aborts the audit with a clear error. Default: [] (imports nothing).")
                            ->scalarPrototype()->end()
                            ->defaultValue([])
                        ->end()
                        ->arrayNode('custom_risk_patterns')
                            ->info('Project-specific risk markers merged into the deterministic pre-scanner. Keyed by file-type bucket (controller, voter, entity, repository, form, template, config, php, authenticator, messenger_handler, webhook_consumer, event_subscriber, normalizer, scheduler). Each entry is `<label>: { regex: <PCRE>, description: <human text> }`. Surface team idioms the built-in patterns do not know about (e.g. "must call AuditService::log() after every privileged action").')
                            ->useAttributeAsKey('bucket')
                            ->arrayPrototype()
                                ->useAttributeAsKey('label')
                                ->arrayPrototype()
                                    ->children()
                                        ->scalarNode('regex')->isRequired()->cannotBeEmpty()->info('PCRE pattern with delimiters, matched per-line against file content.')->end()
                                        ->scalarNode('description')->isRequired()->cannotBeEmpty()->info('Short human description rendered in the prompt next to the marker.')->end()
                                    ->end()
                                ->end()
                            ->end()
                            ->defaultValue([])
                            ->validate()
                                ->always($this->deprecateUnknownRiskPatternBuckets(...))
                            ->end()
                        ->end()
                        ->arrayNode('secret_scrubbing')
                            ->addDefaultsIfNotSet()
                            ->info('Redact credential-shaped strings from file content before it reaches the LLM. Covers AWS/GitHub/Stripe/Slack/Google API keys, JWTs, PEM private keys, and env-style credential assignments.')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultTrue()
                                    ->info('When true, file content is run through the configured scrubber before chunking. Default true — credentials in committed sample configs or .env.dist files would otherwise be sent verbatim to the LLM provider.')
                                ->end()
                                ->arrayNode('additional_patterns')
                                    ->info('Extra PCRE patterns merged with the defaults. Use to redact project-specific tokens (e.g. internal API keys).')
                                    ->scalarPrototype()->end()
                                    ->defaultValue([])
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
        ;
    }

    private function defineAuditNode(NodeBuilder $nodeBuilder): void
    {
        $nodeBuilder
                ->arrayNode('audit')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->append((new NullableIntegerNodeDefinition('max_iterations'))
                            ->defaultNull()
                            ->min(1)
                            ->info('Maximum number of attacker/reviewer iterations per audit. Defaults to the active profile (balanced/thorough: 3, fast: 1).'))
                        ->floatNode('min_confidence')
                            ->defaultValue(AuditOrchestrator::DEFAULT_MIN_CONFIDENCE)
                            ->min(0.0)
                            ->max(1.0)
                            ->info('Minimum attacker self-reported confidence (0.0–1.0) required to forward a finding to the reviewer.')
                        ->end()
                        ->integerNode('reviewer_batch_size')
                            ->defaultValue(ReviewerAgent::DEFAULT_BATCH_SIZE)
                            ->min(1)
                            ->info('Number of findings reviewed per LLM call. 1 = one finding per call (highest precision, highest latency). Higher values reduce cost and latency at the risk of cross-talk between findings in the prompt.')
                        ->end()
                        ->booleanNode('report_static_findings')
                            ->defaultFalse()
                            ->info("Report every credential the secret scrubber redacted and every static pre-scan match as a finding on its line, announced as soon as the scan ends and validated or rejected by the reviewer like the attacker's findings. Default false, so an existing configuration audits as before; the configuration `init` writes turns it on.")
                        ->end()
                        ->booleanNode('tools_enabled')
                            ->defaultTrue()
                            ->info('Give the attacker access to tools (read_file, grep, list_files, lookup_advisory) for cross-file investigation. Default true — without tools, lookup_advisory is dead weight and the attacker is blind across files. Costs more LLM round-trips per chunk; combine with Anthropic prompt caching (`cache_retention` in `ai.yaml`) to offset the input-token cost.')
                        ->end()
                        ->enumNode('tools_scope')
                            ->values(['audited', 'scanned'])
                            ->defaultValue('audited')
                            ->attribute(self::REFUSES_ENV_PLACEHOLDER, true)
                            ->info('Which files read_file, grep and list_files may open. `audited` (default) limits them to the files the run audits — on a `--since`, `--path` or escalated run the narrowed set, so the source that reaches the provider stays bounded to it. `scanned` lets them open every file the scan found, so a narrowed run can follow a changed file to the unchanged repository, service or voter it depends on, at the price of sending those files to the provider on request. The files analyzed, the prompts and the report scope are the same either way. In the standalone binary a project config may not set it, since it ships with the audited repository.')
                        ->end()
                        ->booleanNode('structured_collection')
                            ->defaultTrue()
                            ->info("When true (default), the attacker emits findings by calling a schema-enforced `record_vulnerability` tool, one call per finding, instead of returning a JSON array. The platform validates each call against the tool's input schema, so malformed shapes (bare strings like \"dev\"/\"test\", wrapper objects like `{\"vulnerabilities\": [...]}` ) become structurally impossible. Works across every provider that supports tool use (Anthropic, OpenAI, Mistral, Ollama with tool-capable models). Set to false to fall back to the tightened JSON-array prompt path.")
                        ->end()
                        ->booleanNode('reviewer_structured_collection')
                            ->defaultTrue()
                            ->info('When true (the default), the reviewer records each verdict by calling a schema-enforced `record_review` tool instead of returning a JSON array, so a malformed verdict never costs a discarded (but fully billed) response. Verdicts are served from and stored to the reviewer-verdict cache exactly like the JSON path. The explicit opt-in `reviewer_tools_enabled: true` takes precedence and keeps the JSON path. `reviewer_max_concurrent` > 1 composes with the structured mode on platforms with an async transport (each finding still records through its own `record_review` tool); on platforms without one it falls back to the JSON path. Set false to force JSON-array output (for models without tool-use support).')
                        ->end()
                        ->booleanNode('stable_system_prompt')
                            ->defaultTrue()
                            ->info("When true (the default), the attacker emits the full expert skill set in its system prompt for every chunk, instead of only the skills matching the chunk's file types. This makes the system-prompt prefix byte-identical across chunks so provider prompt caching reads it on every call after the first — Anthropic (`cache_retention` in `ai.yaml`, default `short`), OpenAI, Gemini, and DeepSeek all cache prompt prefixes; a large input-token saving on multi-chunk audits. Set false (relevance-only skills, smaller prompt) for providers without prompt caching.")
                        ->end()
                        ->integerNode('max_tool_iterations')
                            ->defaultValue(AttackerAgent::DEFAULT_MAX_TOOL_ITERATIONS)
                            ->min(1)
                            ->info('Maximum tool-call rounds per chunk before forcing the attacker to commit to a final answer. Bounds runaway tool use.')
                        ->end()
                        ->booleanNode('reviewer_tools_enabled')
                            ->defaultFalse()
                            ->info('Give the reviewer access to the same tool registry the attacker uses, so it can verify cross-file context (parent-class guards, access_control rules, upstream sanitizers) instead of guessing from the Full File Context alone. Default false — adds round-trips per finding; opt-in for high-precision audits.')
                        ->end()
                        ->append((new NullableIntegerNodeDefinition('attacker_max_concurrent'))
                            ->defaultNull()
                            ->min(1)
                            ->info('Maximum attacker chunk analyses resolved concurrently in the default structured-collection mode (audit.structured_collection: true), when the configured platform exposes an async transport. The attacker phase is usually the longest; setting this to 4-8 (within your provider rate limit) cuts it proportionally. Defaults to the active profile (balanced/thorough: 1 — sequential, fast: 4). With audit.tools_enabled on, the investigation tools ride alongside the per-chunk record_vulnerability registry. Ignored when structured_collection is off.'))
                        ->append((new NullableIntegerNodeDefinition('reviewer_max_concurrent'))
                            ->defaultNull()
                            ->min(1)
                            ->info('Maximum reviewer LLM calls resolved concurrently when reviewing one finding per call (reviewer_batch_size <= 1) with reviewer tools off. The reviewer phase is often half the audit wall-clock; setting this to 4-8 (within your provider rate limit) cuts it proportionally. Defaults to the active profile (balanced/thorough: 1 — sequential, fast: 4). Ignored when reviewer tools are enabled or the configured platform has no async transport.'))
                        ->integerNode('reviewer_max_tool_iterations')
                            ->defaultValue(ReviewerAgent::DEFAULT_MAX_TOOL_ITERATIONS)
                            ->min(1)
                            ->info("Maximum tool-call rounds per finding before forcing the reviewer to commit to a verdict. Lower default than the attacker because the reviewer's job is verification, not exploration.")
                        ->end()
                        ->append((new TextNodeDefinition('baseline'))
                            ->defaultNull()
                            ->info('Default path to a baseline file of accepted-finding fingerprints. Findings whose fingerprint is listed are suppressed from the report and excluded from the exit code, so previously-accepted findings no longer fail CI. Beyond suppression, a listed fingerprint also skips the reviewer entirely during the audit itself, saving the LLM call — except with `--format=sarif`, where every finding still goes through review so it can be rendered as a suppressed SARIF result instead of vanishing from the report. The --baseline CLI option overrides this path; --generate-baseline writes the file. Null (default) disables baselining.'))
                        ->booleanNode('triage_memory')
                            ->defaultFalse()
                            ->info("When true, every finding the reviewer rejects with a non-empty reviewer_notes explanation is persisted to a cross-run memory file (under cache.dir) and surfaced back to the reviewer as feedback on later runs — like a baseline entry's reason, but recorded automatically from the reviewer's own reasoning instead of hand-curated. Merges with any baseline-sourced feedback. Default false — opt-in, since it changes reviewer prompt content and cache-key signatures across runs.")
                        ->end()
                        ->enumNode('fail_on')
                            ->values(['safe', 'low', 'medium', 'high', 'critical'])
                            ->defaultValue('critical')
                            ->attribute(self::REFUSES_ENV_PLACEHOLDER, true)
                            ->info("Minimum aggregate risk level that makes `audit:run` exit 1 (the CI gate). The audit exits 1 when the report's risk level is at or above this threshold, 0 otherwise (a budget abort still exits 2). Default `critical` preserves the historical behaviour (only a CRITICAL risk level fails). Set `high`/`medium`/`low` to fail PRs earlier. `safe` fails on every completed audit. The --fail-on CLI option overrides this per run.")
                        ->end()
                        ->append((new NullableIntegerNodeDefinition('min_score'))
                            ->defaultNull()
                            ->min(0)
                            ->max(100)
                            ->info('Minimum normalized score (0-100) below which `audit:run` exits 1, in addition to the `fail_on` risk gate: the audit fails when either gate trips. Null (default) gates on the risk level alone. The --min-score CLI option overrides this per run.'))
                        ->booleanNode('fail_on_incomplete')
                            ->defaultFalse()
                            ->info('When true, `audit:run` exits 3 if some file could not be fully analyzed (a scan or LLM call failed), so a partial report cannot pass CI; a tripped `fail_on` or `min_score` gate still exits 1. Default false only prints a warning. The --fail-on-incomplete and --no-fail-on-incomplete CLI options override this per run.')
                        ->end()
                        ->enumNode('format')
                            ->values(['console', 'executive', 'json', 'sarif', 'html', 'markdown', 'junit', 'github', 'github-comment'])
                            ->defaultValue('console')
                            ->info('Default report format when --format is not given. The --format CLI option overrides this per run, even when it names the default. Written or left at `console`, it yields to the extension of the output file, which picks the format: `--format console` keeps the console report.')
                        ->end()
                        ->append((new TextNodeDefinition('output'))
                            ->defaultNull()
                            ->info('Default path the report is written to when --output is not given. Null (default) prints the report. The --output CLI option overrides this per run. In the standalone binary a project config may not set it, since it ships with the audited repository.'))
                        ->append((new TextNodeDefinition('report_path_prefix'))
                            ->defaultNull()
                            ->info('Folder, relative to the repository root, the audited project lives in (e.g. `backend` for a project-path of `backend`). Put in front of every file path in the SARIF and `github` annotation reports, which GitHub resolves from the repository root, so an alert on a project in a sub-folder lands on its file. Null (default) leaves paths relative to the project; the other formats and the JSON report are never prefixed.'))
                        ->enumNode('since_closure')
                            ->values(['none', 'direct'])
                            ->defaultNull()
                            ->info("When a `--since` diff-mode run is active, whether to widen the audited file set beyond the raw git diff. `none` audits exactly the changed files, matching every prior release. `direct` additionally pulls in a changed voter's first-degree dependents — the controllers guarded by an `#[IsGranted]` attribute whose name the voter's `supports()` accepts — from the full project mapping, so a voter edit that silently weakens an unrelated controller's access control is still caught. `direct` increases the cost and finding scope of `--since` runs. Defaults to the active profile (balanced/fast: `none`, thorough: `direct`); an explicit value here always wins.")
                        ->end()
                        ->arrayNode('excluded_types')
                            ->info('Vulnerability types dropped from the report and the exit code, even when validated. Mutes a noisy class (e.g. missing_rate_limiting) without enumerating per-finding baseline fingerprints. Each value must be a VulnerabilityType (sql_injection, missing_voter, …). Empty (default) mutes nothing. Wins over included_types.')
                            ->enumPrototype()->values($this->vulnerabilityTypeValues())->end()
                            ->defaultValue([])
                        ->end()
                        ->arrayNode('included_types')
                            ->info('Allowlist of vulnerability types: when non-empty, only findings whose type is listed are reported and counted toward the exit code. Each value must be a VulnerabilityType. Empty (default) includes every type. excluded_types still wins over this list.')
                            ->enumPrototype()->values($this->vulnerabilityTypeValues())->end()
                            ->defaultValue([])
                        ->end()
                        ->arrayNode('custom_skills')
                            ->info('Project-defined attacker skill blocks, merged into the attacker prompt alongside the built-in ones. Keyed by skill name; each entry targets a file-type bucket and supplies free-form instructions (patterns to hunt, patterns NOT to flag) that are injected whenever a file of that type appears in the chunk. Lets standalone-binary users encode company-specific rules ("all queries to LegacyDb must go through SafeQuery") without owning a PHP AttackerSkillInterface. Default: {} (adds nothing).')
                            ->useAttributeAsKey('name')
                            ->arrayPrototype()
                                ->children()
                                    ->enumNode('file_type')->isRequired()->values($this->projectFileTypeValues())->attribute(self::REFUSES_ENV_PLACEHOLDER, true)->info('File-type bucket the skill applies to (controller, voter, entity, repository, form, template, config, php, …).')->end()
                                    ->append((new TextNodeDefinition('instructions'))->isRequired()->cannotBeEmpty()->info('Free-form expert instructions injected into the prompt. State both what to hunt and what NOT to flag.'))
                                    ->integerNode('priority')->defaultValue(500)->info('Emission rank — lower emits earlier (weighted more heavily by the LLM). Built-in skills occupy roughly 10–400; the 500 default emits custom skills after them.')->end()
                                ->end()
                            ->end()
                            ->defaultValue([])
                        ->end()
                        ->arrayNode('static_prescan')
                            ->addDefaultsIfNotSet()
                            ->info('Deterministic zero-token risk-marker scan that runs before the LLM. Flags concrete locations (unserialize, |raw, csrf_protection: false, hardcoded secrets, Doctrine string concatenation, etc.) so the attacker prompt can focus on them. In lean mode, files with zero markers are skipped entirely — biggest token saver on large codebases.')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultTrue()
                                    ->info('When true, every chunk is preceded by a "Pre-Scan Risk Markers" section in the user message. Default true — pure win on detection quality, zero token cost for the scan itself.')
                                ->end()
                                ->booleanNode('lean_mode')
                                    ->defaultNull()
                                    ->info("When true, files with zero markers are dropped before the LLM ever sees them. Slashes token spend on real codebases (often 40-70%) at the cost of missing patterns the regex pre-scanner doesn't know about. Defaults to the active profile (balanced/thorough: false, fast: true).")
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('chunking')
                            ->addDefaultsIfNotSet()
                            ->info('How files are grouped into LLM calls. `feature` (default) packs a controller with its entity/repository/form/voter/templates so the LLM can follow cross-file data flow — the biggest detection-quality win. `type` keeps the legacy behaviour of sorting by attack-surface priority and slicing into fixed-size windows.')
                            ->children()
                                ->enumNode('strategy')
                                    ->values(['feature', 'type'])
                                    ->defaultValue('feature')
                                    ->info('Chunking strategy. `feature` colocates related files (UserController + User entity + UserRepository + …) in one chunk; `type` chunks by file-type priority. Default `feature`.')
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('escalation')
                            ->addDefaultsIfNotSet()
                            ->info('Two-pass attacker. A cheap-model sweep runs on every chunk; the expensive model only re-analyses files the cheap sweep flagged. Cuts attacker token spend ~3-5x on real projects where most files are inert, with detection quality close to running the expensive model on everything. Off by default — opt-in for cost-sensitive audits.')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultFalse()
                                    ->info('When true, AttackerAgentInterface is wired to the EscalatingAttackerAgent wrapper. The cheap first pass uses `cheap_model`, falling back to the reviewer model when unset; a configuration notice warns when the effective cheap model is the attacker model itself (no saving).')
                                ->end()
                                ->append($this->modelOverrideNode('cheap_model', 'cheap_model cannot be an empty string; omit the key or set it to null to fall back to the reviewer model.')
                                    ->info('Provider model id used for the cheap first pass (e.g. claude-haiku-4-5-20251001, gpt-5-mini, mistral-small). Falls back to the reviewer model when null.'))
                            ->end()
                        ->end()
                        ->arrayNode('code_slicing')
                            ->addDefaultsIfNotSet()
                            ->info('Trim large PHP files down to security-relevant slices before they reach the LLM. The slicer keeps imports, attributes, class signatures, properties, and the individual lines that touch security-relevant tokens (Request, Doctrine query builder, unserialize, shell exec, mailer, HttpClient, …), extended across a multi-line signature or heredoc body such a line opens. Retention is per line, not per method: an inert line inside a method that matched is still elided, so a variable assigned on an elided line can appear used but undefined in the slice — send the file unsliced when the taint flow between source and sink matters more than the tokens. All other lines are replaced one-for-one with a `// elided` placeholder so line numbers stay accurate. Typical saving: 50-70% input tokens on controllers / services over 100 lines.')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultNull()
                                    ->info('When true, the configured CodeSlicerInterface runs over every chunked file. Left unset (the default), it follows the active `profile` — true for `fast`, false for `balanced`/`thorough`; an explicit value here always wins. Opt in for cost-sensitive audits; smaller files and unfamiliar idioms keep more signal when sent unsliced.')
                                ->end()
                                ->integerNode('min_lines_before_slicing')
                                    ->defaultValue(80)
                                    ->min(10)
                                    ->info('Skip slicing for files shorter than this. Below ~80 lines the saving is not worth the missing context.')
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('poc_synthesis')
                            ->addDefaultsIfNotSet()
                            ->info('Optional follow-up stage that generates a concrete, copy-pasteable proof-of-concept (curl command, console invocation, payload body) for every validated finding at or above the configured severity floor. Spends extra LLM tokens per finding; off by default. Turn on when shipping reports to engineers who need actionable reproduction steps.')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultNull()
                                    ->info('When true, the PoCSynthesisStage runs after the audit and attaches a `synthesized_poc` field to qualifying findings. Left unset (the default), it follows the active `profile` — true for `thorough`, false for `fast`/`balanced`; an explicit value here always wins.')
                                ->end()
                                ->enumNode('severity_floor')
                                    ->values(['critical', 'high', 'medium', 'low', 'info'])
                                    ->defaultValue('high')
                                    ->info("Minimum severity that triggers PoC synthesis. Default `high` — synthesize for critical+high only; medium and below keep the attacker's original proof string.")
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('fix_synthesis')
                            ->addDefaultsIfNotSet()
                            ->info('Optional follow-up stage that generates a suggested fix — a minimal unified-diff patch against the vulnerable file — for every validated finding at or above the configured severity floor. Spends extra LLM tokens per finding; off by default. Turn on to ship one-click-actionable patches (e.g. rendered as GitHub suggested changes).')
                            ->children()
                                ->booleanNode('enabled')
                                    ->defaultFalse()
                                    ->info('When true, the FixSynthesisStage runs after the audit and attaches a `suggested_fix` unified-diff patch to qualifying findings. Default false — opt in explicitly; unlike PoC synthesis it is not implied by any profile.')
                                ->end()
                                ->enumNode('severity_floor')
                                    ->values(['critical', 'high', 'medium', 'low', 'info'])
                                    ->defaultValue('high')
                                    ->info("Minimum severity that triggers fix synthesis. Default `high` — patch critical+high only; medium and below keep the attacker's prose remediation.")
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('budget')
                            ->addDefaultsIfNotSet()
                            ->info('Hard ceiling on cumulative LLM usage per audit run. Aborts the audit cleanly (exit code 2) with the partial report instead of running away on cost.')
                            ->children()
                                ->append((new NullableIntegerNodeDefinition('max_tokens'))
                                    ->defaultNull()
                                    ->min(1)
                                    ->info('Maximum total tokens (input + output, across attacker + reviewer) before the audit aborts. `null` (default) = unlimited.'))
                                ->append((new NullableFloatNodeDefinition('max_cost_usd'))
                                    ->defaultNull()
                                    ->min(0.01)
                                    ->info('Maximum estimated cost (USD) before the audit aborts. Computed via the configured `PricingProviderInterface`. `null` (default) = unlimited.'))
                            ->end()
                        ->end()
                        ->arrayNode('retry')
                            ->addDefaultsIfNotSet()
                            ->info('Bounded exponential-backoff retry around every LLM call. Transient failures (provider 429/5xx, network blips) are retried with jittered delays; non-transient failures (auth, validation) fail fast.')
                            ->children()
                                ->integerNode('max_attempts')
                                    ->defaultValue(RetryPolicy::DEFAULT_MAX_ATTEMPTS)
                                    ->min(1)
                                    ->info('Total attempts per LLM call, including the first try. `1` disables retries.')
                                ->end()
                                ->integerNode('initial_delay_ms')
                                    ->defaultValue(RetryPolicy::DEFAULT_INITIAL_DELAY_MS)
                                    ->min(0)
                                    ->info('Base delay (milliseconds) before the first retry. Subsequent retries multiply by `backoff_multiplier`.')
                                ->end()
                                ->floatNode('backoff_multiplier')
                                    ->defaultValue(RetryPolicy::DEFAULT_BACKOFF_MULTIPLIER)
                                    ->min(1.0)
                                    ->info('Exponential growth factor between retries. With initial 500ms and multiplier 2.0, retries wait ~500, ~1000, ~2000 ms.')
                                ->end()
                                ->floatNode('jitter_ratio')
                                    ->defaultValue(RetryPolicy::DEFAULT_JITTER_RATIO)
                                    ->min(0.0)
                                    ->max(1.0)
                                    ->info('Jitter applied to each computed delay, as a fraction in `[0.0, 1.0]`. `0.2` means each delay varies within ±20% of the base.')
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('rate_limit')
                            ->addDefaultsIfNotSet()
                            ->info('Proactive token-bucket throttle around every LLM call. Each dimension is independently nullable; when all three are `null` (the default) the bundle wires `NullRateLimiter` and behavior matches the pre-existing retry-only path. Configure the limits enforced by your provider tier (e.g. Anthropic RPM/ITPM/OTPM) to avoid hitting 429 in the first place — exhausted retries will still surface, but the steady-state path stays inside quota.')
                            ->children()
                                ->append((new NullableIntegerNodeDefinition('requests_per_minute'))
                                    ->defaultNull()
                                    ->min(1)
                                    ->info('Maximum LLM requests per minute. `null` (default) disables this dimension.'))
                                ->append((new NullableIntegerNodeDefinition('input_tokens_per_minute'))
                                    ->defaultNull()
                                    ->min(1)
                                    ->info('Maximum input tokens per minute. `null` (default) disables this dimension. A chunk whose estimated input exceeds this cap is split in two and each half sent on its own; a single file whose prompt still exceeds the cap is recorded as errored, unless the file is under a tenth of that prompt: its fixed part, the system prompt and the project mapping, is then what leaves no room, and the run stops.'))
                                ->append((new NullableIntegerNodeDefinition('output_tokens_per_minute'))
                                    ->defaultNull()
                                    ->min(1)
                                    ->info('Maximum output tokens per minute. `null` (default) disables this dimension. Counted post-hoc from `record()` so the next `acquire()` defers until the window resets when the bucket is full.'))
                            ->end()
                        ->end()
                    ->end()
                ->end()
        ;
    }

    private function definePrivacyNode(NodeBuilder $nodeBuilder): void
    {
        $nodeBuilder
                ->arrayNode('privacy')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('offline_only')
                            ->defaultFalse()
                            ->info('Refuse to make any network call the auditor owns. The advisory feed is replaced by an empty in-memory database, so `composer audit` is never run and the `lookup_advisory` tool always answers "no advisories". In standalone mode the configured platform endpoints are also checked before the audit boots: every provider must expose a loopback/private-range endpoint (Ollama, LM Studio, …) or the run aborts. In bundle mode the platform lives in your own `ai.yaml`, which the auditor cannot inspect, so pointing it at a local platform stays your responsibility. Default false.')
                        ->end()
                    ->end()
                ->end()
        ;
    }

    private function defineCacheNode(NodeBuilder $nodeBuilder): void
    {
        $nodeBuilder
                ->arrayNode('cache')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('enabled')
                            ->defaultTrue()
                            ->info('Enable content-hash cache for attacker chunks. Skips the LLM call when an identical chunk has been analyzed before. Default true — huge cost saver on repeated runs (CI, PR scans).')
                        ->end()
                        ->append((new TextNodeDefinition('dir', false))
                            ->defaultValue('%kernel.cache_dir%/symfony_security_auditor/attacker')
                            ->info('Filesystem path for the attacker cache. Created on first write.'))
                        ->booleanNode('prompt_caching')
                            ->defaultTrue()
                            ->setDeprecated(
                                'vinceamstoutz/symfony-security-auditor',
                                '1.7',
                                'The "%node%" option is deprecated and no longer has any effect. Prompt caching is controlled by your Symfony AI platform: set `cache_retention` (none|short|long) on the anthropic platform in `ai.yaml` (default `short` already enables it); OpenAI and Gemini cache automatically.',
                            )
                            ->info('Deprecated and ignored since 1.7. Prompt caching is configured on the Symfony AI platform, not here: set `cache_retention` (none|short|long) on the anthropic platform in `ai.yaml`. OpenAI and Gemini cache automatically.')
                        ->end()
                    ->end()
                ->end()
        ;
    }

    /**
     * A model id that falls back to another model when null: refuses an empty
     * string, takes an `%env()%` placeholder.
     */
    private function modelOverrideNode(string $name, string $emptyStringError): OptionalModelNodeDefinition
    {
        return (new OptionalModelNodeDefinition($name, $emptyStringError))->defaultNull();
    }

    /**
     * @param array<array-key, mixed> $customRiskPatterns
     *
     * @return array<array-key, mixed>
     */
    private function deprecateUnknownRiskPatternBuckets(array $customRiskPatterns): array
    {
        foreach (ConfigurationNotices::ofRiskPatternBuckets($customRiskPatterns) as $notice) {
            trigger_deprecation('vinceamstoutz/symfony-security-auditor', '1.22', $notice);
        }

        return $customRiskPatterns;
    }

    /**
     * @return list<string>
     */
    private function vulnerabilityTypeValues(): array
    {
        return array_map(static fn (VulnerabilityType $vulnerabilityType): string => $vulnerabilityType->value, VulnerabilityType::cases());
    }

    /**
     * @return list<string>
     */
    private function projectFileTypeValues(): array
    {
        return array_map(static fn (ProjectFileType $projectFileType): string => $projectFileType->value, ProjectFileType::cases());
    }
}
