# CI Integration

Run the AI security audit on a nightly schedule and ship the SARIF report to GitHub Code Scanning or the GitLab Security Dashboard.

## Table of Contents

- [How This Project Guards Compatibility](#how-this-project-guards-compatibility)
- [Why Scheduled, Not Per-Push](#why-scheduled-not-per-push)
- [Managing LLM Costs](#managing-llm-costs)
- [Report Visibility on Public Repositories](#report-visibility-on-public-repositories)
- [GitHub Actions](#github-actions)
  - [Reusable GitHub Action](#reusable-github-action)
  - [Sticky PR comment with the audit summary](#sticky-pr-comment-with-the-audit-summary)
  - [Live security badge in your README](#live-security-badge-in-your-readme)
- [GitLab CI](#gitlab-ci)
- [Feeding Psalm's Taint Analysis In](#feeding-psalms-taint-analysis-in)
- [Output Formats in CI](#output-formats-in-ci)

> See also: [Configuration](configuration.md) · [FAQ](faq.md) · [Troubleshooting](troubleshooting.md)

## How This Project Guards Compatibility

Upgrading within `1.x` must not change what your pipeline relies on. Besides its unit, integration and end-to-end suites, this repository's own CI compares every pull request with the last release and fails on any difference the maintainer has not accepted and announced in [`CHANGELOG.md`](../CHANGELOG.md):

- **Configuration**: the bundle configuration, path by path, covering kind, default, choices, bounds, the values each setting takes and what it reads them as, `%env()%` placeholders, what a project's `.symfony-security-auditor.yaml` may set and the published container parameters for each `profile`. A key added since the release must be listed in [Versioning](versioning.md).
- **Behaviour**: a few hundred scenarios replayed from the last release, covering every `audit:run` option, the nine formats and their exit codes, an incomplete run, baselines, `audit:diff` and `audit:trend` on that release's reports, the configurations its docs showed, the standalone binary's configuration stack and `init`, its cache directory, `mcp:serve`'s tools and the Domain models' accessors. A key a JSON report gains is not a difference.
- **Public PHP API**: every class, interface, enum and member not tagged `@internal` (see [Versioning](versioning.md#public-api-what-is-covered-by-the-bc-promise)), compared by [roave/backward-compatibility-check](https://github.com/Roave/BackwardCompatibilityCheck) with the last release of the line the change is headed for. A case added to an enum does not fail the job, as [Versioning](versioning.md#domain-models-and-exceptions) allows; a removed one does.

[CONTRIBUTING.md → Compatibility Checks](../CONTRIBUTING.md#compatibility-checks) explains how to run them, accept a difference and record them again from a new release.

## Why Scheduled, Not Per-Push

The auditor runs a multi-agent LLM loop (up to 3 attacker/reviewer iterations). A single audit can take **30 seconds to several minutes** depending on project size and provider latency. Running it on every push or pull request blocks developers and inflates CI costs with no proportional benefit: vulnerabilities are not introduced commit-by-commit.

**Recommended pattern**: nightly scheduled pipeline. Results land in your security dashboard (GitHub Code Scanning, GitLab Security Dashboard) and can trigger alerts on new findings.

## Managing LLM Costs

Each audit run makes multiple LLM API calls: up to **3 iterations × N file chunks × 2 agents** (Attacker + Reviewer). Token usage grows with project size.

### Reduce cost with split-model

Use a powerful model for discovery and a cheap/fast model for validation:

```yaml
# config/packages/symfony_security_auditor.yaml
symfony_security_auditor:
    attacker_model: 'claude-opus-5'   # deep reasoning for vulnerability discovery
    reviewer_model: 'claude-haiku-5-5'  # ~20× cheaper for false-positive filtering
```

Any supported provider works. See [Configuration](configuration.md#split-model-setup) for all options.

### Run less often on large projects

Nightly is a sensible default. For large monorepos or expensive models, weekly is fine: most vulnerability patterns are stable across commits:

```yaml
# GitHub Actions
schedule:
  - cron: '0 2 * * 1'  # weekly on Monday at 02:00 UTC

# GitLab CI → Schedules → set interval to "Every week"
```

### Run locally for free with Ollama

Ollama has no API cost. Useful for one-off audits or validating new rules:

```yaml
symfony_security_auditor:
    model: 'llama3.2'  # or any model pulled via `ollama pull`
```

See [Configuration](configuration.md#supported-platforms) for Ollama setup.

### Set a spend cap

All major providers offer budget alerts or hard caps. Set one before enabling scheduled runs:

- Anthropic: [console.anthropic.com](https://console.anthropic.com) → Billing → Usage limits
- OpenAI: [platform.openai.com](https://platform.openai.com) → Settings → Limits
- Others: check your provider's billing dashboard

## Report Visibility on Public Repositories

> [!WARNING] Security audit reports list vulnerabilities in your application. Storing them where anyone can read them **advertises your attack surface publicly**. Evaluate report storage carefully before enabling CI uploads.

| Storage method | Public repo risk | Notes |
| --- | --- | --- |
| GitHub Actions artifact | **Publicly downloadable** | Anyone with repo URL can fetch it |
| GitLab CI artifact | **Publicly downloadable** | Same: public project = public artifacts |
| GitHub Code Scanning (SARIF) | **Safe** | Security tab requires write access, even on public repos |
| External storage (S3, GCS + IAM) | **Safe** | Access controlled by your cloud IAM policy |
| Notification only (Slack, email) | **Safe** | No persistent file stored |

**The log of the run is public too**, whichever method you pick. On GitHub Actions, an audit that saves its report to a file keeps its findings out of the log, which shows only the progress, the number of findings and the errors. Up to 1.24.2 or on any other CI, the log lists each finding with its type, file and line: add `--quiet` to the audit (`extra-args: --quiet` with the GitHub Action), which also hides the errors. In a Symfony application, the messages your own logger prints are not filtered: with Monolog's console handler, a warning can name a suspected finding and its file, so add `--quiet` there too.

### Option 1: GitHub Code Scanning (recommended for GitHub)

SARIF upload to Code Scanning is restricted to collaborators even on public repositories. The workflow shown below already uses this approach: prefer it over raw artifact uploads.

### Option 2: External private storage

```yaml
      - name: Upload report to private S3 bucket
        run: |
          aws s3 cp report.json s3://your-private-bucket/audits/$(date +%Y-%m-%d).json
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          AWS_DEFAULT_REGION: eu-west-1
```

Replace the `upload-artifact` step with this. Requires an S3 bucket with a bucket policy that blocks public access.

### Option 3: Notification only (no stored report)

Run the audit and send a summary notification (no file persisted, no public exposure):

```yaml
      - name: Run security audit
        run: php bin/console audit:run > audit-output.txt 2>&1 || true

      - name: Notify Slack
        run: |
          curl -s -X POST "${{ secrets.SLACK_WEBHOOK_URL }}" \
            -H 'Content-type: application/json' \
            --data "{\"text\": \"🔍 Nightly security audit complete — check CI logs for findings.\"}"
```

### Option 4: Store artifact in a private repository

Use a scoped Personal Access Token (PAT) with `contents: write` on a private repo to push reports there. Keeps your source repo public while centralising security findings privately.

## GitHub Actions

Add your LLM provider key as a repository secret (`Settings → Secrets → Actions`). Example for Anthropic: `ANTHROPIC_API_KEY`.

See [supported platforms](../README.md#supported-platforms) for other providers.

### Reusable GitHub Action

This repository **is** a GitHub Action (published to the [GitHub Marketplace](https://github.com/marketplace/actions/symfony-security-auditor)), so you can run an audit with `uses:` instead of scripting the steps yourself. It sets up PHP, installs Composer dependencies (or, in `mode: standalone`, downloads the standalone binary instead) and runs the audit with the inputs you pass.

```yaml
# .github/workflows/security-audit.yaml
name: Security Audit

on:
  pull_request: ~

permissions:
  contents: read
  security-events: write # required for the Code Scanning upload

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history so `since` can diff against the base branch

      - name: Symfony Security Audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          since: origin/${{ github.base_ref }}
          baseline: .security-baseline.json
          format: sarif
          output: report.sarif

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: report.sarif
```

Inputs (all optional): `mode` (`bundle`/`standalone`, default `bundle`), `project-path` (default `.`), `format` (`console`/`executive`/`json`/`sarif`/`html`/`markdown`/`junit`/`github`/`github-comment`, default `sarif`), `output` (default `report.sarif`; left empty, the report is printed to the job log, _since 1.22_ whatever `audit.output` says), `baseline`, `generate-baseline`, `since`, `fail-on` (`safe`/`low`/`medium`/`high`/`critical`), `min-score` (a normalized-score floor, 0-100, independent of `fail-on`: either gate failing fails the audit; left empty, the project's `audit.min_score` applies _since 1.22_, none by default), `fail-on-incomplete` (_since 1.21_; `true` makes a run that could not fully analyze every file exit `3`, `false` keeps such a run from failing; left empty (the default _since 1.22_, which was `false` before), the project's `audit.fail_on_incomplete` decides, `false` unless it is set), `comment-pr` (default `false`), `review-suggestions` (_since 1.23_, default `true`; with `comment-pr`, posts the suggested fixes as a review; see [Sticky PR comment](#sticky-pr-comment-with-the-audit-summary)), `update-badge` (default `false`), `badge-path` (default `.github/security-auditor-badge.json`), `extra-args`, `php-version` (default `8.3`), `setup-php` (default `true`), `install-dependencies` (default `true`, ignored in standalone mode) and `working-directory` (default `.`). Set `setup-php: false` / `install-dependencies: false` when your job has already done those steps. Pass your provider key via `env:` (e.g. `ANTHROPIC_API_KEY`).

On a monorepo whose project lives in a sub-folder (`project-path: backend`, or `working-directory: backend`), GitHub resolves the locations of a SARIF upload and of `format: github` annotations from the repository root, while the report's paths are relative to the project, so an alert would point at `src/Controller/UserController.php` instead of `backend/src/Controller/UserController.php`. _Since 1.22_ set `audit.report_path_prefix: backend` in the project's configuration (`config/packages/symfony_security_auditor.yaml`, or `.symfony-security-auditor.yaml` in standalone mode) to put that folder in front of every path in those two formats; it is off by default. The JSON report and the baseline keep project-relative paths.

Keep `output`, `baseline` and `generate-baseline` inside `working-directory`, or give an absolute path outside the checkout such as `${{ runner.temp }}/report.sarif`. A report or baseline write refuses a symlink on any directory between the working directory and the file, as well as on any directory between the audited project's root and the file, but trusts every directory above both: with a sub-directory `working-directory`, a path climbing out of it (`../build/reports/report.sarif`) passes through directories the checked-out repository controls, where a committed symlink could redirect the write.

Outputs: `exit-code`, `report-path`, `badge-path`, `comment-url`, `complete` (_since 1.21_; `true` or `false` when `format` is `json` or `sarif` and the report went to a file) and, only when `format: json`, `findings-count`, `highest-severity` (the report's aggregate `risk_level`, in capitals as the JSON writes it: `SAFE`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`, where `fail-on` takes them in lowercase) and `grade` (its `A`-`F` letter). When `complete` is `false`, those three cover only the files the run analyzed, so read them together with `complete`. All four stay empty when the run wrote no report, even if an earlier one is at `output`. _Since 1.22_, a run whose scan found no file to audit (it exits `1`, having no verdict) sets `highest-severity` to `UNKNOWN`, leaves `grade` empty and sets `complete` to `false`, as SARIF already did, instead of `SAFE`, `A` and `true`; a `--since` run whose diff left nothing changed keeps its grade. A run that could not fully analyze every file yet exited `0` raises a warning annotation naming `fail-on-incomplete` when `format` is `json` or `sarif` and the report went to a file (the cases where `complete` is populated); set `fail-on-incomplete` to fail the job instead. A run that exited `1` or `2` already fails the job. One that analyzed no file and found nothing exits `1` whatever the inputs (_since 1.21_).

```yaml
      - name: Symfony Security Audit
        id: audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          format: json
          output: report.json

      - run: echo "found ${{ steps.audit.outputs.findings-count }} findings (${{ steps.audit.outputs.highest-severity }})"
```

**Standalone mode** (`mode: standalone`) downloads the checksum-verified standalone binary instead of requiring the bundle in your project's `composer.json`. A host PHP and Composer are still installed by this action (`setup-php` stays `true`) since `init` fetches the provider bridge through Composer even for the standalone binary. Non-Anthropic providers currently require running `symfony-security-auditor init` interactively once outside CI to pick a provider; standalone mode in this action always configures the `anthropic`/`claude-opus-5-5` default non-interactively.

`mode` defaults to `bundle`, not `standalone`, so upgrading to a newer action version never silently changes what an existing workflow does: `bundle` is exactly today's behavior with no `mode` input at all. It also avoids opting every new adopter into the Anthropic-only standalone path by default when they may already have a different provider configured via `config/packages/ai.yaml`. Neither install method is otherwise preferred; see the [Standalone tool](../README.md#standalone-tool-binary) and [bundle](../README.md#use-it-as-a-symfony-bundle) sections for the general tradeoffs.

```yaml
      - name: Symfony Security Audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          mode: standalone
          format: sarif
          output: report.sarif
```

#### Authenticate without a stored key

_Since 1.23_, in `mode: standalone` with the `anthropic` provider, the audit can authenticate through [Anthropic workload identity federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) in place of `ANTHROPIC_API_KEY`, so the repository stores no key. Create a federation rule that trusts the issuer `https://token.actions.githubusercontent.com`, the audience `https://api.anthropic.com` and your workflow's subject (such as `repo:my-org/my-app:ref:refs/heads/main`). Then give the job `id-token: write` and pass the rule through the variables the Anthropic SDK and Claude Code read:

```yaml
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write # lets the audit request its GitHub identity token
    steps:
      - uses: actions/checkout@v7

      - name: Symfony Security Audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_FEDERATION_RULE_ID: ${{ vars.ANTHROPIC_FEDERATION_RULE_ID }}
          ANTHROPIC_ORGANIZATION_ID: ${{ vars.ANTHROPIC_ORGANIZATION_ID }}
          ANTHROPIC_SERVICE_ACCOUNT_ID: ${{ vars.ANTHROPIC_SERVICE_ACCOUNT_ID }} # optional
          ANTHROPIC_WORKSPACE_ID: ${{ vars.ANTHROPIC_WORKSPACE_ID }} # optional
        with:
          mode: standalone
```

The audit asks the runner for a fresh identity token, exchanges it for an access token and sends that token as `Authorization: Bearer`, adding the `oauth-2025-04-20` beta Anthropic requires of such a token to the `anthropic-beta` header of each call. It exchanges a new one a minute before the previous one expires, so a long audit keeps running. When `ANTHROPIC_API_KEY` holds a key, the key wins and federation is not used, as in the Anthropic SDK. A job without `id-token: write` stops before the audit starts and says so; `auth:status` and `doctor` fail there with the same message. An exchange Anthropic refuses stops the run with the reason Anthropic gives.

Accept the current findings as a baseline once (locally), then commit it so future PRs only report new findings:

```bash
php bin/console audit:run --generate-baseline=.security-baseline.json
git add .security-baseline.json
```

Baselined findings are dropped from the report and do **not** affect the exit code, so a green PR check means "no new findings since the baseline".

### Nightly SARIF upload to GitHub Code Scanning

```yaml
# .github/workflows/security-audit.yaml
name: Security Audit

on:
  schedule:
    - cron: '0 2 * * *'  # nightly at 02:00 UTC
  workflow_dispatch: ~    # allow manual trigger

permissions:
  contents: read
  security-events: write  # required for Code Scanning upload

jobs:
  audit:
    name: Symfony Security Audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3' # Or 8.4, 8.5 or 8.6
          coverage: none

      - name: Install dependencies
        run: composer install --no-interaction --prefer-dist --no-progress

      - name: Run security audit
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          php bin/console audit:run --format sarif --output report.sarif

      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: report.sarif
```

### Inline PR annotations (no SARIF upload step)

`--format github` renders each finding as a GitHub Actions workflow-command annotation (`::error`/`::warning`/`::notice`). GitHub parses these directly from the step's log output, so findings show up inline on the pull request's **Files changed** view, next to the vulnerable line, with no SARIF upload step, no `security-events: write` permission and no Code Scanning setup required.

```yaml
# .github/workflows/security-audit.yaml
name: Security Audit

on:
  pull_request: ~

permissions:
  contents: read

jobs:
  audit:
    name: Symfony Security Audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history so `since` can diff against the base branch

      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3' # Or 8.4, 8.5 or 8.6
          coverage: none

      - name: Install dependencies
        run: composer install --no-interaction --prefer-dist --no-progress

      - name: Run security audit
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          php bin/console audit:run --since origin/${{ github.base_ref }} --format github
```

Critical and high-severity findings become `::error`, medium becomes `::warning` and low/info become `::notice`. The annotation level only affects how GitHub displays the finding, not the job's exit code; combine with `--fail-on` to also fail the check run. Don't pass `--output`, but pass `--no-output` when the configuration sets `audit.output` (_since 1.22_): annotations must reach stdout for GitHub to parse them. The reusable action passes `--no-output` itself when its `output` input is empty.

Every other format printed to the job log is defused for the runner: while `GITHUB_ACTIONS` is `true`, a line of audited code or model text that starts with `::` gets a backslash (`:\:`) and so does a legacy `##[` anywhere (`#\#[`), so neither acts as a workflow command. JSON and SARIF keep their meaning byte for byte once decoded (`##[` is written `#\u0023[`), so piping them into `jq` still works. A report saved with `--output` is written unchanged.

### Sticky PR comment with the audit summary

Inline annotations are easy to miss once a PR has more than a couple of review comments. A fresh top-level comment on every push spams the thread. [`marocchino/sticky-pull-request-comment`](https://github.com/marketplace/actions/sticky-pull-request-comment) solves both: it finds its own previous comment (matched by the `header` input) and edits it in place, so the PR always shows exactly one up-to-date audit comment regardless of how many times the workflow reruns. Pair it with `--format markdown` so the comment renders as native GitHub markdown (headings, a findings table) rather than a log dump.

```yaml
# .github/workflows/security-audit.yaml
name: Security Audit

on:
  pull_request: ~

permissions:
  contents: read
  pull-requests: write # required to post/update the sticky comment

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history so `since` can diff against the base branch

      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3' # Or 8.4, 8.5 or 8.6
          coverage: none

      - name: Install dependencies
        run: composer install --no-interaction --prefer-dist --no-progress

      - name: Run security audit
        id: audit
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          php bin/console audit:run --since origin/${{ github.base_ref }} --format markdown --output report.md --fail-on high

      - name: Post sticky PR comment
        uses: marocchino/sticky-pull-request-comment@v3
        if: always() # post the summary even when audit:run exits non-zero on --fail-on
        with:
          header: security-audit
          path: report.md
```

The report file is written before the exit code is computed, so it exists even on a failing run: `if: always()` on the comment step is what lets it post regardless, while the job itself still fails on the `audit:run` step so `--fail-on` still gates the check run. `header: security-audit` scopes this action to its own comment; give a second sticky-comment step in the same workflow (e.g. one posting coverage) a different `header` so the two never overwrite each other.

#### Without a third-party action

_Since 1.19._ The action does the same thing itself with `comment-pr: true`, paired with `format: github-comment`, a [format](configuration.md#github-comment) purpose-built for a comment body: grade and score headline, the run on one line and the ten most severe findings as table rows. It opens with an invisible marker, which is how the step finds its own previous comment and `PATCH`es it instead of appending a new one.

```yaml
permissions:
  contents: read
  pull-requests: write # required to post/update the comment

# …

      - name: Symfony Security Audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }} # required by comment-pr
        with:
          format: github-comment
          output: comment.md
          comment-pr: true
          since: origin/${{ github.base_ref }}
          fail-on: high
```

`GITHUB_TOKEN` has to be passed explicitly: a composite action cannot read the calling workflow's secrets on its own. When it is missing, or the format is not `github-comment`, or no report file was produced, the step emits a `::warning::` naming the reason and leaves the audit's own exit code untouched rather than failing the job over a comment. _Since 1.22_ it also posts only the report this run wrote: not a file the audit did not replace (one the pull request committed, left from an earlier step, or kept because the audit failed before writing) and not one a symbolic link between the working directory and the file leads to, which the audit refuses to write through.

The step runs under `if: always()` internally, so a run that trips `--fail-on` still posts its summary, that being the run reviewers most need to see.

_Since 1.23._ With [`audit.fix_synthesis`](configuration.md#audit-orchestrator-knobs) enabled, `comment-pr` also posts the suggested fixes as one pull-request review, so each one becomes a one-click GitHub suggestion on the lines it replaces (`review-suggestions: false` turns this off). Only a fix GitHub can apply is posted: every line it replaces is a line of the pull request's diff, the head commit still holds exactly the lines it was written for and no earlier run posted it. The summary comment lists every fix either way. A review GitHub refuses is a `::warning::`, never a failed job.

### Live security badge in your README

_Since 1.19._ Set `update-badge: true` and the action writes a [shields.io endpoint](https://shields.io/badges/endpoint-badge) JSON file carrying the report's [grade](configuration.md#normalized-score-and-grade). The action **only writes the file**: committing it stays your workflow's decision, so the action never pushes to your repository on your behalf.

It needs a JSON report to read the grade from (`format: json` plus a non-empty `output`) and it only runs on `push` events, since a badge should track your default branch rather than whichever pull request ran last.

```yaml
      - name: Symfony Security Audit
        uses: vinceamstoutz/symfony-security-auditor@1.24.3
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          format: json
          output: report.json
          update-badge: true

      - name: Commit the badge
        if: always()
        run: |
          git config user.name  'github-actions[bot]'
          git config user.email 'github-actions[bot]@users.noreply.github.com'
          git add .github/security-auditor-badge.json
          git diff --quiet --cached || git commit -m 'chore: update the security badge'
          git push
```

Both steps use `if: always()` on purpose: the audit exits `1` when it trips the `fail-on` (or `--min-score`) gate. That is exactly the run whose grade you want published. The action's own badge step already does this internally.

Then point shields.io at the committed file:

```markdown
![Security audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/<owner>/<repo>/main/.github/security-auditor-badge.json)
```

The grade maps to a badge color: `A` brightgreen, `B` green, `C` yellow, `D` orange, `F` red. _Since 1.21_, a run that could not fully analyze every file (`complete` is `false`) writes a lightgrey `incomplete` badge instead: its grade covers only the files it analyzed, so it cannot stand for the whole project. _Since 1.22_, a run whose scan found no file to audit writes a lightgrey `no verdict` badge rather than a green `A`.

### JSON report as artifact

```yaml
      - name: Run security audit
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          php bin/console audit:run --format json --output report.json

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: security-audit-report
          path: report.json
          retention-days: 30
```

## GitLab CI

Add your LLM provider key as a CI/CD variable (`Settings → CI/CD → Variables`). Example: `ANTHROPIC_API_KEY` (masked, not protected unless you only audit protected branches).

### Scheduled pipeline with Security Dashboard upload

GitLab Ultimate reads a SARIF 2.1.0 report through the `artifacts:reports:sarif` report type (generally available since GitLab 19.2 and from GitLab 18.11 behind the `sarif_ingestion` feature flag) and lists its findings in the pipeline **Security** tab, the **Vulnerability Report** and the **Security Dashboard**. Do not upload the SARIF report as `artifacts:reports:sast`: that type takes GitLab's own SAST report format, not SARIF, so GitLab shows none of the findings.

GitLab ingests the report only when its job succeeds. The audit exits non-zero when a gate trips (exit codes `1`, `2` and `3`, see [Exit codes](configuration.md#exit-codes)). The script below therefore keeps the exit code, prints it and fails the job only when no report was written:

```yaml
# .gitlab-ci.yml (add to existing file or create standalone)

symfony-security-audit:
  image: php:8.3-cli # Or 8.4, 8.5 or 8.6
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_PIPELINE_SOURCE == "web"   # allow manual trigger from UI
  before_script:
    - apt-get update -qq && apt-get install -y -qq unzip git
    - curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer
    - composer install --no-interaction --prefer-dist --no-progress
  script:
    - php bin/console audit:run --format sarif --output security-audit.sarif || audit_exit=$?
    - if [ ! -s security-audit.sarif ]; then echo "The audit wrote no report (exit ${audit_exit:-0})."; exit 1; fi
    - echo "The audit exited ${audit_exit:-0}; its findings are in the pipeline Security tab."
  artifacts:
    when: always
    reports:
      sarif: security-audit.sarif
    paths:
      - security-audit.sarif
    expire_in: 30 days
```

Set the schedule in `CI/CD → Schedules` (e.g., every night at 02:00).

### JUnit test report (free tier)

The `sarif:` report above needs GitLab Ultimate on a version that reads SARIF. On any tier and version, including free, the JUnit format shows every finding directly in the merge-request test widget instead; keep a SARIF or JSON report as a plain artifact beside it (see [JSON artifact only](#json-artifact-only-no-dashboard)) for the full detail:

```yaml
security_audit_junit:
  stage: test
  image: php:8.4-cli
  script:
    - php bin/console audit:run --format junit --output junit-security.xml
  artifacts:
    when: always
    reports:
      junit: junit-security.xml
```

Each finding appears as a failed test case named `<title> (<file>:<line>)`, grouped under its vulnerability type. _Since 1.21_, a run that could not fully analyze every file also adds an errored `Audit completeness` test case whose message is the `Audit incomplete: …` notice and whose body lists the files left unanalyzed, so the widget never shows such a run as an empty, passing suite.

### JSON artifact only (no dashboard)

```yaml
symfony-security-audit:
  image: php:8.3-cli # Or 8.4, 8.5 or 8.6
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_PIPELINE_SOURCE == "web"
  before_script:
    - apt-get update -qq && apt-get install -y -qq unzip git
    - curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer
    - composer install --no-interaction --prefer-dist --no-progress
  script:
    - php bin/console audit:run --format json --output report.json
  artifacts:
    when: always
    paths:
      - report.json
    expire_in: 30 days
```

## Feeding Psalm's Taint Analysis In

(_since 1.23_) Psalm 7 runs its taint analysis in the same run as type checking and writes SARIF when `--report` names a `.sarif` file. Point `scan.import_sarif` at that file and each Psalm result, with its source-to-sink path, becomes a risk marker the attacker confirms or discards in context: Psalm finds the flows (including its `llm_prompt`, `nosql`, `url_path` and `url_component` taints), the auditor judges whether they are reachable and authorized.

```bash
vendor/bin/psalm --report=build/psalm.sarif
```

```yaml
# config/packages/symfony_security_auditor.yaml
symfony_security_auditor:
    scan:
        import_sarif: ['build/psalm.sarif']
```

Run Psalm in the same job, before `audit:run`: the auditor stops on a SARIF file it cannot read or parse. With the standalone binary, set `scan.import_sarif` in your own `config.yaml`; a project's `.symfony-security-auditor.yaml` may not set it.

## Output Formats in CI

```bash
# Console (default — useful for workflow logs)
php bin/console audit:run /path/to/project

# Executive summary — risk level, business impact and distributions, no finding detail
php bin/console audit:run /path/to/project --format executive

# JSON — machine-readable, good for custom dashboards
php bin/console audit:run /path/to/project --format json --output report.json

# SARIF — GitHub Code Scanning / GitLab Security Dashboard
php bin/console audit:run /path/to/project --format sarif --output report.sarif

# HTML — self-contained, HTML-escaped report to share or attach as an artifact
php bin/console audit:run /path/to/project --format html --output report.html
```

_Since 1.23_, without `--format`, while `audit.format` is written or left at `console`, the extension of the `--output` file picks the format (`.html` or `.htm`, `.json`, `.sarif` or `.sarif.json`, `.md`, `.xml` for JUnit). 1.22 wrote the console report to such a file: `--format console` keeps it. Keep `--format` in a pipeline, so the report never depends on a file name.

Every format, its options and sample output live in the [Output Formats Reference](configuration.md#output-formats-reference).
