# appsoluty/support-actions

Reusable GitHub Actions for the Appsoluty support dashboard. This folder is
meant to be published as its own **public** repository, `appsoluty/support-actions`
(public so that client-owned organizations can call it; it contains no secrets),
tagged `v1`.

## What it does

`dependency-check` detects the stack, finds outdated direct dependencies and
known vulnerabilities, and posts the result to the dashboard.

| Stack | Outdated | Notes |
|---|---|---|
| Gradle (KMP, Android) | `gradle/*.versions.toml` checked against Maven Central, Google Maven and the Gradle Plugin Portal; without a version catalog, gradle-versions-plugin (applied via init script) | pre-releases ignored unless already used |
| Composer (Laravel) | `composer outdated --direct` | |
| npm / pnpm (React Native, Node) | `npm outdated` / `pnpm outdated` | |
| Flutter | `flutter pub outdated` | |
| .NET | `dotnet list package --outdated` | |
| Python | `pip list --outdated`, filtered to declared packages | |
| All | OSV-Scanner for known vulnerabilities | |

iOS-only CocoaPods / Swift Package Manager dependencies are not checked yet
(they need a macOS runner).

Every run lists what to update in the job log and on the run's summary page.

The report is authenticated with the job's GitHub OIDC token (`id-token: write`),
so repositories need no secret. The dashboard only accepts repositories that
are linked to an app.

## Use in a repository

```yaml
# .github/workflows/support-dashboard.yml
name: Support dashboard · dependency check
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
jobs:
  check:
    uses: appsoluty/support-actions/.github/workflows/dependency-check.yml@v1
```

## Releasing a change

Client repositories use `@v1`, so a compatible fix ships by moving the tag:

```bash
node --test dependency-check/check.test.mjs
git commit -am "Describe the change" && git push
git tag -f v1 && git push -f origin v1
```

For a breaking change, tag `v2` instead and update the workflow snippet in the dashboard.

Set `GITHUB_WORKFLOW_REF_PREFIX=appsoluty/support-actions/.github/workflows/dependency-check.yml@`
on the dashboard to accept reports only from this workflow.

## Test locally

```bash
node --test dependency-check/check.test.mjs
DRY_RUN=1 ECOSYSTEMS=npm node dependency-check/check.mjs   # inside a project folder
```
