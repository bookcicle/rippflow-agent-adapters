# Manual GitHub Actions

Base da8012f4a21f2b5de695d66ad6df46e1bf9460d3. Only explicit workflow dispatch starts a run. Reusable calls remain part of the invoking workflow. PR events, pushes, merges and schedules do not start validation on this revision. Existing runs are independent. Older branches can still contain legacy triggers.

Select the trusted PR branch in Actions or invoke the following from the repository after setting PR to its number. Only maintainers authorized to dispatch workflows should run this.

    branch=$(gh pr view "$PR" --json headRefName --jq .headRefName)
    sha=$(gh pr view "$PR" --json headRefOid --jq .headRefOid)
    gh workflow run sdk-conformance-ci.yml --ref "$branch"
    gh run list --workflow sdk-conformance-ci.yml --commit "$sha" --event workflow_dispatch

Check the completed run and all required checks against the current revision before squash. Stop on mismatch or a missing run. Review inputs before running release or live operations. Never dispatch those for ordinary CI. The selected validation is the migration check, not a substitute for feature-specific checks.

Local evidence from this branch
- Parsed 7 workflows with PyYAML BaseLoader. All event maps contain only workflow_dispatch or workflow_call. Job identifiers, runner labels, permissions and reusable contracts match the base.
- actionlint 1.7.12 passed on 5 changed workflow files with shellcheck and pyflakes disabled and custom runner label diagnostics excluded. git diff --check passed.
- CLI audit reviewed bookcicle/rippflow-cli .github/workflows and pre-merge-ci.yml. The companion rf-manual-ci-24 branch updates invocation. No CLI command or installation contract changes.
- Documentation audit reviewed bookcicle/rippflow-docs docs/manual-ci.md and benchmarks/manual-ci.json on rf-manual-ci-24. The fleet inventory and operator procedure cover this repository.
- Docs UI audit reviewed bookcicle/ui src/rippflow/index.html. No public impact. These maintainer-only Actions controls do not change product features, pricing or customer instructions.
