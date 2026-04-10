# safe-settings OPA Example

Example repository demonstrating how to use [OPA](https://www.openpolicyagent.org/) and [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) to validate [safe-settings](https://github.com/github/safe-settings) YAML configurations and auto-approve conforming PRs via GitHub Actions.

See the full write-up: [Auto-Approving safe-settings PRs with OPA and Rego](https://www.dxrf.com/blog/2026/04/08/auto-approving-safe-settings-prs-with-opa-and-rego/)

## Structure

```
.
├── .github/
│   ├── settings.yml              # Org-wide defaults
│   ├── suborgs/
│   │   └── platform-team.yml     # Team-level overrides
│   ├── repos/
│   │   └── my-service.yml        # Repo-specific overrides
│   └── workflows/
│       └── validate-settings.yml # Validation + auto-approve workflow
└── policy/
    ├── settings.rego             # OPA policies
    └── settings_test.rego        # Policy unit tests
```

## Running Policies Locally

Install [conftest](https://www.conftest.dev/):

```bash
brew install conftest
```

Test a settings file:

```bash
conftest test .github/settings.yml --policy policy/
```

Run policy unit tests:

```bash
conftest verify --policy policy/
```
