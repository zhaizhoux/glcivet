# glcivet

Fast, zero-dependency **GitLab CI (`.gitlab-ci.yml`)** security, supply-chain, secret-leak, and pipeline hygiene linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why glcivet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — audits `.gitlab-ci.yml` pipelines offline before pushing.
- **14 high-signal GitLab CI rules (`GL001`–`GL014`)**: Catches `curl | sh` remote script execution, hardcoded secrets & `CI_DEBUG_TRACE: "true"` secret dumps, shell injection via untrusted `$CI_COMMIT_TITLE`/`$CI_MERGE_REQUEST_TITLE` in `eval`/`sh -c`, disabled TLS (`DOCKER_TLS_CERTDIR: ""`, `GIT_SSL_NO_VERIFY`, `curl -k`), unpinned `:latest` images, unpinned mutable `include:` refs (`ref: main`) & remote URLs, sensitive files (`.env`, `*.pem`, `*.key`) or `public: true` in `artifacts:`, unguarded `deploy`/`release` jobs, `allow_failure: true` on security/SAST jobs, missing `artifacts: expire_in:`, missing pipeline `timeout:`, unscoped static `cache: key:`, plaintext `http://` URLs, and deprecated `only:`/`except:` syntax.
- **0–100 Hardening Score & SARIF 2.1.0**: Supports `--fail-on`, inline `# glcivet:ignore` suppressions, and stdin (`-`).
- **One-command demo**: Run `glcivet --demo` with no files needed to inspect all 14 checks.

## Quick Start

```bash
go install github.com/zhaizhoux/glcivet/cmd/glcivet@latest

# Try immediately with built-in insecure .gitlab-ci.yml demo
glcivet --demo

# Audit GitLab CI files in a repository recursively
glcivet .

# Emit SARIF 2.1.0 for code scanning
glcivet --format sarif --fail-on high .gitlab-ci.yml > glcivet.sarif

# Pipe from stdin
cat .gitlab-ci.yml | glcivet -
```

## Sample Output (`glcivet --demo --fail-on none`)

```text
GLCI  demo/.gitlab-ci.yml — hardening score 0/100 [CRITICAL] (17 issue(s))

CRITICAL GL004  demo/.gitlab-ci.yml:4  TLS certificate verification disabled (`DOCKER_TLS_CERTDIR: ""`)
         fix: Set `DOCKER_TLS_CERTDIR: "/certs"`, remove `GIT_SSL_NO_VERIFY`, and avoid `-k`/`--insecure` flags.
CRITICAL GL002  demo/.gitlab-ci.yml:5  `CI_DEBUG_TRACE: "true"` dumps all masked CI/CD variables into build logs
         fix: Store secrets in GitLab CI/CD masked & protected variables and never commit `CI_DEBUG_TRACE: "true"`.
CRITICAL GL002  demo/.gitlab-ci.yml:6  Hardcoded credential assigned to CI variable "DEPLOY_API_TOKEN"
         fix: Store secrets in GitLab CI/CD masked & protected variables and never commit `CI_DEBUG_TRACE: "true"`.
CRITICAL GL001  demo/.gitlab-ci.yml:23  Pipeline script pipes remote download directly into shell
         fix: Download artifacts to disk, verify SHA-256 checksums, or pre-bake pinned tools into your CI container image.
CRITICAL GL003  demo/.gitlab-ci.yml:24  Untrusted GitLab commit/MR variable interpolated into `eval` or `sh -c`
         fix: Pass untrusted GitLab variables as quoted positional parameters or read them via environment inside a script without `eval`.
HIGH     GL005  demo/.gitlab-ci.yml:1  Unpinned container image "alpine:latest" (pin exact tag + `@sha256:` digest)
         fix: Pin container images to explicit versions and immutable `@sha256:...` digests.
HIGH     GL006  demo/.gitlab-ci.yml:10  `include:` pins mutable branch `ref: main` instead of a commit SHA or tag
         fix: Pin `include: project:` with an immutable commit SHA `ref:` (40-hex) or exact signed tag.
HIGH     GL006  demo/.gitlab-ci.yml:12  Remote include "http://downloads.example.com/ci/base.yml" is not pinned to an immutable 40-char commit SHA
         fix: Pin `include: project:` with an immutable commit SHA `ref:` (40-hex) or exact signed tag.
HIGH     GL007  demo/.gitlab-ci.yml:26  Job "build" sets `artifacts: public: true`
         fix: Exclude secrets from `artifacts: paths:` and set `artifacts: access: developer` (never `public: true` for sensitive jobs).
HIGH     GL007  demo/.gitlab-ci.yml:28  Job "build" exports sensitive file in `artifacts:` (`- .env`)
         fix: Exclude secrets from `artifacts: paths:` and set `artifacts: access: developer` (never `public: true` for sensitive jobs).
HIGH     GL009  demo/.gitlab-ci.yml:31  Security job "sast_scan" sets `allow_failure: true`
         fix: Set `allow_failure: false` on mandatory security and secret-detection jobs.
HIGH     GL008  demo/.gitlab-ci.yml:35  Deploy/release job "deploy_production" lacks branch/tag `rules:` or `when: manual` guard
         fix: Gate deploy/release jobs with `rules: - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH` (or `when: manual`).
MEDIUM   GL011  demo/.gitlab-ci.yml:1  Pipeline omits `default: timeout:` or job-level `timeout:`
         fix: Define `default: timeout: 30m` (or per-job `timeout:`) in `.gitlab-ci.yml`.
MEDIUM   GL013  demo/.gitlab-ci.yml:12  Plaintext `http://` external URL used (`- remote: http://downloads.example.com/ci/base.yml`)
         fix: Switch external URLs from `http://` to `https://`.
MEDIUM   GL012  demo/.gitlab-ci.yml:14  `cache:` uses a static or missing key without `$CI_COMMIT_REF_SLUG` or `files:` lockfile scoping
         fix: Scope cache keys with `$CI_COMMIT_REF_SLUG` or `key: files: [go.sum]`.
MEDIUM   GL010  demo/.gitlab-ci.yml:25  Job "build" `artifacts:` omits `expire_in:` retention policy
         fix: Set an explicit `expire_in: 7 days` (or shorter) on every `artifacts:` block.
LOW      GL014  demo/.gitlab-ci.yml:20  Deprecated `only` keyword used instead of `rules:`
         fix: Migrate `only:`/`except:` blocks to explicit `rules:` entries.

Summary: 1 file(s) scanned, 17 issue(s) (critical=5 high=7 medium=4 low=1)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `GL001` | CRITICAL | supply-chain | CWE-829 | CI script pipes remote download directly into shell (`curl \| sh`) |
| `GL002` | CRITICAL | secrets | CWE-798 | Hardcoded credential in `variables:` or `CI_DEBUG_TRACE: "true"` |
| `GL003` | CRITICAL | injection | CWE-78 | Untrusted GitLab variable (`CI_COMMIT_TITLE`, etc.) in `eval` / `sh -c` |
| `GL004` | CRITICAL | tls | CWE-295 | TLS disabled (`DOCKER_TLS_CERTDIR: ""`, `GIT_SSL_NO_VERIFY`, `curl -k`) |
| `GL005` | HIGH | supply-chain | CWE-829 | Unpinned `:latest` or tagless container image |
| `GL006` | HIGH | supply-chain | CWE-829 | Unpinned `include:` (`ref: main` or non-SHA remote URL) |
| `GL007` | HIGH | secrets | CWE-200 | Sensitive files (`.env`, `*.key`) in `artifacts:` or `public: true` |
| `GL008` | HIGH | auth | CWE-284 | Deploy/release job omits branch/tag `rules:` or `when: manual` |
| `GL009` | HIGH | security | — | Security/SAST job sets `allow_failure: true` |
| `GL010` | MEDIUM | reliability | — | `artifacts:` block omits `expire_in:` retention policy |
| `GL011` | MEDIUM | reliability | — | Pipeline omits `default: timeout:` or job-level `timeout:` |
| `GL012` | MEDIUM | security | CWE-345 | Static/unscoped `cache:` key risks cross-branch cache poisoning |
| `GL013` | MEDIUM | tls | CWE-319 | Plaintext `http://` external URL in `include:` or script |
| `GL014` | LOW | hygiene | — | Deprecated `only:` / `except:` syntax used instead of `rules:` |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
