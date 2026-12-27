package analyzer

// Severity represents the impact level of a glcivet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in GitLab CI security, supply-chain, or hygiene rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a .gitlab-ci.yml file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Job      string   `json:"job,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore summarizes the 0-100 hardening score of a GitLab CI pipeline file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"` // 0-100
	Grade    string `json:"grade"` // HARDENED, MODERATE, WEAK, CRITICAL
	Findings int    `json:"findings"`
}

// Rules is the canonical catalog of all 14 glcivet rules.
var Rules = []Rule{
	{
		ID:          "GL001",
		Name:        "curl-pipe-shell",
		Severity:    SeverityCritical,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "CI script pipes remote download directly into shell (`curl | sh` / `wget | bash`)",
		Description: "Executing unverified remote scripts inside CI runners with access to `CI_JOB_TOKEN` and deploy secrets enables instant supply-chain takeover.",
		Fix:         "Download artifacts to disk, verify SHA-256 checksums, or pre-bake pinned tools into your CI container image.",
	},
	{
		ID:          "GL002",
		Name:        "hardcoded-secret-or-debug-trace",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential in `variables:` or `CI_DEBUG_TRACE: \"true\"` leaking secrets in job logs",
		Description: "Literal secrets in `.gitlab-ci.yml` are committed to Git, and `CI_DEBUG_TRACE: \"true\"` dumps every masked CI/CD variable into job logs.",
		Fix:         "Store secrets in GitLab CI/CD masked & protected variables and never commit `CI_DEBUG_TRACE: \"true\"`.",
	},
	{
		ID:          "GL003",
		Name:        "untrusted-ci-var-injection",
		Severity:    SeverityCritical,
		Category:    "injection",
		CWE:         "CWE-78",
		Title:       "Untrusted GitLab variable (`CI_COMMIT_TITLE`, `CI_MERGE_REQUEST_TITLE`, `CI_COMMIT_BRANCH`) passed to `eval` or `sh -c`",
		Description: "Attackers controlling PR/MR titles or branch names can inject shell metacharacters when interpolated into `eval` or `bash -c`.",
		Fix:         "Pass untrusted GitLab variables as quoted positional parameters or read them via environment inside a script without `eval`.",
	},
	{
		ID:          "GL004",
		Name:        "tls-verification-disabled",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "TLS disabled (`DOCKER_TLS_CERTDIR: \"\"`, `GIT_SSL_NO_VERIFY`, `curl -k`, `--no-check-certificate`)",
		Description: "Disabling Docker-in-Docker TLS or Git/HTTP certificate validation exposes CI builds and credentials to MITM interception.",
		Fix:         "Set `DOCKER_TLS_CERTDIR: \"/certs\"`, remove `GIT_SSL_NO_VERIFY`, and avoid `-k`/`--insecure` flags.",
	},
	{
		ID:          "GL005",
		Name:        "unpinned-container-image",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Job or service uses unpinned `:latest` or tagless container image",
		Description: "Mutable `:latest` or untagged CI images allow silent upstream drift and compromised image substitution.",
		Fix:         "Pin container images to explicit versions and immutable `@sha256:...` digests.",
	},
	{
		ID:          "GL006",
		Name:        "unpinned-remote-include",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "`include:` references mutable branch (`main`/`master`/`HEAD`) or unpinned remote URL",
		Description: "Including external CI templates from mutable branches lets upstream compromises execute arbitrary commands in your pipeline.",
		Fix:         "Pin `include: project:` with an immutable commit SHA `ref:` (40-hex) or exact signed tag.",
	},
	{
		ID:          "GL007",
		Name:        "sensitive-artifact-exposure",
		Severity:    SeverityHigh,
		Category:    "secrets",
		CWE:         "CWE-200",
		Title:       "`artifacts:` publishes sensitive files (`.env`, `*.pem`, `*.key`, `id_rsa`) or sets `public: true`",
		Description: "Exporting `.env` or private keys in job artifacts makes credentials downloadable by anyone with pipeline read access.",
		Fix:         "Exclude secrets from `artifacts: paths:` and set `artifacts: access: developer` (never `public: true` for sensitive jobs).",
	},
	{
		ID:          "GL008",
		Name:        "unguarded-deploy-job",
		Severity:    SeverityHigh,
		Category:    "auth",
		CWE:         "CWE-284",
		Title:       "Deploy/release job omits branch protection (`rules:`, `only:`, or `when: manual`)",
		Description: "Without `rules:` restricting execution to protected branches/tags, any merge request or feature branch can trigger deployment.",
		Fix:         "Gate deploy/release jobs with `rules: - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH` (or `when: manual`).",
	},
	{
		ID:          "GL009",
		Name:        "security-job-allow-failure",
		Severity:    SeverityHigh,
		Category:    "security",
		Title:       "Security/audit/SAST job sets `allow_failure: true`",
		Description: "Allowing security scanning jobs to fail silently turns vulnerability gates into ignored warnings.",
		Fix:         "Set `allow_failure: false` on mandatory security and secret-detection jobs.",
	},
	{
		ID:          "GL010",
		Name:        "artifacts-missing-expire-in",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "`artifacts:` block omits `expire_in:` retention policy",
		Description: "Artifacts without `expire_in` persist indefinitely, increasing storage costs and prolonging the exposure window of build outputs.",
		Fix:         "Set an explicit `expire_in: 7 days` (or shorter) on every `artifacts:` block.",
	},
	{
		ID:          "GL011",
		Name:        "missing-pipeline-timeout",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Pipeline omits `default: timeout:` or job-level `timeout:`",
		Description: "Without explicit timeouts, hung builds block shared CI runners for hours.",
		Fix:         "Define `default: timeout: 30m` (or per-job `timeout:`) in `.gitlab-ci.yml`.",
	},
	{
		ID:          "GL012",
		Name:        "unscoped-cache-key",
		Severity:    SeverityMedium,
		Category:    "security",
		CWE:         "CWE-345",
		Title:       "`cache:` uses static/missing key without branch or lockfile scoping",
		Description: "Sharing a static cache key across unprotected feature branches and protected main branches enables cache poisoning.",
		Fix:         "Scope cache keys with `$CI_COMMIT_REF_SLUG` or `key: files: [go.sum]`.",
	},
	{
		ID:          "GL013",
		Name:        "plaintext-http-url",
		Severity:    SeverityMedium,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Plaintext `http://` URL used in `include: remote:` or CI download script",
		Description: "Fetching remote CI templates or dependencies over `http://` allows network tampering.",
		Fix:         "Switch external URLs from `http://` to `https://`.",
	},
	{
		ID:          "GL014",
		Name:        "deprecated-only-except-syntax",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Deprecated `only:` / `except:` keywords used instead of `rules:`",
		Description: "GitLab recommends `rules:` over legacy `only:`/`except:` for clearer merge-request and protected-branch logic.",
		Fix:         "Migrate `only:`/`except:` blocks to explicit `rules:` entries.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
