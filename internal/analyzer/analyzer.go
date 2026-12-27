package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings and scores across all scanned GitLab CI files.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsGitLabCIFile reports whether path looks like a GitLab CI YAML file.
func IsGitLabCIFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return base == ".gitlab-ci.yml" || base == ".gitlab-ci.yaml" ||
		strings.HasSuffix(base, ".gitlab-ci.yml") || strings.HasSuffix(base, ".gitlab-ci.yaml")
}

// AnalyzePaths walks files and directories recursively and audits GitLab CI configs.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsGitLabCIFile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
		res.Scores = append(res.Scores, sub.Scores...)
	}
	sortFindings(res.Findings)
	return res, nil
}

var (
	curlPipeShRe  = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b`)
	secretVarKVRe = regexp.MustCompile(`(?i)^\s*([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*)\s*:\s*["']?([^"'\s#]+)["']?`)
	untrustedInRe = regexp.MustCompile(`(?i)\b(eval|bash\s+-c|sh\s+-c)\b.*\$(?:\{)?(CI_COMMIT_TITLE|CI_COMMIT_MESSAGE|CI_MERGE_REQUEST_TITLE|CI_COMMIT_BRANCH|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME)\b`)
	tlsOffRe      = regexp.MustCompile(`(?i)(DOCKER_TLS_CERTDIR\s*:\s*["']\s*["']|GIT_SSL_NO_VERIFY\s*:\s*["']?(true|1)["']?|curl\s+([^#\n]*\s)?(-k\b|--insecure\b)|wget\s+([^#\n]*\s)?--no-check-certificate\b)`)
	httpURLRe     = regexp.MustCompile(`(?i)http://([A-Za-z0-9._:-]+)`)
	sensArtRe     = regexp.MustCompile(`(?i)(\.env\b|\.pem\b|\.key\b|id_rsa|credentials\.json|secrets?\.ya?ml)`)
	sha40Re       = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	ignoreFileRe  = regexp.MustCompile(`(?i)#\s*glcivet:ignore-file\s+([A-Z0-9,*_\s-]+)`)
	ignoreLineRe  = regexp.MustCompile(`(?i)#\s*glcivet:ignore\s+([A-Z0-9,*_\s-]+)`)
)

var reservedTopKeys = map[string]bool{
	"stages": true, "variables": true, "include": true, "default": true,
	"workflow": true, "image": true, "services": true, "before_script": true,
	"after_script": true, "cache": true, "spec": true,
}

type jobBlock struct {
	name      string
	startLine int
	endLine   int
	lines     []string
}

// AnalyzeContent audits a single .gitlab-ci.yml file.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var findings []Finding
	emit := func(ruleID string, line int, job, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Job:      job,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	// Extract top-level blocks
	var blocks []jobBlock
	cur := -1
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if cur >= 0 {
				blocks[cur].endLine = lineNo
				blocks[cur].lines = append(blocks[cur].lines, raw)
			}
			continue
		}
		if countLeadingSpaces(raw) == 0 && strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "-") {
			key := strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[0])
			blocks = append(blocks, jobBlock{
				name:      key,
				startLine: lineNo,
				endLine:   lineNo,
				lines:     []string{raw},
			})
			cur = len(blocks) - 1
			continue
		}
		if cur >= 0 {
			blocks[cur].endLine = lineNo
			blocks[cur].lines = append(blocks[cur].lines, raw)
		}
	}

	hasTimeout := false
	inVariables := false

	// Pass 1: Line-by-line scan across the pipeline
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		low := strings.ToLower(trimmed)
		indent := countLeadingSpaces(raw)
		if indent == 0 {
			inVariables = strings.HasPrefix(low, "variables:")
		} else if strings.HasPrefix(low, "variables:") {
			inVariables = true
		} else if indent == 2 && strings.HasSuffix(low, ":") {
			inVariables = false
		}

		// GL001: curl | sh
		if curlPipeShRe.MatchString(raw) {
			emit("GL001", lineNo, "", "Pipeline script pipes remote download directly into shell")
		}

		// GL002: CI_DEBUG_TRACE or hardcoded secrets in variables
		if strings.Contains(raw, "CI_DEBUG_TRACE") && (strings.Contains(low, "true") || strings.Contains(low, `"1"`)) {
			emit("GL002", lineNo, "", "`CI_DEBUG_TRACE: \"true\"` dumps all masked CI/CD variables into build logs")
		} else if inVariables {
			if m := secretVarKVRe.FindStringSubmatch(raw); m != nil {
				val := m[2]
				if len(val) >= 4 && !strings.HasPrefix(val, "$") && strings.ToLower(val) != "true" && strings.ToLower(val) != "false" {
					emit("GL002", lineNo, "", fmt.Sprintf("Hardcoded credential assigned to CI variable %q", m[1]))
				}
			}
		}

		// GL003: Untrusted GitLab variable in eval / sh -c
		if untrustedInRe.MatchString(raw) {
			emit("GL003", lineNo, "", "Untrusted GitLab commit/MR variable interpolated into `eval` or `sh -c`")
		}

		// GL004: TLS disabled
		if tlsOffRe.MatchString(raw) {
			emit("GL004", lineNo, "", fmt.Sprintf("TLS certificate verification disabled (`%s`)", trimmed))
		}

		// GL005: Unpinned image (image: foo:latest or image: alpine)
		if strings.HasPrefix(low, "image:") {
			val := strings.Trim(strings.TrimSpace(raw[strings.Index(raw, ":")+1:]), `"'`)
			if val != "" && !strings.HasPrefix(val, "$") && isUnpinnedImage(val) {
				emit("GL005", lineNo, "", fmt.Sprintf("Unpinned container image %q (pin exact tag + `@sha256:` digest)", val))
			}
		}
		if strings.HasPrefix(low, "name:") && (strings.Contains(low, ":latest") || strings.Contains(low, "docker:dind")) {
			val := strings.Trim(strings.TrimSpace(raw[strings.Index(raw, ":")+1:]), `"'`)
			if isUnpinnedImage(val) {
				emit("GL005", lineNo, "", fmt.Sprintf("Unpinned image %q (pin exact version/digest)", val))
			}
		}

		// GL011: Track timeout
		if strings.HasPrefix(low, "timeout:") {
			hasTimeout = true
		}

		// GL013: Plaintext http:// external URL
		if hasExternalHTTP(raw) {
			emit("GL013", lineNo, "", fmt.Sprintf("Plaintext `http://` external URL used (`%s`)", trimmed))
		}

		// GL014: Deprecated only:/except:
		if strings.HasPrefix(low, "only:") || strings.HasPrefix(low, "except:") {
			emit("GL014", lineNo, "", fmt.Sprintf("Deprecated `%s` keyword used instead of `rules:`", strings.TrimSuffix(low, ":")))
		}
	}

	// Pass 2: Structural block checks (include, cache, jobs)
	jobCount := 0
	for _, b := range blocks {
		lowName := strings.ToLower(b.name)

		if lowName == "include" {
			checkIncludeBlock(b, emit)
			continue
		}
		if lowName == "cache" {
			checkCacheBlock(b, "", emit)
			continue
		}
		if reservedTopKeys[lowName] || strings.HasPrefix(b.name, ".") {
			continue
		}

		// Regular CI job
		jobCount++
		body := strings.Join(b.lines, "\n")
		lowBody := strings.ToLower(body)

		// GL007 & GL010: artifacts block inside job
		checkArtifactsInJob(b, emit)

		// GL012: cache inside job
		if strings.Contains(lowBody, "\n  cache:") {
			checkCacheBlock(b, b.name, emit)
		}

		// GL008: deploy/release/publish job without rules/only/when:manual
		if strings.Contains(lowName, "deploy") || strings.Contains(lowName, "release") || strings.Contains(lowName, "publish") {
			hasGuard := strings.Contains(lowBody, "rules:") || strings.Contains(lowBody, "only:") || strings.Contains(lowBody, "when: manual")
			if !hasGuard {
				emit("GL008", b.startLine, b.name, fmt.Sprintf("Deploy/release job %q lacks branch/tag `rules:` or `when: manual` guard", b.name))
			}
		}

		// GL009: security/sast/audit/scan job with allow_failure: true
		if strings.Contains(lowName, "sec") || strings.Contains(lowName, "sast") || strings.Contains(lowName, "audit") || strings.Contains(lowName, "scan") || strings.Contains(lowName, "secret") {
			for idx, l := range b.lines {
				lt := strings.ToLower(strings.TrimSpace(l))
				if strings.HasPrefix(lt, "allow_failure:") && strings.Contains(lt, "true") {
					emit("GL009", b.startLine+idx, b.name, fmt.Sprintf("Security job %q sets `allow_failure: true`", b.name))
				}
			}
		}
	}

	if jobCount > 0 && !hasTimeout {
		emit("GL011", 1, "", "Pipeline omits `default: timeout:` or job-level `timeout:`")
	}

	sortFindings(findings)
	score := computeScore(file, findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []FileScore{score},
	}
}

func checkIncludeBlock(b jobBlock, emit func(string, int, string, string)) {
	for idx, raw := range b.lines {
		lineNo := b.startLine + idx
		trimmed := strings.TrimSpace(raw)
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "ref:") {
			val := strings.Trim(strings.TrimSpace(trimmed[len("ref:"):]), `"'`)
			lv := strings.ToLower(val)
			if lv == "main" || lv == "master" || lv == "head" || lv == "develop" || lv == "latest" {
				emit("GL006", lineNo, "include", fmt.Sprintf("`include:` pins mutable branch `ref: %s` instead of a commit SHA or tag", val))
			}
		}
		if strings.HasPrefix(low, "remote:") || strings.HasPrefix(low, "- remote:") {
			val := strings.Trim(strings.TrimSpace(trimmed[strings.Index(trimmed, "remote:")+len("remote:"):]), `"'`)
			hasSHA := false
			for _, seg := range strings.Split(val, "/") {
				if sha40Re.MatchString(seg) {
					hasSHA = true
					break
				}
			}
			if !hasSHA {
				emit("GL006", lineNo, "include", fmt.Sprintf("Remote include %q is not pinned to an immutable 40-char commit SHA", val))
			}
		}
	}
}

func checkArtifactsInJob(b jobBlock, emit func(string, int, string, string)) {
	inArt := false
	artLine := 0
	hasExpire := false
	for idx, raw := range b.lines {
		lineNo := b.startLine + idx
		trimmed := strings.TrimSpace(raw)
		low := strings.ToLower(trimmed)
		indent := countLeadingSpaces(raw)
		if strings.HasPrefix(low, "artifacts:") {
			inArt = true
			artLine = lineNo
			hasExpire = false
			continue
		}
		if inArt && indent <= 2 && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "-") {
			if !hasExpire {
				emit("GL010", artLine, b.name, fmt.Sprintf("Job %q `artifacts:` omits `expire_in:` retention policy", b.name))
			}
			inArt = false
		}
		if inArt {
			if strings.HasPrefix(low, "expire_in:") {
				hasExpire = true
			}
			if strings.HasPrefix(low, "public:") && strings.Contains(low, "true") {
				emit("GL007", lineNo, b.name, fmt.Sprintf("Job %q sets `artifacts: public: true`", b.name))
			}
			if sensArtRe.MatchString(trimmed) {
				emit("GL007", lineNo, b.name, fmt.Sprintf("Job %q exports sensitive file in `artifacts:` (`%s`)", b.name, trimmed))
			}
		}
	}
	if inArt && !hasExpire {
		emit("GL010", artLine, b.name, fmt.Sprintf("Job %q `artifacts:` omits `expire_in:` retention policy", b.name))
	}
}

func checkCacheBlock(b jobBlock, jobName string, emit func(string, int, string, string)) {
	inCache := false
	cacheLine := b.startLine
	hasScopedKey := false
	for idx, raw := range b.lines {
		lineNo := b.startLine + idx
		trimmed := strings.TrimSpace(raw)
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "cache:") {
			inCache = true
			cacheLine = lineNo
			continue
		}
		if inCache {
			if strings.HasPrefix(low, "key:") {
				val := strings.TrimSpace(trimmed[len("key:"):])
				if strings.Contains(val, "$CI_") || val == "" {
					// If val == "" look for nested `files:` or `prefix:`
					hasScopedKey = true
				}
			}
			if strings.HasPrefix(low, "files:") {
				hasScopedKey = true
			}
		}
	}
	if inCache && !hasScopedKey {
		emit("GL012", cacheLine, jobName, "`cache:` uses a static or missing key without `$CI_COMMIT_REF_SLUG` or `files:` lockfile scoping")
	}
}

func isUnpinnedImage(img string) bool {
	if strings.Contains(img, "@sha256:") {
		return false
	}
	if strings.HasSuffix(strings.ToLower(img), ":latest") {
		return true
	}
	lastSlash := strings.LastIndex(img, "/")
	colon := strings.LastIndex(img, ":")
	if colon <= lastSlash {
		return true // no tag at all
	}
	tag := strings.ToLower(img[colon+1:])
	return tag == "dind" || tag == "alpine" || tag == "slim" || tag == "stable"
}

func hasExternalHTTP(line string) bool {
	for _, m := range httpURLRe.FindAllStringSubmatch(line, -1) {
		host := strings.ToLower(m[1])
		if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "0.0.0.0") || strings.HasPrefix(host, "docker") {
			continue
		}
		return true
	}
	return false
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lineNo := i + 1
		if m := ignoreFileRe.FindStringSubmatch(l); m != nil {
			for _, id := range splitRuleIDs(m[1]) {
				fileIg[id] = true
			}
		} else if m := ignoreLineRe.FindStringSubmatch(l); m != nil {
			if lineIg[lineNo] == nil {
				lineIg[lineNo] = make(map[string]bool)
			}
			for _, id := range splitRuleIDs(m[1]) {
				lineIg[lineNo][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func splitRuleIDs(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := strings.ToUpper(strings.TrimSpace(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func computeScore(file string, findings []Finding) FileScore {
	score := 100
	seen := make(map[string]int)
	for _, f := range findings {
		seen[f.RuleID]++
		if seen[f.RuleID] > 2 {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			score -= 20
		case SeverityHigh:
			score -= 10
		case SeverityMedium:
			score -= 5
		case SeverityLow:
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	grade := "HARDENED"
	switch {
	case score < 40:
		grade = "CRITICAL"
	case score < 70:
		grade = "WEAK"
	case score < 90:
		grade = "MODERATE"
	}
	return FileScore{
		File:     file,
		Score:    score,
		Grade:    grade,
		Findings: len(findings),
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
