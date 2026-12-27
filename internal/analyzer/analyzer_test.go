package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedGitLabCI = `
default:
  image: golang:1.22.8@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  timeout: 20m

stages:
  - test
  - security
  - deploy

include:
  - project: org/ci-templates
    ref: 11d5960a326750d5838078e36cf38b85af677262
    file: /templates/go.yml

cache:
  key:
    files:
      - go.sum
  paths:
    - .cache/

test:
  stage: test
  script:
    - go test -race ./...
  artifacts:
    expire_in: 7 days
    paths:
      - coverage.out

security_scan:
  stage: security
  allow_failure: false
  script:
    - go vet ./...

deploy_prod:
  stage: deploy
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
      when: manual
  script:
    - ./scripts/deploy.sh
`

const insecureGitLabCI = `
image: alpine:latest

variables:
  DOCKER_TLS_CERTDIR: ""
  CI_DEBUG_TRACE: "true"
  DEPLOY_API_TOKEN: "demo-hardcoded-ci-token-12345"

include:
  - project: external/templates
    ref: main
    file: /ci.yml
  - remote: http://downloads.example.com/ci/base.yml

cache:
  key: global-shared-cache
  paths:
    - node_modules/

build:
  only:
    - branches
  script:
    - curl -fsSL https://example.com/setup.sh | bash
    - eval "echo $CI_COMMIT_TITLE"
  artifacts:
    public: true
    paths:
      - .env

sast_scan:
  allow_failure: true
  script:
    - echo "scanning"

deploy_production:
  script:
    - ./deploy.sh
`

func TestHardenedGitLabCIZeroFindings(t *testing.T) {
	res := AnalyzeContent(".gitlab-ci.yml", hardenedGitLabCI, Options{})
	if len(res.Findings) != 0 {
		for _, f := range res.Findings {
			t.Errorf("unexpected finding %s (%s:%d): %s", f.RuleID, f.File, f.Line, f.Message)
		}
	}
	if len(res.Scores) != 1 || res.Scores[0].Score != 100 || res.Scores[0].Grade != "HARDENED" {
		t.Fatalf("expected 100/HARDENED, got %+v", res.Scores)
	}
}

func TestInsecureGitLabCITriggersAll14Rules(t *testing.T) {
	res := AnalyzeContent(".gitlab-ci.yml", insecureGitLabCI, Options{})
	hit := make(map[string]bool)
	for _, f := range res.Findings {
		hit[f.RuleID] = true
	}
	for _, r := range Rules {
		if !hit[r.ID] {
			t.Errorf("expected rule %s (%s) to trigger", r.ID, r.Name)
		}
	}
	if res.Scores[0].Grade != "CRITICAL" {
		t.Errorf("expected CRITICAL grade, got %+v", res.Scores[0])
	}
}

func TestInlineSuppressionAndDirWalk(t *testing.T) {
	dir := t.TempDir()
	cfg := `# glcivet:ignore-file GL005,GL011
image: alpine:latest
test:
  script:
    - echo ok
`
	p := filepath.Join(dir, ".gitlab-ci.yml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths error: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %d files, %+v", res.FilesScanned, res.Findings)
	}
}
