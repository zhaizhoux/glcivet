package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/glcivet/internal/analyzer"
	"github.com/zhaizhoux/glcivet/internal/report"
)

var version = "0.1.0"

const demoGitLabCI = `image: alpine:latest

variables:
  DOCKER_TLS_CERTDIR: ""
  CI_DEBUG_TRACE: "true"
  DEPLOY_API_TOKEN: "demo-placeholder-ci-token-12345"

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

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("glcivet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on severity >= threshold: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. GL011,GL014)")
	demo := fs.Bool("demo", false, "Run against a built-in insecure .gitlab-ci.yml")
	listRules := fs.Bool("list-rules", false, "List all built-in rules and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: glcivet [flags] [file_or_dir ...]\n\n")
		fmt.Fprintf(stderr, "Audit GitLab CI (.gitlab-ci.yml) pipelines for supply-chain, injection & secret risks.\n")
		fmt.Fprintf(stderr, "Pass '-' to read .gitlab-ci.yml from stdin.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "glcivet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			fmt.Fprintf(stdout, "%-6s %-8s %-13s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, r.Title)
		}
		return 0
	}

	opts := analyzer.Options{Ignore: parseIgnoreList(*ignore)}

	var (
		res analyzer.Result
		err error
	)

	if *demo {
		res = analyzer.AnalyzeContent("demo/.gitlab-ci.yml", demoGitLabCI, opts)
	} else {
		targets := fs.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		if len(targets) == 1 && targets[0] == "-" {
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				fmt.Fprintf(stderr, "glcivet: failed to read stdin: %v\n", readErr)
				return 2
			}
			res = analyzer.AnalyzeContent("stdin/.gitlab-ci.yml", string(data), opts)
		} else {
			res, err = analyzer.AnalyzePaths(targets, opts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "glcivet: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "glcivet: unsupported format %q (use table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "glcivet: failed to write output: %v\n", err)
		return 2
	}

	sev := parseSeverity(*failOn)
	if sev == "invalid" {
		fmt.Fprintf(stderr, "glcivet: invalid -fail-on value %q (use critical, high, medium, low, none)\n", *failOn)
		return 2
	}
	if sev != "" && res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseIgnoreList(raw string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			m[id] = true
		}
	}
	return m
}

func parseSeverity(raw string) analyzer.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "":
		return ""
	case "critical":
		return analyzer.SeverityCritical
	case "high":
		return analyzer.SeverityHigh
	case "medium":
		return analyzer.SeverityMedium
	case "low":
		return analyzer.SeverityLow
	default:
		return "invalid"
	}
}
