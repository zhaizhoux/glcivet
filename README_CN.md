# glcivet

零外部依赖的 **GitLab CI（`.gitlab-ci.yml`）** 安全、供应链、凭据泄露与流水线规范静态审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **零依赖单二进制**：推送前离线秒级扫描 `.gitlab-ci.yml`。
- **14 条高信号规则（`GL001`–`GL014`）**：拦截 `curl | sh`、硬编码凭据与 `CI_DEBUG_TRACE: "true"` 泄露、不可信提交/MR 变量注入 `eval`、`DOCKER_TLS_CERTDIR: ""` 禁用 TLS、`:latest` 镜像、未锁定 SHA 的外部 `include`、制品泄露 `.env`/`*.key`、未设分支守卫的部署任务、安全任务 `allow_failure: true`、缺失 `expire_in`/`timeout`、跨分支缓存投毒、明文 `http://` 与废弃 `only:`/`except:`。
- **CI 原生与行内抑制**：支持 `--format sarif`、`--fail-on` 门禁与 `# glcivet:ignore`。

## 快速开始

```bash
go install github.com/zhaizhoux/glcivet/cmd/glcivet@latest
glcivet --demo
glcivet --format sarif --fail-on high .gitlab-ci.yml > glcivet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。
