# Contributing to `agy-family-usage`

Thank you for helping improve `agy-family-usage`!

## Why Submit a PR Instead of Running a Modified Local Build?

Starting with `v0.4.6`, the family usage service verifies official Ed25519-signed releases and rejects modified or self-compiled binaries (`HTTP 403`) to maintain fair accounting across shared family pools. If you want a bug fix, UI enhancement, or new metric, submitting an Issue or Pull Request lets us review, merge, and publish an official signed release for everyone.

## Workflow

1. Fork `RprPayador/agy-family-usage` and create a feature branch from `main`.
2. Make focused changes and add unit tests (`go test -count=1 ./...`, `node --test panel.test.cjs`).
3. Ensure zero personal data, emails, invite tokens, private keys, or hardcoded server IPs appear in your diff.
4. Open a Pull Request describing the change and test results.

## Code Quality Checks

```powershell
gofmt -l .
go vet ./...
go test -count=1 ./...
node --test panel.test.cjs
node --check installer/bin/cli.mjs
```

## 协议与副本同步清单

`RprPayador/agy-family-usage` 是客户端实现与协议定义的**单一事实来源（Single Source of Truth）**，下游副本（如 `magpie-plus/community-plugins/family-usage`）应以本仓库为准单向同步。发布或修改协议前请逐项核对：

1. **核对服务端响应契约**：对照服务端 `magpie-plus/internal/family` 的响应结构体（如 `/v1/redeem`、`/v1/check`、`/v1/policy`），确认客户端 `protocol.go` 中字段类型与 JSON 标签一致，新增可选字段默认使用 `omitempty`，服务端响应统一经 `decodeResponse` 进行前向兼容解码，同时保持本地持久化与 MCP 入参使用 `strict()` 校验。
2. **运行独立契约测试**：在本仓库执行 `go test -count=1 ./...`，确保服务端前向兼容、必填字段校验与严格边界回归测试全部通过。
3. **校验跨仓副本一致性**：若本地同时检出了 `magpie-plus`，可通过环境变量指定副本目录执行跨仓校验：
   ```powershell
   $env:MAGPIE_FAMILY_USAGE_DIR="..\magpie-plus\community-plugins\family-usage"
   go test -count=1 -v -run TestProtocolParity ./...
   ```
   ```bash
   MAGPIE_FAMILY_USAGE_DIR=../magpie-plus/community-plugins/family-usage go test -count=1 -v -run TestProtocolParity ./...
   ```
4. **同步更新下游副本**：确认本仓库变更合入后，再将变更同步至下游副本（`magpie-plus/community-plugins/family-usage`），避免仅修改下游副本导致单向漂移。

