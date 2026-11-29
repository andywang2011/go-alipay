---
name: go-alipay-dev
description: >-
  Modify, extend, or fix the go-alipay library (Alipay mini-program OpenAPI:
  OAuth, certs, local items, subscribe messages). Use when the user asks to
  change go-alipay itself or a defect is found. Not for demo payment flows or
  app-side credential wiring.
---

# go-alipay 库开发

事实以 [CLAUDE.md](../../../CLAUDE.md) 为单一事实源；通用规范见 [docs/GO_LIBS.md](../../../../docs/GO_LIBS.md)。

## Hard rules

- 仅 RSA2；`VerifySign` 语义变更 = 安全行为变更 → CHANGELOG + 提醒打 tag。
- 无 viper/env/Fatal/单例；密钥/token 禁入日志。
- HTTP 走 go-httplib；测试用 `httpDo` 注入，不引入真实网关。
- 提醒人打 tag；不碰应用侧 go.mod。

## 流程

1. 读 [doc.go](../../../doc.go) + `go doc .`。
2. 实现 + 测试（httptest；验签、重试、错误码边界）。
3. 同步 doc.go / example_test.go / CHANGELOG.md。
4. `go build ./... && go test ./...`。
5. 提醒打 tag。

## Done checklist

- [ ] 未恢复 RSA（SHA1）或削弱验签
- [ ] httptest 覆盖新 API 与失败路径
- [ ] CHANGELOG / example 已同步；已提醒打 tag