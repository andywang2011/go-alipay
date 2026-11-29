# go-alipay AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 独立 module `github.com/andywang2011/go-alipay`：支付宝小程序 / OpenAPI 可测客户端（OAuth、证书、本地生活商品、订阅消息、发票抬头、二维码等）。
- 依赖 **go-httplib**（间接 **go-logging**）；与 go-aliyun（内容安全）无关。
- 已发布 v0.2.0；发 v0.2.1 前勿自行改应用侧 go.mod。

## Commands

```bash
go build ./... && go test ./...
go doc .
```

## API 概览（详见 doc.go / README）

| 入口 | 说明 |
|---|---|
| `NewClient(cfg Config) (API, error)` | 从 Config 构造客户端；返回 `API` 接口 |
| `API`（interface.go） | `SystemOauthToken`、`DecryptMobile`、证书/订单/订阅消息/发票/二维码、本地商品查询等 |
| `IAlipay` + 各 `*_req` 文件 | 单 API 的 `ApiName` / `ApiParam` 描述 |
| `crypto.go` / `errors.go` | RSA2 签名验签、AES 解密、错误与 `SuccessCode` |
| `retry.go` | 可配置 HTTP 重试（瞬态失败） |

生产：**每进程构造一个 client 并复用**（doc.go）。

## 设计约束（doc.go 为事实源）

- 调用方注入 `Config`（AppID、公私钥、Gateway、超时、重试、验签开关）；无 viper / 不读环境变量 / 无 `Fatal` / 无全局单例。
- HTTP 经 go-httplib 共享 client；可注入 `httpDo`（包变量）供 httptest。
- **仅 RSA2**；旧版 RSA（SHA1）拒绝（`ErrUnsupportedSignType`）。
- `VerifySign` 开启时，响应无有效 `sign` 拒绝（`ErrMissingSign`）。
- 密钥与 token 禁入日志/错误明文。

## 改库规则

- 公共 API 破坏性变更 → CHANGELOG + major；验签/重试/网关行为变更 → CHANGELOG + 提醒人打 tag；不碰应用侧 go.mod、不加 replace。
- 改 go-httplib 接口或行为前先评估本库；本库变更通常不影响其他 go-*（除 demo 调用方）。
- README 仅四段；Quick start 与 `example_test.go` 逐字一致；导出标识符英文 godoc。
- 测试：httptest + `httpDo` 注入；覆盖验签失败、重试、`SuccessCode` 边界；crypto_test 覆盖密钥解析。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · [examples/](examples/) · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)