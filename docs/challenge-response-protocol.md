# 双端协同挑战-响应签名协议规范 (`attest-v1`)

本文档定义 `agy-family-usage`（客户端）与 `magpie-plus`（服务端，对应 `internal/family/integrity.go`、`internal/family/policy.go`、`internal/family/server.go`）之间的动态挑战-响应完整性证明协议，用于阻断静态请求头重放与伪造用量快照注入，并给出 `magpie-plus` 现有豁免分支的分阶段收敛路线。

---

## 1. 威胁模型与设计目标

- **目标问题**：旧协议仅在 `/v1/policy`、`/v1/check`、`/v1/usage` 附带同一官方版本全员共享的静态元数据头（`X-Magpie-Client-Version`、`X-Magpie-Client-Platform`、`X-Magpie-Client-Hash`、`X-Magpie-Client-Manifest-Hash`、`X-Magpie-Client-Manifest-Sig`），未绑定请求上下文、时间戳、一次性挑战或请求体摘要；持有成员上传 Token 的脚本可直接复制静态头重放伪造 `/v1/usage`。
- **核心机制**：在保留现有 Ed25519 官方发布白名单与清单签名校验的基础上，为每次 `/v1/policy`、`/v1/check`、`/v1/usage` 请求叠加：
  1. 服务端签发的一次性短期 `challenge`（Nonce，有效期 `<= 5 min`，单次消费防重放）；
  2. 客户端基于设备级会话密钥对规范化请求串（协议版本、HTTP 方法、请求路径、Unix 秒级时间戳、服务端 Nonce、二进制 SHA-256、清单哈希、请求体 SHA-256）计算的 HMAC-SHA256 动态签名。
- **非目标**：本协议不试图对抗本机进程被完全逆向并实时提取内存密钥的硬件级 DRM 攻击，聚焦消除零成本静态头重放、请求体篡改与服务端豁免绕过。

---

## 2. 协议头与载荷定义

### 2.1 客户端新增请求头（`/v1/policy`、`/v1/check`、`/v1/usage`）

与现有 5 个静态元数据头一并发送：

| 请求头 | 必填 | 格式 / 说明 |
| --- | --- | --- |
| `X-Magpie-Attest-Version` | 是 | 固定 `"v1"`；同时作为客户端已支持挑战-响应协议的能力声明 |
| `X-Magpie-Attest-Timestamp` | 是 | 客户端发送时的 Unix 秒级时间戳（十进制 ASCII，如 `"1766665561"`） |
| `X-Magpie-Attest-Nonce` | 条件必填 | 服务端签发的一次性挑战值；首次 `/v1/policy` 握手前或对接旧版服务端时可为空/省略 |
| `X-Magpie-Attest-Body-SHA256` | 是 | 原始 HTTP 请求体字节的 64 位小写十六进制 SHA-256（空请求体为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`） |
| `X-Magpie-Attest-Sig` | 是 | 64 位小写十六进制 HMAC-SHA256 签名（见第 3 节） |

> 兼容性说明：`magpie-plus` 现有 `decode()` 对 JSON 请求体启用了 `DisallowUnknownFields()`，因此客户端不在 `clientHello` JSON 中新增未知字段，所有动态证明元数据均通过 HTTP 请求头传递，确保新客户端与旧版服务端完全兼容。

### 2.2 服务端新增响应头（`/v1/redeem`、`/v1/policy`、`/v1/check`、`/v1/usage` 及挑战过期错误响应）

| 响应头 | 必填 | 格式 / 说明 |
| --- | --- | --- |
| `X-Magpie-Challenge` | 推荐 | 服务端为当前 `(accessID, deviceID)` 槽位签发的新一次性 Nonce（推荐 32 字节密码学随机数的 64 位小写十六进制） |
| `X-Magpie-Challenge-Expires` | 推荐 | 该 Nonce 过期时间（Unix 秒级时间戳，十进制 ASCII；客户端同时兼容毫秒级并统一裁剪为不超过当前时间 `+5 min`） |
| `X-Magpie-Challenge-Salt` | 可选 | 服务端在 `/v1/redeem` 或 `/v1/policy` 下发的每设备会话密钥派生盐（32–64 位十六进制或 URL-safe 字符串），用于将设备签名密钥与服务端熵绑定 |
| `X-Magpie-Integrity` | 错误时必填 | 扩展取值：`"rejected"`（硬拒绝）、`"transitioning"`（升级过渡）、`"challenge-expired"`（挑战过期/已消费）、`"challenge-required"`（缺少必需挑战） |

### 2.3 `/v1/policy` JSON 响应体可选扩展字段

当请求携带 `X-Magpie-Attest-Version: v1` 时，服务端可在 `/v1/policy` JSON 响应中同时下发以下可选字段（若请求未携带该头，服务端**禁止**在 JSON 中输出未知字段，以免旧版 `agy-usage <= 0.4.20` 的 `strict()` 解码失败；响应头方式则对所有版本安全）：

```json
{
  "intervalSeconds": 300,
  "uploadAllowed": true,
  "update": null,
  "challenge": "9f8e7d...",
  "challengeExpiresAt": 1766665861,
  "challengeKeySalt": "a1b2c3..."
}
```

客户端同时支持从 `/v1/policy` 响应体与任意受保护接口响应头解析 `challenge` / `challengeExpiresAt` / `challengeKeySalt`，并按成员会话缓存在内存中。

---

## 3. 密钥派生与规范化签名算法

### 3.1 设备级会话签名密钥派生 (`deriveDeviceAttestKey`)

双方仅使用标准库 `HMAC-SHA256`，无需额外依赖：

- **KDF Key**：将 `Authorization: Bearer <uploadToken>` 中的 64 位十六进制 `uploadToken` 解码为 32 字节原始密钥材料（若非合法十六进制则退化为 UTF-8 字节）。
- **KDF Input**（UTF-8，换行 `\n` 分隔，末尾含 `\n`）：

```text
agy-family-usage/device-session-key/v1
<permit.Salt>
<permit.Code>
<lowercase(X-Magpie-Client-Hash)>
<X-Magpie-Client-Manifest-Hash>
<sessionSalt>
```

其中 `<sessionSalt>` 为 `/v1/redeem` 或 `/v1/policy` 协商的 `X-Magpie-Challenge-Salt` / `challengeKeySalt`；若服务端未启用盐协商则为空字符串 `""`（该行仅保留换行符）。

- **Output**：32 字节 `deviceKey = HMAC-SHA256(keyMaterial, kdfInput)`。

### 3.2 请求规范化串 (`attestCanonicalString`)

UTF-8 编码，字段以 `\n` 分隔且末尾保留 `\n`：

```text
agy-family-usage/attest/v1
v1
<UPPER(HTTP_METHOD)>
<REQUEST_PATH>
<UNIX_TIMESTAMP_SECONDS>
<SERVER_NONCE>
<lowercase(X-Magpie-Client-Hash)>
<X-Magpie-Client-Manifest-Hash>
<lowercase(SHA256_HEX(RAW_BODY))>
```

说明：
- `<REQUEST_PATH>` 为不含 query 的规范路径，例如 `/v1/policy`、`/v1/check`、`/v1/usage`。
- `<SERVER_NONCE>` 为本次请求消费的服务端挑战值（未下发时为空字符串 `""`）。
- `<lowercase(SHA256_HEX(RAW_BODY))>` 必须与 `X-Magpie-Attest-Body-SHA256` 及服务端实际读取的原始请求体字节 SHA-256 完全一致。

### 3.3 动态签名计算与服务端校验

```text
X-Magpie-Attest-Sig = lowercase_hex(HMAC-SHA256(deviceKey, canonicalString))
```

服务端必须使用 `hmac.Equal` 执行常量时间比对，并在以下任一条件失败时拒绝请求：
1. `X-Magpie-Attest-Body-SHA256` 与服务端实际收到的原始请求体 `sha256(upload)` 不一致；
2. `X-Magpie-Attest-Timestamp` 缺失、非合法整数或超出允许时钟偏移窗口；
3. `X-Magpie-Attest-Sig` 解码失败或常量时间 HMAC 比对失败。

---

## 4. 服务端防重放窗口、消费表与错误码规范

### 4.1 Nonce 签发与防重放消费表（面向 `magpie-plus/internal/family/integrity.go`）

1. **生成**：使用 `crypto/rand` 生成 32 字节随机数并编码为 64 位小写十六进制字符串。
2. **有效期（TTL）**：严格不超过 **5 分钟（300 秒）**，推荐默认 **180–300 秒**。
3. **绑定维度**：每个 Nonce 在服务端内存中必须与 `(accessID, deviceID)` 绑定，防止跨设备或跨成员挪用。
4. **单次消费（One-Time Use）**：
   - 在 `Server` 中维护互斥锁保护的 `challengeStore`（按 `nonce` 索引，记录 `{accessID, deviceID, expiresAt, used}`，并设置容量上限与惰性/定期过期清理）。
   - 校验通过或进入验证流程后必须**原子标记已消费并删除/移入已消费黑名单直至 `expiresAt`**，同一 Nonce 第二次出现必须拒绝。
   - **零额外往返流水线**：在 `/v1/policy`、`/v1/check`、`/v1/usage` 成功响应中均可通过响应头顺带签发下一枚 `X-Magpie-Challenge` 与 `X-Magpie-Challenge-Expires`，使正常同步链路保持单次请求完成。
5. **时间窗容忍（Clock Skew）**：
   - 校验 `|serverNowUnix - clientAttestTimestamp| <= maxClockSkew`；
   - 推荐默认 `maxClockSkew = 120s`（2 分钟），可配置上限 `300s`（5 分钟），避免正常客户端因轻微时钟偏移或网络抖动被误杀。

### 4.2 HTTP 状态码与错误处理契约

| 场景 | HTTP 状态码 | 响应头 | 客户端行为 |
| --- | --- | --- | --- |
| 校验通过 | `200` / `204` | 可选附带下一枚 `X-Magpie-Challenge` + `X-Magpie-Challenge-Expires` | 缓存新挑战，正常完成业务 |
| Nonce 缺失、过期、已消费或时间戳轻微超窗 | **`409 Conflict`**（推荐主状态码） | `X-Magpie-Integrity: challenge-expired`（或 `challenge-required`）<br>`X-Magpie-Challenge: <newNonce>`<br>`X-Magpie-Challenge-Expires: <newExp>` | 缓存新挑战（若响应未附带则自动执行一次 `/v1/policy` 拉取），重新签名并**自动重试最多 1 次** |
| 静态头重放（强制阶段无有效动态签名）、签名不匹配、请求体被篡改、二进制/清单未通过白名单 | **`403 Forbidden`** | `X-Magpie-Integrity: rejected` | 立即终止并返回 `integrity` 错误，不重试，不删除本地凭证 |
| 官方旧版自动升级过渡期 | `503 Service Unavailable` | `X-Magpie-Integrity: transitioning`<br>`Retry-After: 5` | 保持既有升级过渡行为 |

> **关键安全护栏（为什么挑战过期推荐使用 `409 Conflict`）**：
> `agy-usage 0.4.15–0.4.20` 将所有不带 `X-Magpie-Integrity: rejected` 或 `X-Magpie-Family-Mode: view-only` 的 `401`/`403` 视为 `denied` 并**删除本地 `membership.dat`**。使用 `409 Conflict` 作为挑战过期主状态码可确保旧版客户端绝不会误删成员凭证；新版客户端同时兼容 `409` 及 `403 + X-Magpie-Integrity: challenge-expired|challenge-required` 并保证永不触发 `denied`。

---

## 5. `magpie-plus/internal/family/integrity.go` 待收敛豁免分支清单与退出路线

对照 `RprPayador/magpie-plus` 当前代码（`internal/family/integrity.go`），以下 4 处豁免/降级分支必须随灰度切换逐步收敛：

| # | 文件位置（当前 `main`） | 现有豁免逻辑 | 安全风险 | 目标收敛方案 |
| --- | --- | --- | --- | --- |
| 1 | `internal/family/integrity.go:L277-L280` | `/v1/policy` 中 `hello.Client == "magpie-plus" \|\| hello.Client == "magpie"` 直接返回 `Allowed: true`，完全跳过完整性检查 | 任意远端脚本只需在 `/v1/policy` 请求体伪造 `"client":"magpie-plus"` 即可绕过全部完整性校验并覆盖槽位状态 | **仅当 `requireDirectLoopback(req)` 为真时**允许内置 `magpie-plus` 豁免；非本机回环请求禁止通过声明 `magpie-plus`/`magpie` 跳过校验 |
| 2 | `internal/family/integrity.go:L295-L299` | `/v1/check`、`/v1/usage` 无完整性头时，若 `slot.Client == "magpie" \|\| (slot.Client == "" && slot.PlusVersion != "") \|\| requireDirectLoopback(req)` 直接放行 | 攻击者可先用分支 #1 将槽位标记为 `magpie`/`PlusVersion`，再无头向 `/v1/usage` 注入任意伪造快照 | 移除非回环的 `slot.Client == "magpie"` 与 `PlusVersion != ""` 无头豁免；仅保留 `requireDirectLoopback(req)` 给本机受信任管理员上传器，远端 `magpie` 插件统一接入挑战-响应签名 |
| 3 | `internal/family/integrity.go:L377-L381` | `/v1/check`、`/v1/usage` 无完整性头且 `slot.Client != "agy"` 时直接返回 `Allowed: true` | 新建槽位在首次 `/v1/policy` 之前即可跳过完整性检查直接提交伪造 `/v1/usage` | 非回环未初始化槽位（`slot.Client == ""`）不再放行 `/v1/usage`，要求先完成 `/v1/policy` 握手获取挑战 |
| 4 | `internal/family/integrity.go:L401-L421` 与 `L533-L551` | 已知 `< 0.4.6` 历史版本允许无哈希头降级为 `legacy` 继续上报 `/v1/usage` | 攻击者可伪造历史版本号（如 `0.4.5`）并省略全部完整性头绕过白名单与签名 | 按下方三阶段路线彻底关闭 `< 0.4.6` 无头写入放行 |

### 分阶段灰度与退出路线

- **Phase 1（双模观测 & 挑战签发，兼容过渡）**
  - 服务端上线 `challengeStore`，对所有 `/v1/policy`、`/v1/check`、`/v1/usage` 响应通过 `X-Magpie-Challenge` / `X-Magpie-Challenge-Expires` 签发一次性 Nonce（对携带 `X-Magpie-Attest-Version: v1` 的 `/v1/policy` 同时写入 JSON 字段）。
  - 对携带 `X-Magpie-Attest-Version: v1` 的请求执行完整 HMAC 与防重放校验（过期返回 `409 + X-Magpie-Integrity: challenge-expired`，签名/体摘要不匹配返回 `403 + X-Magpie-Integrity: rejected`）。
  - 立即收紧分支 #1 与 #2：**非本机回环禁止声明 `magpie-plus` 豁免**；记录所有 `< 0.4.6` 及未携带 `X-Magpie-Attest-Version` 的活跃设备审计指标。
- **Phase 2（新版本强制 & 历史版本只读化）**
  - 当支持 `attest-v1` 的客户端版本发布并覆盖活跃成员后，对 `version >= <attestMinVersion>` 强制要求 `X-Magpie-Attest-Version: v1` + 有效一次性 Nonce + 有效签名；静态复制旧 4/5 个头向 `/v1/usage` 重放直接返回 `403 + X-Magpie-Integrity: rejected`。
  - 对 `< 0.4.6` 历史版本：禁止 `/v1/usage` 写入（仅允许 `/v1/policy` 与 `/v1/update` 完成自动升级）。
  - 移除分支 #3（未完成 `/v1/policy` 握手的非回环槽位不再允许无头调用 `/v1/usage`）。
- **Phase 3（历史豁免清零）**
  - 确认 `< 0.4.6` 活跃设备归零后，删除 `integrity.go:L401-L421` 与 `L533-L551` 的 `< 0.4.6` 无头放行分支，以及所有非回环 `magpie-plus`/`magpie` 豁免分支。
  - `/v1/usage` 仅接受本机直连回环管理员上传器，或通过「官方 Ed25519 白名单 + 一次性挑战-响应 HMAC 签名」双重验证的客户端。

---

## 6. 兼容性矩阵

| 客户端 \ 服务端 | 旧版 `magpie-plus`（无 challenge） | Phase 1 `magpie-plus`（双模） | Phase 2/3 `magpie-plus`（强制） |
| --- | --- | --- | --- |
| 旧版 `agy-usage`（`<= 0.4.20`） | 正常（静态头） | 正常（忽略响应头） | `/v1/usage` 返回 `403 rejected`，`/v1/policy` 可升级 |
| 新版 `agy-usage`（本改造） | 正常（兼容无 `challenge` 响应，仍附带动态头） | 正常（自动使用一次性挑战并支持过期重试 1 次） | 正常（全链路挑战-响应签名通过） |
| 静态头重放脚本 | 存在重放风险（改造前） | 审计告警 / 非回环伪造 `magpie-plus` 已拦截 | 稳定返回 `403 X-Magpie-Integrity: rejected` |
