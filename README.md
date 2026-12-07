# Config Doctor — 分流配置体检工具

静态检查 Shadowrocket / Surge 风格分流配置，找出 DNS 泄漏、WebRTC 暴露、国内流量误走代理等常见问题，输出带行号和修复建议的体检报告。

核心是**规则命中模拟引擎**：把 `[Rule]` 段解析成结构化规则，按配置顺序对一组代表性测试域名做首条命中模拟（和 Shadowrocket/Surge 实际分流语义一致），诊断结论全部带模拟证据——哪个域名、首条命中第几行、命中的规则原文、实际策略、期望策略。不是关键词猜测。

## 为什么做这个
一份分流配置能用，不等于没坑。真实踩过的例子：
- 备用 DNS 写了系统 DNS，加密 DNS 一超时就回退到运营商解析
- `GEOIP,CN,DIRECT` 没加 `no-resolve`，走代理的域名也被本地解析一遍
- WebRTC 的 STUN 包走 UDP，命中直连规则绕过代理，暴露真实 IP
- 抖音视频走字节国内 CDN，规则集没收录，落到 `FINAL,PROXY` 白耗节点流量
- Global 规则集排在 China 前面，国内域名先命中代理
- 一条 `DOMAIN-KEYWORD,com,Proxy` 排在前面，后面的国内直连规则永远命中不到——光看文本看不出来，模拟一遍立刻现形

泄漏测试网站只能告诉你「漏了」，说不清是哪一行。Config Doctor 直接指到行，并给出模拟证据。

## 模拟引擎原理
1. **解析**：`[Rule]` 段每行拆成 `类型 / 匹配对象 / 策略`，保留行号和原文。支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-WILDCARD（通配符匹配）、IP-CIDR（CIDR 匹配）、DST-PORT/DEST-PORT、GEOIP、RULE-SET、FINAL。
2. **探针**：内置 11 个代表域名——国内（抖音、微信、百度、淘宝，期望 DIRECT）、国外/AI（Google、YouTube、ChatGPT、Claude、GitHub，期望走代理）、STUN（`stun.l.google.com`，期望 REJECT）。
3. **首条命中模拟**：每个探针按规则顺序逐条判定，第一条确定命中的规则决定策略，记录命中行号和规则原文。
4. **诚实边界**：RULE-SET 是远程规则集、GEOIP 需要先解析域名，本地无法判定，模拟中标为「未知」。未知规则排在确定命中之前时，结果标注「可能被抢先」（SIM-05），工具不假装判断。
5. **遮蔽检测**：两两比较规则，能本地证明被前面规则完全覆盖的（关键词包含、后缀包含、完全重复、`*.后缀` 通配包含）报 SIM-04，指出遮蔽它的行号。证明不了的不报，避免误报。

## 检查项
| 编号 | 检查 | 级别 |
|---|---|---|
| DNS-01 | 明文 DNS（未加密的 IP 型 DNS 服务器） | 警告 |
| DNS-02 | 系统 DNS 回退（fallback / 指定 system） | 严重 |
| DNS-03 | GEOIP 规则缺 `no-resolve` | 严重 |
| DNS-04 | IPv6 / SVCB 查询未关闭或未拒绝 | 警告 |
| RTC-01 | STUN/TURN 域名未拦截 | 严重 |
| RTC-02 | STUN 端口（3478、5349、19302–19309）未拦截 | 严重 |
| RTC-03 | `stun-response-ip` 伪造应答（易被检测站误判） | 提示 |
| RTE-01 | Global 规则集排在 China 规则集前面 | 警告 |
| RTE-02 | 常见国内大流量 CDN 未直连（字节/腾讯/快手等） | 警告 |
| RTE-03 | PCDN 域名未拒绝 | 提示 |
| RTE-04 | FINAL 兜底策略与规则顺序 | 提示 |
| SIM-01 | 模拟证明国内域名误走代理（带命中行号证据） | 警告 |
| SIM-02 | 模拟证明国外/AI 域名误走直连（带命中行号证据） | 严重 |
| SIM-03 | 模拟证明 STUN 域名未被拒绝（带命中行号证据） | 严重 |
| SIM-04 | 规则被前面的规则完全遮蔽，永远命中不到 | 警告 |
| SIM-05 | 命中前有 RULE-SET/GEOIP 未知规则，结果可能被抢先 | 提示 |
| SIM-06 | 探针无任何规则命中（缺 FINAL 的具体证据） | 警告 |

另注：有些问题配置文件管不了（如 Shadowrocket App 内的「禁用 STUN」开关），报告会单独列为「需在 App 里确认」。IP 纯度、流媒体/AI 解锁需要真实联网测试，不在静态模拟范围内。

## 用法
需要 MoonBit 工具链（https://www.moonbitlang.com/download）：
```bash
moon run . -- check fixtures/bad.conf              # 体检报告 + 模拟表
moon run . -- simulate fixtures/bad.conf           # 只看规则命中模拟
moon run . -- check fixtures/good.conf --format json  # JSON：findings + simulation
moon test
```
`bad.conf` 应触发 20 条发现（严重 8、警告 11、提示 1），`good.conf` 应输出「没发现问题」且模拟 11 个探针全部符合期望。

## 测试
`fixtures/` 下是脱敏示例配置。`moon test` 共 7 个测试：bad 触发静态严重项、good 干净、JSON 含模拟数组、模拟证明 bad 的国内误走代理/国外误直连/STUN 未拒绝/规则遮蔽、good 模拟全对、RULE-SET 在前时报不确定而非乱猜、通配符与 CIDR 匹配。验收复现：对两个示例各跑一遍 `check` 和 `simulate`，对比输出。

## 示例输出（真实运行）
`moon run . -- simulate fixtures/bad.conf`：
```
Config Doctor 规则命中模拟：fixtures/bad.conf
规则命中模拟（按配置顺序首条命中）：
  ✗ www.douyin.com（国内短视频）期望 DIRECT → 实际 Proxy（第 13 行「DOMAIN-SUFFIX,douyin.com,Proxy」）
  ✗ v.douyin.com（国内短视频）期望 DIRECT → 实际 Proxy（第 13 行「DOMAIN-SUFFIX,douyin.com,Proxy」）
  ✗ api.weixin.qq.com（国内社交）期望 DIRECT → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✗ www.baidu.com（国内搜索）期望 DIRECT → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✗ www.taobao.com（国内电商）期望 DIRECT → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✗ www.google.com（国外搜索）期望 PROXY → 实际 DIRECT（第 14 行「DOMAIN-SUFFIX,google.com,DIRECT」）
  ✓ www.youtube.com（国外视频）期望 PROXY → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✓ chatgpt.com（AI 服务）期望 PROXY → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✓ claude.ai（AI 服务）期望 PROXY → 实际 Proxy（第 20 行「FINAL,Proxy」）；注意第 17 行未知规则（RULE-SET/GEOIP）可能抢先
  ✓ github.com（国外开发）期望 PROXY → 实际 Proxy（第 15 行「DOMAIN-KEYWORD,com,Proxy」）
  ✗ stun.l.google.com（WebRTC STUN）期望 REJECT → 实际 DIRECT（第 14 行「DOMAIN-SUFFIX,google.com,DIRECT」）

[警告] SIM-01 模拟证据：www.douyin.com（国内短视频）首条命中第 13 行「DOMAIN-SUFFIX,douyin.com,Proxy」，实际策略 Proxy，期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 13 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[警告] SIM-04 模拟证据：第 16 行「DOMAIN-SUFFIX,baidu.com,DIRECT」被第 15 行「DOMAIN-KEYWORD,com,Proxy」完全遮蔽，永远命中不到
  修复：把第 16 行挪到第 15 行之前，或删掉它
……
```
`moon run . -- simulate fixtures/good.conf`：11 个探针全部 ✓，「模拟诊断：全部探针策略符合期望。」
`moon test`：7 个测试全部通过。
