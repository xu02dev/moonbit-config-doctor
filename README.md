# Config Doctor — 分流配置体检工具

静态检查 Shadowrocket / Surge 风格分流配置，找出 DNS 泄漏、WebRTC 暴露、国内流量误走代理等常见问题，输出带行号和修复建议的体检报告。


## 为什么做这个
一份分流配置能用，不等于没坑。真实踩过的例子：
- 备用 DNS 写了系统 DNS，加密 DNS 一超时就回退到运营商解析
- `GEOIP,CN,DIRECT` 没加 `no-resolve`，走代理的域名也被本地解析一遍
- WebRTC 的 STUN 包走 UDP，命中直连规则绕过代理，暴露真实 IP
- 抖音视频走字节国内 CDN，规则集没收录，落到 `FINAL,PROXY` 白耗节点流量
- Global 规则集排在 China 前面，国内域名先命中代理

泄漏测试网站只能告诉你「漏了」，说不清是哪一行。Config Doctor 直接指到行。

## 检查项（第一版）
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

另注：有些问题配置文件管不了（如 Shadowrocket App 内的「禁用 STUN」开关），报告会单独列为「需在 App 里确认」。

## 用法（目标形态）
```bash
config-doctor check ./my.conf
config-doctor check ./my.conf --format json
```

## 测试
`fixtures/` 下是脱敏示例配置：`bad.conf` 应触发多条严重项，`good.conf` 应基本干净。验收复现：对两个示例各跑一遍，对比输出。
