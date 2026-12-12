# 变更记录

## 0.2.0（2026-12-09，V5）
- 第二轮语义深查修复：AND/OR/NOT 逻辑规则与 URL-REGEX 不再互报 SIM-04 遮蔽（真实懒人配置曾误报 13 条），带未知参数的规则不报完全遮蔽；PROTOCOL 单独使用判未知（Shadowrocket 只能嵌套逻辑规则，不把 PROTOCOL,UDP,REJECT 当确定 UDP 拦截）；ssr 节点与 external 策略组为合法类型；DNS 检查覆盖 direct-/proxy-dns-server、encrypted-dns-server、dns-direct-system、allow-dns-svcb、prefer-ipv6；FINAL 的 dns-failed 参数不判未知；GEOIP 修复建议保留原国家与策略；RTC-01 在 STUN 探针已被域名规则拒绝时降级提示，修复建议改 DST-PORT（Shadowrocket 拼写）；RTE-02 认关键词/通配直连覆盖；FINAL 修复建议不再写死 Proxy 组名。测试 25 个。
- 新增格式守卫 CFG-01：无 [Rule] 段（Clash YAML/空文件/乱码）明确报不支持并置顶，不再当有效配置给出误导结论。
- 对抗性 bug 猎杀修复：策略归类改显式栈迭代（约 8 万层嵌套组递归版段错误）；no-resolve 在前不再误报遮蔽同 CIDR/GEOIP 规则；RTC-01 按 stun/turn 完整 token 判定（`return` 不算拦截）；FINAL 为 REJECT 时 RTC-01/02 降级提示不误报严重；大策略组成员名单封顶 + JSON 转义快路径 + 整份体检单次解析（5 万成员组 JSON 56 秒→0.8 秒、10 万规则 check 7 秒→4 秒，本地 debug 构建）；探针域名尾随点规范化、畸形 IPv6 CIDR/只有点的域名模式报 SIM-10、CR 换行、DNS 重复 token 去重、ipv6 与 SVCB 同时报告、CLI 支持 `--format=`/`--probe=`/`--`。新增回归测试共 24 个。
- 干净配置结论改为「没发现静态问题（不保证实际出口无泄漏）」。
- 新增 ACCEPTANCE.md 验收对照、GitHub Actions CI（fmt/check/test/冒烟）、.gitignore。
- README 增加项目信息表、30 秒复核、项目结构、原创说明、状态与路线；moon.mod 简介改为「定位泄漏路径」口径。

## V4（2026-12-09）
- README 第一屏改口径：定位泄漏路径而非找出泄漏；能力边界与证据链前置，三档结论各配真实案例，DNS/WebRTC 逐条证据链表。

## V3（2026-12-08）
- 策略组递归分类（DIRECT-only=直连、混合=未知、未定义=未知 SIM-08）；IP/GEOIP 无 no-resolve 标可能优先命中；未知规则在前结论降级条件式；遮蔽/不可达/畸形规则/成环等诊断；fixtures/boundary.conf；测试读 fixtures 断言 README 数字。

## V2（2026-12-07）
- 规则命中模拟引擎：结构化解析 [Rule]/[Proxy Group]/[Proxy]，11 个探针首条命中模拟，SIM 诊断带命中行号与归类证据，替代关键词匹配。

## V1（2026-12-06）
- 首版：DNS/WebRTC/路由静态检查、文本/JSON 报告、CLI、fixtures、MIT 许可证。
