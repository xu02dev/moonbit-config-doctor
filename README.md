# Config Doctor — 分流配置体检工具

静态分析 Shadowrocket 风格分流配置，**定位 DNS/WebRTC 泄漏路径**（哪一行规则让泄漏成为可能、缺哪条拦截）、国内流量误走代理、规则顺序冲突，输出带行号、模拟证据和修复建议的体检报告。

> **先说清能力边界**：本工具是纯静态分析，不联网、不发包、不上传配置。它能证明「这份配置文本里存在泄漏路径/缺少拦截」，**不能证明「已经泄漏」**——是否真漏，取决于实际解析结果、App 内开关和当前出口，必须实测。泄漏测试站告诉你「漏没漏」，本工具告诉你「哪一行让它能漏」，两者互补、不能互相替代。详见下一节。

| 项目 | 内容 |
|---|---|
| 名称 | 分流配置体检工具（Config Doctor）0.2.0 |
| 作者 / 仓库 | xu02dev / https://github.com/xu02dev/moonbit-config-doctor |
| 方向 | 开发者工具（给用别人分享的「懒人配置」的新手做静态体检） |
| 是否移植 | 否，原创项目；MIT 许可证 |
| 代码规模 | 8 个 .mbt 文件约 4933 行（含 792 行测试），仅依赖 MoonBit 官方标准库 |
| 测试状态 | `moon fmt --check`、`moon check --deny-warn` 干净；`moon test` 25 个全部通过（本地 moon 0.1.20261126 / moonc v1.0.0-rc1 验证，CI 同口径） |
| 验收对照 | 见 [ACCEPTANCE.md](ACCEPTANCE.md)（官方要求逐条对应证据与复核命令）；变更记录见 [CHANGELOG.md](CHANGELOG.md) |

**30 秒复核**（需 MoonBit 工具链）：
```bash
git clone https://github.com/xu02dev/moonbit-config-doctor.git && cd moonbit-config-doctor
moon test                                  # 25 个测试全部通过
moon run . -- check fixtures/bad.conf      # 20 条发现（严重 8/警告 9/提示 3），退出码 1
moon run . -- check fixtures/good.conf     # 没发现静态问题，退出码 0
```

## 能力边界与证据链（先读这一节）

### 支持的配置与运行条件
- **配置格式**：Shadowrocket `.conf` 为主（`[General]`/`[Proxy]`/`[Proxy Group]`/`[Rule]` 段）；Surge 仅支持语法子集（DOMAIN/IP/端口/策略组等共同部分），Surge 专有语法（如 `extended-matching`、逻辑规则子条件）不展开，判未知并明确标注。
- **运行条件**：MoonBit CLI 本地运行（`moon run . -- check <配置>`），纯静态、不联网、不上传配置；报告会回显规则原文，分享前请先脱敏（规则集 URL 可能带 token）。
- **判定方式**：把规则解析成结构化形式，按首条命中语义对 11 个代表性探针域名做模拟（普通探针按 TCP/443、STUN 探针按 UDP/3478），静态检查与模拟共用同一套规则解析和策略归类。探针期望（国内 DIRECT/国外代理/STUN REJECT）是通行默认画像，不是真理，可用 `--probe` 自定义。

### 三档结论：每档一个真实案例
下表案例均可复现：输入是仓库 `fixtures/` 里的真实文件，输出为真实运行结果节选（完整输出见文末「示例输出」）。

| 档位 | 能下什么结论 | 案例（输入 → 真实输出 → 为什么只能到这一步） |
|---|---|---|
| **① 静态可确定** | 配置文本本身能证明的事实：规则首条命中、遮蔽、FINAL 后不可达、策略组归类、明文/系统 DNS token 存在、GEOIP 缺 `no-resolve` | 输入 `fixtures/bad.conf` 第 16 行 `DOMAIN-SUFFIX,google.com,DIRECT`，且全文件无 STUN 拦截。运行 `moon run . -- check fixtures/bad.conf` 输出：`[严重] SIM-03（第 16 行）模拟证据：stun.l.google.com（WebRTC STUN）首条命中第 16 行「DOMAIN-SUFFIX,google.com,DIRECT」，实际策略 DIRECT（策略 DIRECT，直连），期望 REJECT`。为什么成立：`stun.l.google.com` 按后缀规则必然首条命中第 16 行，这是文本+顺序的确定推导，不依赖网络状态 |
| **② 静态只能提示风险** | 泄漏路径存在/拦截缺失，但是否真漏取决于运行时状态；工具只说「可能」，不说「已泄漏」 | 同一份 `bad.conf` 第 3 行 `dns-server = 223.5.5.5, system`。输出：`[严重] DNS-02（第 3 行）DNS 配置包含 system 回退，加密 DNS 超时时会回退到系统/运营商解析`、`[严重] RTC-01（整份配置）没有可达的 STUN 域名拦截规则…WebRTC 可能暴露真实 IP`。为什么只能到这一步：回退是否触发取决于加密 DNS 是否超时，WebRTC 是否暴露取决于浏览器是否发出 STUN 请求及 App 内「禁用 STUN」开关——配置文件里都看不到 |
| **③ 必须实测才能定位** | 实际出口、真实解析、解锁状态等运行时事实，静态一律标未知/条件结论 | 输入 `fixtures/boundary.conf` 第 26 行 `IP-CIDR,203.0.113.0/24,REJECT`（无 `no-resolve`）排在域名规则之前。运行 `moon run . -- simulate fixtures/boundary.conf` 输出：`✓? www.douyin.com…注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知`；混合组 `Mixed = url-test, DIRECT, NodeHK` 输出 `？ www.google.com…取决于自动选择结果（url-test），静态无法判定`。为什么：IP 规则要等域名解析成 IP 才判定，解析结果静态不可知；混合组当前选中谁只存在于 App 运行时 |

### DNS / WebRTC 泄漏定位的证据链
申报书承诺的是「DNS/WebRTC 泄漏定位」。静态分析能定位的是**泄漏路径**（配置层原因），定位不了的是**泄漏事实**（运行时结果）。逐条对应如下：

| 承诺的定位 | 静态能定位到哪一步（诊断编号） | 哪一步必须实测 | 静态不能证明 |
|---|---|---|---|
| DNS 明文/回退泄漏 | 第几行写了明文 DNS、系统回退（DNS-01/02）、未配 DNS 时默认解析是否加密未知（DNS-05） | DNS 泄漏测试站看实际应答的解析服务器是否为运营商 | 查询是否真的走了明文/回退路径 |
| DNS 本地解析泄漏 | GEOIP 缺 `no-resolve` 在第几行（DNS-03）、`ipv6`/SVCB 开关（DNS-04） | 抓包或泄漏测试站确认域名是否被本地解析 | 某个域名实际被谁解析 |
| WebRTC STUN 暴露 | 缺 STUN 域名拦截（RTC-01）、缺 STUN 端口拦截及缺哪几个端口（RTC-02）、伪造应答（RTC-03）、STUN 探针实际命中哪一行（SIM-03） | 浏览器 WebRTC 测试页看 srflx 候选是否出现真实 IP；App 内确认「禁用 STUN」/UDP 转发开关 | 浏览器是否已把真实 IP 发给任何站点 |
| 国内流量误走代理 | 国内探针首条命中哪一行、实际策略及归类依据（SIM-01）、字节系 CDN 无显式直连（RTE-02） | 实际访问时看节点流量/出口 | 全部国内流量（探针只是 11 个代表域名） |
| 规则顺序冲突 | 遮蔽关系与行号（SIM-04）、FINAL 后不可达（SIM-09）、规则集先后（RTE-01） | 无需实测，文本可证 | 远程 RULE-SET 内部顺序（本地无法展开，SIM-05 标未知） |

一句话：**静态定位到「行」，实测确认「漏没漏」**。报告里所有泄漏类措辞都是「可能暴露/可能绕过/会回退」式风险提示，没有一条断言已经泄漏；干净配置（`fixtures/good.conf`）也只说「没发现静态问题」，不保证实际出口无泄漏。

核心是**规则命中模拟引擎**：把 `[Rule]` 段解析成结构化规则、把 `[Proxy Group]`/`[Proxy]` 解析成策略定义表，按配置顺序对一组代表性测试域名做首条命中模拟（按 Shadowrocket 首条命中语义做静态近似，未知规则/参数标未知，见「静态检查边界」）。SIM 类诊断带模拟证据——哪个域名、首条命中第几行、命中的规则原文、实际策略及归类依据、期望策略；静态检查（DNS/RTC/RTE）带行号与结构化规则依据。不是关键词猜测；静态判不了的明确标未知，不把证据说满。

## 为什么做这个
一份分流配置能用，不等于没坑。真实踩过的例子：
- 备用 DNS 写了系统 DNS，加密 DNS 一超时就回退到运营商解析
- `GEOIP,CN,DIRECT` 没加 `no-resolve`，走代理的域名也被本地解析一遍
- WebRTC 的 STUN 包走 UDP，命中直连规则绕过代理，暴露真实 IP
- 抖音视频走字节国内 CDN，规则集没收录，落到 `FINAL,PROXY` 白耗节点流量
- Global 规则集排在 China 前面，国内域名先命中代理
- 一条 `DOMAIN-KEYWORD,com,Proxy` 排在前面，后面的国内直连规则永远命中不到——光看文本看不出来，模拟一遍立刻现形
- 策略组只含 `DIRECT` 却被当成代理组看，整份配置的分流判断全反了

泄漏测试网站只能告诉你「漏了」，说不清是哪一行。Config Doctor 把泄漏路径指到行，并给出模拟证据；是否真漏仍以实测为准（见「能力边界与证据链」）。

## 模拟引擎原理
1. **解析**：`[Rule]` 每行拆成 `类型 / 匹配对象 / 策略 / 参数`（如 `no-resolve`），保留行号和原文；`[Proxy Group]` 解析组类型与成员，`[Proxy]` 解析节点名与类型。确定判定支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-WILDCARD（通配符匹配）、IP-CIDR（IPv4 CIDR 匹配）、DST-PORT/DEST-PORT（含端口区间）、FINAL（Surge 的 `dns-failed` 参数不改变兜底判定）；IP-CIDR6/GEOIP 只做格式校验与 `no-resolve` 跳过判定，不做 IPv6 地址/归属地匹配；RULE-SET、逻辑规则 AND/OR/NOT、带未知参数（如 `extended-matching`/`pre-matching`）的规则、PROTOCOL 单独使用整行判未知（Shadowrocket 只能嵌套在 AND/OR 逻辑规则里、Surge 可单独使用，静态无法确认 App 是否生效，不把 `PROTOCOL,UDP,REJECT` 当确定拦截）；格式可疑的规则（空模式/空关键词、多余逗号、缺策略、非法端口/区间/CIDR）报 SIM-10 并判未知，不静默跳过。解析器处理 BOM、整行注释（`#`/`;`/`//`）、行尾注释、域名模式前导/尾随点；成员名可含 `=`，动态成员参数含 `include-other-group`。
2. **探针**：内置 11 个代表域名——国内（抖音、微信、百度、淘宝，期望 DIRECT）、国外/AI（Google、YouTube、ChatGPT、Claude、GitHub，期望走代理）、STUN（`stun.l.google.com`，期望 REJECT）。期望是通行默认画像，不是真理；可用 `--probe 域名:DIRECT|PROXY|REJECT` 加自定义探针，自定义探针与内置探针同一口径进入模拟表、诊断发现、JSON 和退出码。流量假设：普通探针 TCP/443、STUN 探针 UDP/3478，端口规则按此真实判定。
3. **首条命中模拟**：每个探针按规则顺序逐条判定，第一条确定命中的规则决定策略，记录命中行号、规则原文和策略归类依据。
4. **策略组归类**：按成员迭代判定（显式栈+索引+记忆化，深层嵌套不爆栈、不平方爆炸）——只含 DIRECT（含嵌套组）是直连，只含已定义的代理节点是代理，DIRECT 与节点混合（select 当前选择、url-test 测速结果）标未知；规则引用的策略、或策略组成员未在 `[Proxy]`/`[Proxy Group]` 定义（拼写错误）标未知并报 SIM-08，绝不当代理；组/节点类型无法识别、同名重复定义报 SIM-11 并判未知，引用成环报 SIM-12。REJECT 变体用白名单匹配。
5. **诚实边界**：RULE-SET 是远程规则集，本地无法展开；不带 `no-resolve` 的 IP-CIDR/IP-CIDR6/GEOIP 要等域名解析后才判定，解析结果静态不可知。这两类在模拟中标为「未知/可能优先命中」（SIM-05），命中结论降级为条件性的「可能……」（模拟表标 ✓?/✗?）；带 `no-resolve` 的 IP/GEOIP 规则对域名请求按 Shadowrocket 语义确定跳过。
6. **遮蔽检测**：用索引（精确/后缀/通配/关键词子串/端口区间）算每条规则是否被前面规则完全覆盖（关键词包含、后缀包含、完全重复、`*.后缀` 通配覆盖子域、端口区间包含），报 SIM-04 并封顶聚合；AND/OR/NOT 逻辑规则与 URL-REGEX 不互报遮蔽（子条件/正则不展开），带未知参数的规则不报完全遮蔽（extended-matching 会扩宽匹配）；`*.baidu.com` 不匹配裸域，不误报遮蔽 `DOMAIN-SUFFIX,baidu.com`。FINAL 之后的规则报 SIM-09 不可达。静态检查与模拟共用同一可达性口径：FINAL 后/被遮蔽的规则不算拦截或覆盖（遮蔽者本身策略决定实际覆盖）。证明不了的不报，避免误报。万行级配置秒级出结果（本地 debug 构建 10000 条规则 check 约 0.4 秒，整份体检只解析一遍）。

## 静态检查边界
静态模拟证明的是「按这份配置文本和规则顺序推导出的策略」，不是实际出口。适用范围：Shadowrocket `.conf` 为主；Surge 仅语法子集（DOMAIN/IP/端口/策略组等共同部分，Surge 专有语法如 `extended-matching`、逻辑规则子条件不展开，判未知）。

| 类别 | 内容 |
|---|---|
| 能确定判定 | 域名类规则首条命中与顺序冲突、规则遮蔽、FINAL 后不可达、只含 DIRECT/只含节点的策略组归类、带 `no-resolve` 的 IP/GEOIP 对域名跳过、端口规则对探针假设端口的命中、明文/系统 DNS token、GEOIP 缺 `no-resolve` |
| 只能标未知 | RULE-SET 远程集内容、不带 `no-resolve` 的 IP-CIDR/IP-CIDR6/GEOIP（需解析）、混合策略组当前选择、动态成员组（policy-path/include-all-proxies/include-other-group/policy-regex-filter）、未定义策略/成员、类型无法识别或重复定义的组/节点、引用成环、逻辑规则子条件、源端口规则、未知参数（extended-matching/pre-matching 等）、PROTOCOL 单独使用（Shadowrocket 无效、Surge 有效，无法确认）、DOMAIN-SET/USER-AGENT/URL-REGEX/IP-ASN 等未建模规则类型、格式可疑规则 |
| 未建模 | `[Host]` 本地域名映射、fake-ip 模式、`skip-proxy` 绕过列表、`[MITM]`/`[Script]` 等段落不解析——这些可能改变实际解析或让流量绕过规则，工具不据此下结论；Surge 专有语法（extended-matching 等）判未知 |
| 必须实测 | 节点是否可用与真实出口 IP、IP 纯度、流媒体/AI 解锁、域名实际解析结果、App 内开关（如 Shadowrocket「禁用 STUN」、UDP 转发、全局路由模式）、策略组当前选中成员 |

未知状态与实际出口之间的差距：未知规则在真实流量里可能命中也可能不命中，命中时结论反转，所以工具只给条件性结论；混合组在 App 里选了谁，出口就是谁，配置文件文本里看不出来。代表性输入见 `fixtures/boundary.conf` 及下方真实输出。

## 检查项
| 编号 | 检查 | 级别 |
|---|---|---|
| CFG-01 | 无 [Rule] 段：输入可能不是 Shadowrocket/Surge .conf（Clash YAML/空文件等不在支持范围），结论不适用于该输入 | 严重 |
| DNS-01 | 明文 DNS（裸 IP/主机名 token，未加密；含 direct-/proxy-dns-server、encrypted-dns-server） | 警告 |
| DNS-02 | 系统 DNS 回退（token 恰为 system，或 dns-direct-system = true） | 严重 |
| DNS-03 | GEOIP 规则缺 `no-resolve` | 严重 |
| DNS-04 | `ipv6`/`prefer-ipv6 = true` 或显式开启 SVCB 查询（含 `allow-dns-svcb = true`；精确 key，`ipv6-vif`/`reject-svcb = true` 不误报） | 警告 |
| DNS-05 | 未配置 dns-server/encrypted-dns-server（或空值），默认解析是否加密未知 | 提示 |
| RTC-01 | 无可达的 STUN 域名拦截规则（域名规则+REJECT）；3478 端口已拦截或 STUN 探针已被域名规则拒绝时降级提示；PROTOCOL,UDP,REJECT 单独使用不算拦截（Shadowrocket 无效） | 严重/提示 |
| RTC-02 | STUN 端口（3478、5349、19302）未拦截，认 DST/DEST 两种拼写与区间；FINAL 为 REJECT 且无前置显式放行时降级提示 | 严重/提示 |
| RTC-03 | `stun-response-ip` 伪造应答（易被检测站误判） | 提示 |
| RTE-01 | Global 规则集（代理）排在 China 规则集（直连）前面，按实际策略类别判定 | 警告/提示 |
| RTE-02 | 字节系 CDN（zjcdn/bytecdn）无 DOMAIN-SUFFIX 显式直连规则（裸域 DOMAIN 不算），规则集可能已收录 | 提示 |
| RTE-03 | PCDN 域名规则策略不是 REJECT | 提示 |
| RTE-04 | FINAL 缺失，或兜底实际为直连/未知 | 警告/提示 |
| SIM-01 | 模拟证明（或条件性提示）期望直连却误走代理或被拒绝 | 警告/提示 |
| SIM-02 | 模拟证明（或条件性提示）期望代理却误走直连或被拒绝 | 严重/警告 |
| SIM-03 | 模拟证明（或条件性提示）期望拒绝却未被拒绝（STUN 未拦截，存在暴露路径） | 严重/警告 |
| SIM-04 | 规则被前面的规则完全遮蔽，永远命中不到（封顶聚合） | 警告/提示 |
| SIM-05 | 命中前有未知规则可能优先命中，按未知原因分文案，结果静态未知 | 提示 |
| SIM-06 | 探针无任何确定规则命中（有未知规则时降级条件措辞） | 警告/提示 |
| SIM-07 | 命中的策略组混合直连/代理，取决于当前选择 | 提示 |
| SIM-08 | 命中的策略或策略组成员未在 [Proxy]/[Proxy Group] 定义（拼写错误） | 警告 |
| SIM-09 | FINAL 之后的规则永远命中不到（封顶聚合） | 警告 |
| SIM-10 | 规则格式可疑：空模式/多余逗号/缺策略/非法端口/CIDR（封顶聚合） | 警告/提示 |
| SIM-11 | 组/节点类型无法识别、同名重复定义 | 警告/提示 |
| SIM-12 | 策略组引用成环 | 警告 |

静态检查（DNS/RTC/RTE）与模拟共用同一套结构化规则和策略归类，口径一致：FINAL 之后的规则不算拦截，节点名带 stun 不算拦截，RULE-SET 的 URL 带 geoip 字样不误报。

## 申报承诺对照
下表证据均为静态检查结论：探针范围是 11 个内置代表域名（+用户 `--probe` 自定义），不是全部流量；静态限定见「静态检查边界」，未知状态只给条件性结论。
| 申报核心功能 | 实现 | 证据 |
|---|---|---|
| DNS 泄漏定位 | 静态定位泄漏路径：明文/系统回退/GEOIP 缺 no-resolve/IPv6（行号）；是否真漏需 DNS 泄漏测试站实测 | DNS-01~05，fixtures/bad.conf；证据链见「能力边界与证据链」 |
| WebRTC 泄漏定位 | 静态定位暴露路径：STUN 域名+端口拦截缺失、STUN 探针命中行；是否真暴露需浏览器 WebRTC 测试实测 | RTC-01~03、SIM-03；证据链见「能力边界与证据链」 |
| 国内软件误走代理 | 国内探针首条命中模拟、字节系 CDN 提示 | SIM-01、RTE-02 |
| 规则顺序冲突 | 首条命中模拟、遮蔽检测、FINAL 后不可达、规则集顺序 | SIM-04/09、RTE-01 |
| 后续功能（未实现） | IP 分流是否成功、IP 纯度、流媒体/AI 解锁需联网实测，静态版不承诺 | 见「静态检查边界」 |

## AI 使用说明
本项目在 AI 编程工具辅助下开发，如实说明分工：问题来源、期望策略画像（国内直连/国外代理/STUN 拒绝）和取舍决策来自作者真实使用踩坑（DNS 回退、WebRTC 暴露、抖音 CDN 误走代理等）；代码生成、检查项实现和测试用例由 AI 辅助完成，作者逐项核对模拟证据与真实配置行为。项目申报书为作者本人手写。验证方式：`moon test` 直接读 fixtures 断言报告数字、每条审查修复有回归测试、示例输出为真实运行结果。

## 项目结构
| 文件 | 职责 |
|---|---|
| `parser.mbt` | 配置行解析（段落/行号/注释/BOM）+ 格式守卫 CFG-01 |
| `simulate.mbt` | 规则命中模拟引擎：规则/策略组/节点解析、首条命中、策略归类、遮蔽检测、SIM 诊断 |
| `checks_dns.mbt` / `checks_rtc.mbt` / `checks_route.mbt` | DNS / WebRTC / 路由静态检查（与模拟共用结构化规则） |
| `report.mbt` | 汇总排序、文本/JSON 报告 |
| `main.mbt` | CLI 入口（check/simulate、--format、--probe、退出码） |
| `doctor_wbtest.mbt` | 25 个测试（含读 fixtures 断言本文数字） |
| `fixtures/` | bad（埋坑）/ good（干净）/ boundary（边界判定）三个脱敏代表输入 |

## 原创与参考说明
原创项目，未移植或参考已有开源项目代码；仅依赖 MoonBit 官方标准库。规则语义按 Shadowrocket 首条命中行为做静态近似，近似不到的地方（远程规则集、解析结果、App 内开关）一律标未知，见「静态检查边界」。

## 状态与路线
- 当前 0.2.0：静态体检 + 模拟证据 + CI，GitHub 仓库交付；未发布 mooncakes.io（初审通过后发布）。
- 后续（需联网实测，静态版不承诺）：IP 分流是否成功、IP 纯度、流媒体/AI 解锁。
- 不做：Clash YAML 直接检查（喂入报 CFG-01）、自动改写用户配置（只给修复建议，不动原文件）。

## 用法
需要 MoonBit 工具链（https://www.moonbitlang.com/download）：
```bash
moon run . -- check fixtures/bad.conf              # 体检报告 + 模拟表
moon run . -- simulate fixtures/boundary.conf      # 边界场景模拟
moon run . -- check fixtures/good.conf --format json  # JSON：findings + simulation
moon run . -- simulate fixtures/good.conf --probe example.com:DIRECT  # 自定义探针（进诊断/JSON/退出码）
moon run . -- simulate fixtures/good.conf --format json  # 模拟 JSON：SIM 诊断 + simulation
moon test
```
退出码：0 无严重发现，1 有严重发现（可接 CI），2 用法/文件错误（文件不存在、是目录、非法 UTF-8 等友好报错，不抛栈）。`bad.conf` 触发 20 条发现（严重 8、警告 9、提示 3），`good.conf` 输出「没发现静态问题（不保证实际出口无泄漏）」且 11 个探针全部符合期望，`boundary.conf` 展示只含 DIRECT 的组、混合组、IP 规则在前等边界判定。

## 测试
`moon test` 共 25 个测试：3 个直接读 `fixtures/` 真实文件断言 README 数字与边界判定（防示例与代码漂移），其余为回归用例——策略组归类（只含 DIRECT/嵌套/混合/未定义/REJECT 白名单）、成员拼写错误/类型乱写/含 `=` 成员名/include-other-group、自定义探针进诊断与 JSON、实际 REJECT 文案、未知参数与 PROTOCOL 单独使用判未知、第二轮语义审计回归（AND/URL-REGEX 不互报遮蔽、ssr/external 合法类型、Surge encrypted-dns-server 与 FINAL dns-failed、Shadowrocket 分开 DNS key 与 allow-dns-svcb、GEOIP 修复建议保留策略、RTC-01 探针已拒绝降级、RTE-02 关键词/通配覆盖）、畸形规则（空关键词/非法端口/CIDR/多余逗号/缺策略）、静态检查可达性（FINAL 后/被遮蔽不算数、UDP 拦截降级、RTE-02 后缀覆盖）、精确 key 与 `//` 注释/重复定义/成环、JSON 真控制字符转义、不支持格式守卫 CFG-01 置顶、干净报告不承诺无泄漏、SIM-05/06 条件措辞、遮蔽封顶聚合与深层嵌套组、对抗审计回归（10 万层嵌套不爆栈、no-resolve 遮蔽不对称、RTC token 边界与 FINAL REJECT 降级、探针尾随点、畸形 IPv6、CR 换行、大组名单封顶）、未知规则在前时结论降级、IP/端口规则语义、解析器鲁棒性、通配符与 CIDR 匹配。

## 示例输出（真实运行）
`moon run . -- simulate fixtures/bad.conf`：
```
Config Doctor 规则命中模拟：fixtures/bad.conf
规则命中模拟（按配置顺序首条命中）：
  ✗ www.douyin.com（国内短视频）期望 DIRECT → 实际 Proxy（第 15 行「DOMAIN-SUFFIX,douyin.com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ v.douyin.com（国内短视频）期望 DIRECT → 实际 Proxy（第 15 行「DOMAIN-SUFFIX,douyin.com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ api.weixin.qq.com（国内社交）期望 DIRECT → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ www.baidu.com（国内搜索）期望 DIRECT → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ www.taobao.com（国内电商）期望 DIRECT → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ www.google.com（国外搜索）期望 PROXY → 实际 DIRECT（第 16 行「DOMAIN-SUFFIX,google.com,DIRECT」；策略 DIRECT，直连）
  ✓ www.youtube.com（国外视频）期望 PROXY → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✓ chatgpt.com（AI 服务）期望 PROXY → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✓? claude.ai（AI 服务）期望 PROXY → 实际 Proxy（第 22 行「FINAL,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 19 行未知规则「RULE-SET,https://example.com/Global.list,Proxy」可能优先命中，结果未知
  ✓ github.com（国外开发）期望 PROXY → 实际 Proxy（第 17 行「DOMAIN-KEYWORD,com,Proxy」；策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）
  ✗ stun.l.google.com（WebRTC STUN）期望 REJECT → 实际 DIRECT（第 16 行「DOMAIN-SUFFIX,google.com,DIRECT」；策略 DIRECT，直连）

[警告] SIM-01 模拟证据：www.douyin.com（国内短视频）首条命中第 15 行「DOMAIN-SUFFIX,douyin.com,Proxy」，实际策略 Proxy（策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 15 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[警告] SIM-01 模拟证据：v.douyin.com（国内短视频）首条命中第 15 行「DOMAIN-SUFFIX,douyin.com,Proxy」，实际策略 Proxy（策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 15 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[警告] SIM-01 模拟证据：api.weixin.qq.com（国内社交）首条命中第 17 行「DOMAIN-KEYWORD,com,Proxy」，实际策略 Proxy（策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 17 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[警告] SIM-01 模拟证据：www.baidu.com（国内搜索）首条命中第 17 行「DOMAIN-KEYWORD,com,Proxy」，实际策略 Proxy（策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 17 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[警告] SIM-01 模拟证据：www.taobao.com（国内电商）首条命中第 17 行「DOMAIN-KEYWORD,com,Proxy」，实际策略 Proxy（策略组 Proxy（第 12 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量误走代理，白耗节点流量
  修复：在第 17 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[严重] SIM-02 模拟证据：www.google.com（国外搜索）首条命中第 16 行「DOMAIN-SUFFIX,google.com,DIRECT」，实际策略 DIRECT（策略 DIRECT，直连），期望 PROXY。国外流量误走直连，可能打不开或暴露真实出口
  修复：删掉/改掉第 16 行的直连，或在它之前加该域名的代理规则
[严重] SIM-03 模拟证据：stun.l.google.com（WebRTC STUN）首条命中第 16 行「DOMAIN-SUFFIX,google.com,DIRECT」，实际策略 DIRECT（策略 DIRECT，直连），期望 REJECT。STUN未被拒绝，WebRTC 可能绕过代理暴露真实 IP
  修复：在该规则之前加 DOMAIN-KEYWORD,stun,REJECT
[警告] SIM-04 模拟证据：第 18 行「DOMAIN-SUFFIX,baidu.com,DIRECT」被第 17 行「DOMAIN-KEYWORD,com,Proxy」完全遮蔽，永远命中不到
  修复：把第 18 行挪到第 17 行之前，或删掉它
[提示] SIM-05 模拟说明：claude.ai 先经过未知规则（首个在第 19 行「RULE-SET,https://example.com/Global.list,Proxy」）：RULE-SET 是远程规则集，本地无法展开，可能优先命中，结果静态未知
  修复：想让结果可预测，把关键域名的 DOMAIN-SUFFIX 规则写在未知规则之前；IP/GEOIP 规则只想对 IP 请求生效时加 no-resolve
```
`moon run . -- simulate fixtures/boundary.conf`（代表性边界输入：只含 DIRECT 的组判直连、混合组判未知、不带 no-resolve 的 IP 规则标可能优先命中）：
```
Config Doctor 规则命中模拟：fixtures/boundary.conf
规则命中模拟（按配置顺序首条命中）：
  ✓? www.douyin.com（国内短视频）期望 DIRECT → 实际 DirectOnly（第 27 行「DOMAIN-SUFFIX,douyin.com,DirectOnly」；策略组 DirectOnly（第 18 行，成员：DIRECT）只含 DIRECT，实际为直连）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? v.douyin.com（国内短视频）期望 DIRECT → 实际 DirectOnly（第 27 行「DOMAIN-SUFFIX,douyin.com,DirectOnly」；策略组 DirectOnly（第 18 行，成员：DIRECT）只含 DIRECT，实际为直连）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✗? api.weixin.qq.com（国内社交）期望 DIRECT → 实际 ProxyOnly（第 32 行「FINAL,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? www.baidu.com（国内搜索）期望 DIRECT → 实际 NestedDirect（第 28 行「DOMAIN-SUFFIX,baidu.com,NestedDirect」；策略组 NestedDirect（第 19 行，成员：DirectOnly）只含 DIRECT，实际为直连）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✗? www.taobao.com（国内电商）期望 DIRECT → 实际 ProxyOnly（第 32 行「FINAL,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ？ www.google.com（国外搜索）期望 PROXY → 实际 Mixed（第 29 行「DOMAIN-SUFFIX,google.com,Mixed」；策略组 Mixed（第 21 行，成员：DIRECT、NodeHK）混合了直连/代理等成员，取决于自动选择结果（url-test），静态无法判定）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? www.youtube.com（国外视频）期望 PROXY → 实际 ProxyOnly（第 30 行「DOMAIN-SUFFIX,youtube.com,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? chatgpt.com（AI 服务）期望 PROXY → 实际 ProxyOnly（第 32 行「FINAL,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? claude.ai（AI 服务）期望 PROXY → 实际 ProxyOnly（第 32 行「FINAL,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓? github.com（国外开发）期望 PROXY → 实际 ProxyOnly（第 32 行「FINAL,ProxyOnly」；策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理）；注意第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中，结果未知
  ✓ stun.l.google.com（WebRTC STUN）期望 REJECT → 实际 REJECT（第 24 行「DOMAIN-KEYWORD,stun,REJECT」；策略 REJECT，拒绝）

[提示] SIM-01 模拟证据：api.weixin.qq.com（国内社交）首条命中第 32 行「FINAL,ProxyOnly」，实际策略 ProxyOnly（策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量可能误走代理，白耗节点流量。但第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中（IP-CIDR 不带 no-resolve，要等域名解析成 IP 后才判定，解析结果静态不可知），以下只是可能结论，静态无法确定
  修复：在第 32 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[提示] SIM-01 模拟证据：www.taobao.com（国内电商）首条命中第 32 行「FINAL,ProxyOnly」，实际策略 ProxyOnly（策略组 ProxyOnly（第 20 行，成员：NodeHK、NodeJP）只含代理节点，实际走代理），期望 DIRECT。国内流量可能误走代理，白耗节点流量。但第 26 行未知规则「IP-CIDR,203.0.113.0/24,REJECT」可能优先命中（IP-CIDR 不带 no-resolve，要等域名解析成 IP 后才判定，解析结果静态不可知），以下只是可能结论，静态无法确定
  修复：在第 32 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则
[提示] SIM-05 模拟说明：www.douyin.com、v.douyin.com、api.weixin.qq.com、www.baidu.com、www.taobao.com、www.google.com、www.youtube.com、chatgpt.com、claude.ai、github.com 先经过未知规则（首个在第 26 行「IP-CIDR,203.0.113.0/24,REJECT」）：IP-CIDR 不带 no-resolve，要等域名解析成 IP 后才判定，解析结果静态不可知，可能优先命中，结果静态未知
  修复：想让结果可预测，把关键域名的 DOMAIN-SUFFIX 规则写在未知规则之前；IP/GEOIP 规则只想对 IP 请求生效时加 no-resolve
[提示] SIM-07 模拟说明：www.google.com 命中的策略组结果静态未知（策略组 Mixed（第 21 行，成员：DIRECT、NodeHK）混合了直连/代理等成员，取决于自动选择结果（url-test），静态无法判定），是否符合期望取决于 App 里当前选中的成员，工具不误报为误路由
  修复：在 App 里确认该策略组当前选择；想让分流可预测，把关键域名改成明确的 DIRECT 或纯代理组
```
`moon run . -- check fixtures/good.conf`：「✅ 没发现静态问题（不保证实际出口无泄漏，是否真漏需实测，见 README「能力边界与证据链」）。」，11 个探针全部 ✓。`moon test`：25 个测试全部通过。
