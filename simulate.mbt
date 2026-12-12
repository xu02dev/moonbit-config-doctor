/// 规则命中模拟引擎：把 [Rule] 段解析成结构化规则，按配置顺序对一组
/// 代表性测试域名做首条命中模拟（first-match，按 Shadowrocket 首条
/// 命中语义做静态近似，未知规则/参数标未知），再基于模拟结果诊断。
/// SIM 类诊断带模拟证据：测试域名、命中行号、命中的规则原文、实际策略、
/// 期望策略——不再是关键词猜测。
///
/// 诚实边界（静态检查能证明什么、不能证明什么）：
/// - 策略组按 [Proxy Group] 成员递归判定：只含 DIRECT（含嵌套组）是
///   直连，只含已定义的代理节点是代理，DIRECT 与节点混合（select/
///   url-test 等）取决于当前选择/测速结果，标为未知；成员名未在
///   [Proxy]/[Proxy Group] 定义（拼写错误）、组/节点类型无法识别、
///   同名重复定义、引用成环，同样标未知并单独报发现，绝不误报成代理。
/// - RULE-SET 是远程规则集，本地无法展开，标为未知。
/// - IP-CIDR / IP-CIDR6 / GEOIP 对域名探针：带 no-resolve 时按
///   Shadowrocket/Surge 语义对域名请求跳过（确定不命中）；不带
///   no-resolve 时会先解析域名再判定，解析结果静态不可知，标为
///   「可能优先命中、结果未知」，不跳过、不假装。
/// - 未知参数（extended-matching/pre-matching 等）、PROTOCOL 非
///   TCP/UDP、格式可疑的规则（空模式、非法端口/CIDR 等）判未知；
/// - 未知规则排在确定命中规则之前时，结果标注可能被它抢先；
///   只命中到未知规则/混合策略组时，结果就是未知。
/// 静态模拟证明的是「按这份配置文本、规则顺序推导出的策略」，
/// 不是实际出口：节点是否可用、策略组当前选中谁、域名实际解析到
/// 哪个 IP，都需要联网实测，见 README「静态检查边界」。

///|
/// 一条结构化分流规则。kind 统一大写，如 DOMAIN-SUFFIX / RULE-SET / FINAL；
/// pattern 是匹配对象（域名/后缀/关键词/CIDR/端口/规则集 URL，FINAL 为空）；
/// policy 是策略（DIRECT / REJECT / Proxy / 策略组名，保留原文大小写）；
/// options 是策略之后的参数，如 no-resolve（统一小写）。
pub struct Rule {
  no : Int32
  raw : String
  kind : String
  pattern : String
  policy : String
  options : Array[String]
  /// 格式问题说明，空串表示格式正常。非空时模拟判未知并报 SIM-10，
  /// 不静默跳过、更不把空关键词之类当全匹配。
  format_problem : String
}

///|
/// 一个策略组：[Proxy Group] 里 `组名 = 类型, 成员1, 成员2, 参数=值`。
/// members 只含成员名（节点名/DIRECT/REJECT/嵌套组名），url=、interval=
/// 等参数不算成员；has_dynamic_members 表示成员由 policy-path /
/// include-all-proxies / policy-regex-filter 等动态决定，静态列不全。
pub struct ProxyGroup {
  name : String
  kind : String
  members : Array[String]
  has_dynamic_members : Bool
  no : Int32
  raw : String
}

///|
/// [Proxy] 里定义的一个节点：`节点名 = 类型, 服务器, 端口, ...`。
/// kind 小写，如 ss / vmess / direct / reject。
pub struct ProxyNode {
  name : String
  kind : String
  no : Int32
}

///|
/// 一个测试探针：域名 + 期望策略类别（DIRECT / PROXY / REJECT）+ 说明
/// + 流量假设（协议/端口，端口规则按它真实判定：普通探针 TCP/443，
/// STUN 探针 UDP/3478，这是报告里注明的前提，不是实测流量）。
pub struct Probe {
  domain : String
  expect : String
  label : String
  protocol : String
  port : Int32
}

///|
/// 一个探针的模拟结果。hit_no 为 0 表示没有任何规则命中（连 FINAL 都没有）；
/// policy_class 是策略归类（DIRECT / PROXY / REJECT / UNKNOWN，策略组
/// 按成员递归判定，混合组为 UNKNOWN）；policy_note 是归类证据，如
/// 「策略组 DirectOnly 只含 DIRECT，实际为直连」；
/// uncertain_no 是排在命中规则之前的第一个「未知」规则行号（RULE-SET
/// 远程集，或不带 no-resolve 的 IP-CIDR/IP-CIDR6/GEOIP），0 表示没有
/// ——有它说明实际结果可能被它优先命中而改变。
pub struct SimResult {
  domain : String
  expect : String
  label : String
  hit_no : Int32
  hit_raw : String
  policy : String
  policy_class : String
  policy_note : String
  policy_undefined : Bool
  /// policy_class 为 UNKNOWN 时的原因类别：definition（类型乱写/重复定义/
  /// 成环，定义层 SIM-11/12 已报）/ mixed（混合选择/动态成员，报 SIM-07）；
  /// 非 UNKNOWN 时为空串。
  policy_unknown_kind : String
  uncertain_no : Int32
  uncertain_raw : String
  uncertain_kind : String
}

///|
/// 内置测试域名：国内常用、国外常用、AI、STUN 四类代表。
/// 期望策略是分流配置的通行目标：国内直连、国外走代理、STUN 拒绝。
pub fn builtin_probes() -> Array[Probe] {
  [
    {
      domain: "www.douyin.com",
      expect: "DIRECT",
      label: "国内短视频",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "v.douyin.com",
      expect: "DIRECT",
      label: "国内短视频",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "api.weixin.qq.com",
      expect: "DIRECT",
      label: "国内社交",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "www.baidu.com",
      expect: "DIRECT",
      label: "国内搜索",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "www.taobao.com",
      expect: "DIRECT",
      label: "国内电商",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "www.google.com",
      expect: "PROXY",
      label: "国外搜索",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "www.youtube.com",
      expect: "PROXY",
      label: "国外视频",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "chatgpt.com",
      expect: "PROXY",
      label: "AI 服务",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "claude.ai",
      expect: "PROXY",
      label: "AI 服务",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "github.com",
      expect: "PROXY",
      label: "国外开发",
      protocol: "TCP",
      port: 443,
    },
    {
      domain: "stun.l.google.com",
      expect: "REJECT",
      label: "WebRTC STUN",
      protocol: "UDP",
      port: 3478,
    },
  ]
}

///|
fn trim_part(s : String) -> String {
  s.trim().to_owned()
}

///|
/// 端口文本解析：纯数字返回数值，否则 -1。范围校验在 port_pattern_problem。
fn parse_port(text : String) -> Int32 {
  let trimmed = trim_part(text)
  if trimmed.is_empty() {
    return -1
  }
  let mut value = 0
  for c in trimmed {
    if c < '0' || c > '9' {
      return -1
    }
    value = value * 10 + (c.to_int() - '0'.to_int())
    if value > 1000000 {
      return value
    }
  }
  value
}

///|
/// 端口模式格式问题：单端口或区间，数值须在 1–65535 且下限不大于上限。
/// `0-3478`（0 下限）、`4000-3000`（反写）、`99999`、非数字都算可疑。
fn port_pattern_problem(pattern : String) -> String {
  let text = trim_part(pattern)
  match text.split_once("-") {
    Some((lo_text, hi_text)) => {
      if hi_text.contains("-") {
        return "端口区间写法可疑（多余的 -）"
      }
      let lo = parse_port(lo_text.to_owned())
      let hi = parse_port(hi_text.to_owned())
      if lo < 1 || lo > 65535 || hi < 1 || hi > 65535 {
        "端口区间超出 1–65535"
      } else if hi < lo {
        "端口区间下限大于上限（反写）"
      } else {
        ""
      }
    }
    None => {
      let port = parse_port(text)
      if port < 1 || port > 65535 {
        "端口不是 1–65535 的数字"
      } else {
        ""
      }
    }
  }
}

///|
/// IPv4 CIDR 格式是否合法：四段 0–255 + 前缀 0–32。
fn ipv4_cidr_ok(pattern : String) -> Bool {
  match pattern.split_once("/") {
    Some((network, prefix_text)) => {
      if parse_ipv4(trim_part(network.to_owned())) < 0L {
        return false
      }
      let prefix = parse_port(prefix_text.to_owned())
      // 前缀 0 合法（0.0.0.0/0），parse_port 对 "0" 返回 0
      prefix >= 0 && prefix <= 32 && trim_part(prefix_text.to_owned()) != ""
    }
    None => false
  }
}

///|
/// IPv6 CIDR 格式粗校验：含冒号、字符合法、:: 至多出现一次、
/// 每组 1–4 位十六进制（末尾可为 IPv4）、前缀 0–128。
fn ipv6_cidr_ok(pattern : String) -> Bool {
  let (addr, prefix_ok) = match pattern.split_once("/") {
    Some((a, prefix_text)) => {
      let prefix = parse_port(prefix_text.to_owned())
      (
        trim_part(a.to_owned()),
        prefix >= 0 && prefix <= 128 && trim_part(prefix_text.to_owned()) != "",
      )
    }
    None => (trim_part(pattern), true)
  }
  if !prefix_ok || !addr.contains(":") {
    return false
  }
  // :: 至多一次
  let mut double_colons = 0
  let chars = chars_of(addr)
  let mut i = 0
  while i + 1 < chars.length() {
    if chars[i] == ':' && chars[i + 1] == ':' {
      double_colons += 1
      i += 2
    } else {
      i += 1
    }
  }
  if double_colons > 1 || addr.contains(":::") {
    return false
  }
  // 单个前导/尾随冒号不合法（:: 除外）
  if (addr.has_prefix(":") && !addr.has_prefix("::")) ||
    (addr.has_suffix(":") && !addr.has_suffix("::")) {
    return false
  }
  let mut explicit = 0
  for group in addr.split(":") {
    let g = group.to_owned()
    if g.is_empty() {
      continue
    }
    if g.contains(".") {
      if parse_ipv4(g) < 0L {
        return false
      }
      explicit += 2
      continue
    }
    if g.length() > 4 {
      return false
    }
    for c in g {
      let is_hex = (c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'f') ||
        (c >= 'A' && c <= 'F')
      if !is_hex {
        return false
      }
    }
    explicit += 1
  }
  // 无 :: 必须恰好 8 组；有 :: 显式组至多 7（:: 至少压缩一组）
  if double_colons == 1 {
    explicit <= 7
  } else {
    explicit == 8
  }
}

///|
/// 一条规则的格式问题（空串=正常）：空模式/空关键词、多余逗号
/// （空段）、缺策略、非法端口/区间、非法 CIDR、模式含空格。
fn rule_format_problem_of(
  kind : String,
  pattern : String,
  policy : String,
  options : Array[String],
  parts : Array[String],
) -> String {
  for part in parts {
    if part.is_empty() {
      return "有多余逗号或空段"
    }
  }
  if policy.is_empty() {
    return "缺策略"
  }
  if kind != "FINAL" &&
    kind != "AND" &&
    kind != "OR" &&
    kind != "NOT" &&
    pattern.is_empty() {
    return "匹配模式为空"
  }
  for option in options {
    if option.is_empty() {
      return "有多余逗号或空段"
    }
  }
  match kind {
    "DST-PORT" | "DEST-PORT" | "SRC-PORT" => port_pattern_problem(pattern)
    "IP-CIDR" =>
      if ipv4_cidr_ok(pattern) {
        ""
      } else {
        "IP-CIDR 写法不合法（应如 192.168.0.0/16）"
      }
    "IP-CIDR6" =>
      if ipv6_cidr_ok(pattern) {
        ""
      } else {
        "IP-CIDR6 写法不合法（应如 2001:db8::/32）"
      }
    "DOMAIN" | "DOMAIN-SUFFIX" =>
      if pattern.contains(" ") || pattern.contains("/") {
        "域名模式含空格或 /，写法可疑"
      } else if pattern.contains("*") {
        "域名模式含 *，通配匹配请用 DOMAIN-WILDCARD"
      } else if normalize_domain_pattern(pattern.to_lower()).is_empty() {
        "域名模式为空或只有点"
      } else {
        ""
      }
    "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" =>
      if pattern.contains(" ") || pattern.contains("/") {
        "域名模式含空格或 /，写法可疑"
      } else {
        ""
      }
    _ => ""
  }
}

///|
/// 把 [Rule] 段的行解析成结构化规则。无法识别的行（逻辑规则 AND/OR 等）
/// 保留 kind 原样，模拟时按未知处理，不丢弃、不假装。格式可疑的行
/// （空模式、多余逗号、缺策略、非法端口/CIDR）记 format_problem，
/// 模拟判未知并报 SIM-10。
pub fn parse_rules(lines : Array[ConfigLine]) -> Array[Rule] {
  let rules : Array[Rule] = []
  for line in lines {
    if line.section != "rule" {
      continue
    }
    let parts : Array[String] = []
    for part in line.text.split(",") {
      parts.push(trim_part(part.to_owned()))
    }
    if parts.is_empty() {
      continue
    }
    let kind = parts[0].to_upper()
    // 逻辑规则 AND/OR/NOT,((...),(...)),策略：子条件里有逗号，
    // 策略是最后一段；模拟判未知（见 rule_verdict），不硬拆子条件。
    if kind == "AND" || kind == "OR" || kind == "NOT" {
      let policy = if parts.length() > 2 {
        parts[parts.length() - 1]
      } else {
        ""
      }
      let problem = if policy.is_empty() {
        "逻辑规则缺策略或子条件"
      } else if line.text.contains(",,") {
        "有多余逗号或空段"
      } else {
        ""
      }
      rules.push({
        no: line.no,
        raw: line.text,
        kind,
        pattern: "",
        policy,
        options: [],
        format_problem: problem,
      })
      continue
    }
    let (pattern, policy, options_from) = if kind == "FINAL" {
      ("", if parts.length() > 1 { parts[1] } else { "" }, 2)
    } else if parts.length() >= 3 {
      (parts[1], parts[2], 3)
    } else if parts.length() == 2 {
      // 只有类型+模式、缺策略：不能把模式误当策略
      (parts[1], "", 2)
    } else {
      ("", "", 1)
    }
    let options : Array[String] = []
    let mut k = options_from
    while k < parts.length() {
      options.push(parts[k].to_lower())
      k += 1
    }
    let problem = rule_format_problem_of(kind, pattern, policy, options, parts)
    rules.push({
      no: line.no,
      raw: line.text,
      kind,
      pattern,
      policy,
      options,
      format_problem: problem,
    })
  }
  rules
}

///|
/// 已知的策略组参数键（小写）：含 `=` 且键在此表里的是参数不是成员；
/// 键不在表里的含 `=` 段按成员名处理——成员名本身可以含 `=`
/// （如节点名 `Node=HK`），不能误丢。
fn is_group_param_key(key : String) -> Bool {
  match key {
    "url"
    | "test-url"
    | "interval"
    | "timeout"
    | "tolerance"
    | "policy-path"
    | "include-all-proxies"
    | "include-other-group"
    | "policy-regex-filter"
    | "update-interval"
    | "hidden"
    | "icon"
    | "evaluate-before-use"
    | "no-alert"
    | "health-check"
    | "max-failed-times"
    | "lazy"
    | "persistent" => true
    _ => false
  }
}

///|
/// 参数值是否为真（false/0/no/off/空 表示没开启，如 include-all-proxies=false）。
fn param_value_on(value : String) -> Bool {
  let v = trim_part(value).to_lower()
  v != "" && v != "false" && v != "0" && v != "no" && v != "off"
}

///|
/// 拆 `名字 = 其余`：优先按 " = " 拆，名字本身可含 `=`；
/// 没有 " = " 时退回第一个 `=`。
fn split_definition(text : String) -> (String, String)? {
  match text.split_once(" = ") {
    Some((name, rest)) => Some((trim_part(name.to_owned()), rest.to_owned()))
    None =>
      match text.split_once("=") {
        Some((name, rest)) =>
          Some((trim_part(name.to_owned()), rest.to_owned()))
        None => None
      }
  }
}

///|
/// 解析 [Proxy Group] 段：`组名 = 类型, 成员..., 参数=值`。
/// 类型如 select / url-test / fallback / load-balance；已知参数键
/// （url=、interval= 等）不是成员，含 `=` 但键不认识的段按成员名
/// 保留。其中 policy-path、include-all-proxies、include-other-group、
/// policy-regex-filter 表示成员动态注入，静态列不全，
/// 记 has_dynamic_members。
pub fn parse_proxy_groups(lines : Array[ConfigLine]) -> Array[ProxyGroup] {
  let groups : Array[ProxyGroup] = []
  for line in lines {
    if line.section != "proxy group" {
      continue
    }
    match split_definition(line.text) {
      Some((name, rest)) => {
        let parts : Array[String] = []
        for part in rest.split(",") {
          parts.push(trim_part(part.to_owned()))
        }
        if name.is_empty() || parts.is_empty() {
          continue
        }
        let members : Array[String] = []
        let mut dynamic = false
        let mut k = 1
        while k < parts.length() {
          let part = parts[k]
          let param_key = match part.split_once("=") {
            Some((key, _)) => trim_part(key.to_owned()).to_lower()
            None => ""
          }
          if part.contains("=") && is_group_param_key(param_key) {
            let value = match part.split_once("=") {
              Some((_, v)) => v.to_owned()
              None => ""
            }
            if (
                param_key == "policy-path" ||
                param_key == "include-all-proxies" ||
                param_key == "include-other-group" ||
                param_key == "policy-regex-filter"
              ) &&
              param_value_on(value) {
              dynamic = true
            }
          } else if !part.is_empty() {
            members.push(part)
          }
          k += 1
        }
        groups.push({
          name,
          kind: parts[0].to_lower(),
          members,
          has_dynamic_members: dynamic,
          no: line.no,
          raw: line.text,
        })
      }
      None => ()
    }
  }
  groups
}

///|
/// 解析 [Proxy] 段的节点定义：`节点名 = 类型, ...`，只取名字和类型，
/// 不碰服务器/密码等字段。节点名可含 `=`（按 " = " 拆）。
pub fn parse_proxy_nodes(lines : Array[ConfigLine]) -> Array[ProxyNode] {
  let nodes : Array[ProxyNode] = []
  for line in lines {
    if line.section != "proxy" {
      continue
    }
    match split_definition(line.text) {
      Some((name, rest)) => {
        let kind = match rest.split_once(",") {
          Some((first, _)) => trim_part(first.to_owned()).to_lower()
          None => trim_part(rest).to_lower()
        }
        if !name.is_empty() {
          nodes.push({ name, kind, no: line.no, })
        }
      }
      None => ()
    }
  }
  nodes
}

///|
/// 已知的策略组类型。类型乱写（如 selct）时组归类未知并报 SIM-11，
/// 不按 select 猜。
fn is_known_group_kind(kind : String) -> Bool {
  match kind {
    "select"
    | "url-test"
    | "fallback"
    | "load-balance"
    | "smart"
    | "relay"
    | "subnet"
    | "ssid"
    | "external" => true
    _ => false
  }
}

///|
/// 已知的节点类型。类型乱写时节点归类未知并报 SIM-11，不当代理。
fn is_known_node_kind(kind : String) -> Bool {
  match kind {
    "direct"
    | "reject"
    | "reject-drop"
    | "reject-no-drop"
    | "reject-tinygif"
    | "ss"
    | "ssr"
    | "shadowsocks"
    | "vmess"
    | "vless"
    | "trojan"
    | "http"
    | "https"
    | "socks5"
    | "socks5-tls"
    | "hysteria"
    | "hysteria2"
    | "tuic"
    | "wireguard"
    | "ssh"
    | "snell"
    | "anytls"
    | "mieru"
    | "juicity"
    | "external"
    | "underlying-proxy" => true
    _ => false
  }
}

///|
/// REJECT 变体白名单（不用前缀匹配，REJECTXYZ 之类不是拒绝策略）。
fn is_reject_policy(upper : String) -> Bool {
  upper == "REJECT" ||
  upper == "REJECT-DROP" ||
  upper == "REJECT-NO-DROP" ||
  upper == "REJECT-TINYGIF"
}

///|
/// 策略归类器：组/节点名索引（HashMap，查找 O(1)）+ 归类结果记忆化。
/// 深层/菱形嵌套组只算一遍，不平方/指数爆炸；成环路径的结果不进缓存
/// （依赖访问栈，换个入口结论可能不同）。
pub struct PolicyClassifier {
  groups : Array[ProxyGroup]
  nodes : Array[ProxyNode]
  group_index : @hashmap.HashMap[String, Int32]
  node_index : @hashmap.HashMap[String, Int32]
  group_count : @hashmap.HashMap[String, Int32]
  node_count : @hashmap.HashMap[String, Int32]
  cache : @hashmap.HashMap[String, (String, String, Bool, String)]
  visiting : @hashmap.HashMap[String, Bool]
}

///|
pub fn policy_classifier(
  groups : Array[ProxyGroup],
  nodes : Array[ProxyNode],
) -> PolicyClassifier {
  let group_index : @hashmap.HashMap[String, Int32] = HashMap([])
  let group_count : @hashmap.HashMap[String, Int32] = HashMap([])
  let mut i = 0
  while i < groups.length() {
    let name = groups[i].name
    if group_index.get(name) is None {
      group_index[name] = i
    }
    group_count[name] = group_count.get_or_default(name, 0) + 1
    i += 1
  }
  let node_index : @hashmap.HashMap[String, Int32] = HashMap([])
  let node_count : @hashmap.HashMap[String, Int32] = HashMap([])
  i = 0
  while i < nodes.length() {
    let name = nodes[i].name
    if node_index.get(name) is None {
      node_index[name] = i
    }
    node_count[name] = node_count.get_or_default(name, 0) + 1
    i += 1
  }
  {
    groups,
    nodes,
    group_index,
    node_index,
    group_count,
    node_count,
    cache: HashMap([]),
    visiting: HashMap([]),
  }
}

///|
/// 用归类器判定策略：返回 (类别, 说明, 是否未定义)。
/// - DIRECT → DIRECT，REJECT 变体（白名单）→ REJECT；
/// - 策略组按成员递归判定：成员全 DIRECT（含嵌套组）→ DIRECT，
///   全已定义代理节点 → PROXY，全 REJECT → REJECT；DIRECT 与节点
///   混合（select 当前选择、url-test 测速结果）→ UNKNOWN；
///   成员动态注入、组为空、组类型无法识别、引用成环 → UNKNOWN；
/// - 成员名未在 [Proxy]/[Proxy Group] 定义（拼写错误）：整组
///   UNKNOWN 并标未定义（报 SIM-08），绝不当订阅节点算代理；
/// - [Proxy] 节点按类型判定，类型无法识别 → UNKNOWN；
/// - 同名重复定义（组/节点，或组与节点同名）→ UNKNOWN（报 SIM-11），
///   不猜 App 用哪一份；
/// - 规则直接引用的策略未定义 → UNKNOWN 并标未定义（报 SIM-08）。
pub fn classify_with(
  classifier : PolicyClassifier,
  policy : String,
) -> (String, String, Bool) {
  let (class, note, undefined, _, _) = classify_inner(classifier, policy)
  (class, note, undefined)
}

///|
/// 同 classify_with，多返回 UNKNOWN 的原因类别（definition/mixed，见
/// SimResult.policy_unknown_kind），诊断层据此决定报 SIM-07 还是
/// 交给定义层 SIM-11/12，不靠文案子串猜。
pub fn classify_with_kind(
  classifier : PolicyClassifier,
  policy : String,
) -> (String, String, Bool, String) {
  let (class, note, undefined, _, kind) = classify_inner(classifier, policy)
  (class, note, undefined, kind)
}

///|
/// 归类迭代栈帧：一个正在展开成员的策略组及聚合状态。
struct ClassifyFrame {
  policy : String
  group : ProxyGroup
  next : Int32
  all_direct : Bool
  all_proxy : Bool
  all_reject : Bool
  any_undefined : Bool
  any_unknown : Bool
  any_definition_unknown : Bool
  cacheable : Bool
}

///|
/// 叶子归类：不需要展开成员就能定的情形（DIRECT/REJECT/缓存/成环/
/// 重复定义/类型乱写/动态成员/空组/节点/未定义）返回 Some(结果)；
/// 需要展开成员的策略组返回 None 并把组放进展开槽。
/// 结果五元组：(类别, 说明, 是否未定义, 可缓存, UNKNOWN 原因类别)。
fn classify_leaf(
  classifier : PolicyClassifier,
  policy : String,
) -> ((String, String, Bool, Bool, String)?, ProxyGroup?) {
  let upper = policy.to_upper()
  if upper.is_empty() {
    return (
      Some(
        ("UNKNOWN", "规则没有写策略，无法判定", true, true, "mixed"),
      ),
      None,
    )
  }
  if upper == "DIRECT" {
    return (Some(("DIRECT", "策略 DIRECT，直连", false, true, "")), None)
  }
  if is_reject_policy(upper) {
    return (
      Some(("REJECT", "策略 " + policy + "，拒绝", false, true, "")),
      None,
    )
  }
  match classifier.cache.get(policy) {
    Some((class, note, undefined, kind)) =>
      return (Some((class, note, undefined, true, kind)), None)
    None => ()
  }
  if classifier.visiting.get_or_default(policy, false) {
    return (
      Some(
        (
          "UNKNOWN",
          "策略组 " + policy + " 引用成环，无法静态判定",
          false,
          false,
          "definition",
        ),
      ),
      None,
    )
  }
  let group_at = classifier.group_index.get(policy)
  let node_at = classifier.node_index.get(policy)
  match (group_at, node_at) {
    (Some(_), Some(_)) =>
      (
        Some(
          (
            "UNKNOWN",
            "策略 " +
            policy +
            " 同时定义为策略组和节点，同名重复定义，无法判定用哪一份",
            false,
            true,
            "definition",
          ),
        ),
        None,
      )
    (Some(gi), None) => {
      let group = classifier.groups[gi]
      if classifier.group_count.get_or_default(policy, 0) > 1 {
        (
          Some(
            (
              "UNKNOWN",
              "策略组 " +
              policy +
              " 重复定义了多次，无法判定 App 用哪一份",
              false,
              true,
              "definition",
            ),
          ),
          None,
        )
      } else if !is_known_group_kind(group.kind) {
        (
          Some(
            (
              "UNKNOWN",
              "策略组 " +
              policy +
              "（第 " +
              group.no.to_string() +
              " 行）类型「" +
              group.kind +
              "」无法识别（应为 select/url-test/fallback/load-balance 等），无法判定",
              false,
              true,
              "definition",
            ),
          ),
          None,
        )
      } else if group.has_dynamic_members {
        (
          Some(
            (
              "UNKNOWN",
              "策略组 " +
              policy +
              "（第 " +
              group.no.to_string() +
              " 行）成员由 policy-path/include-all-proxies/include-other-group " +
              "等动态注入，静态列不全，结果未知",
              false,
              true,
              "mixed",
            ),
          ),
          None,
        )
      } else if group.members.is_empty() {
        (
          Some(
            (
              "UNKNOWN",
              "策略组 " + policy + " 没有列出成员，无法静态判定",
              false,
              true,
              "mixed",
            ),
          ),
          None,
        )
      } else {
        (None, Some(group))
      }
    }
    (None, Some(ni)) => {
      let node = classifier.nodes[ni]
      let result = if classifier.node_count.get_or_default(policy, 0) > 1 {
        (
          "UNKNOWN",
          "节点 " +
          policy +
          " 重复定义了多次，无法判定 App 用哪一份",
          false,
          true,
          "definition",
        )
      } else if !is_known_node_kind(node.kind) {
        (
          "UNKNOWN",
          "节点 " +
          policy +
          "（第 " +
          node.no.to_string() +
          " 行）类型「" +
          node.kind +
          "」无法识别，无法判定",
          false,
          true,
          "definition",
        )
      } else if node.kind == "direct" {
        (
          "DIRECT",
          "节点 " + policy + " 类型 direct，直连",
          false,
          true,
          "",
        )
      } else if is_reject_policy(node.kind.to_upper()) {
        (
          "REJECT",
          "节点 " + policy + " 类型 " + node.kind + "，拒绝",
          false,
          true,
          "",
        )
      } else {
        (
          "PROXY",
          "节点 " + policy + " 类型 " + node.kind + "，走代理",
          false,
          true,
          "",
        )
      }
      (Some(result), None)
    }
    (None, None) =>
      (
        Some(
          (
            "UNKNOWN",
            "策略 " +
            policy +
            " 未在 [Proxy]/[Proxy Group] 中定义（拼写错误或引用了" +
            "不存在的组），真实 App 行为不可控",
            true,
            true,
            "mixed",
          ),
        ),
        None,
      )
  }
}

///|
/// 内部归类：显式栈迭代展开策略组成员，不递归——嵌套组再深也不爆栈
/// （递归版在约 8 万层嵌套时段错误）。多返回「可缓存」标记：子树里
/// 出现成环时不可缓存；和 UNKNOWN 原因类别（definition/mixed）。
fn classify_inner(
  classifier : PolicyClassifier,
  policy : String,
) -> (String, String, Bool, Bool, String) {
  let stack : Array[ClassifyFrame] = []
  let mut current = policy
  let mut delivered : (String, String, Bool, Bool, String)? = None
  while true {
    match delivered {
      None => {
        let (leaf, expand) = classify_leaf(classifier, current)
        match (leaf, expand) {
          (Some(result), _) => {
            if result.3 {
              classifier.cache[current] = (
                result.0,
                result.1,
                result.2,
                result.4,
              )
            }
            delivered = Some(result)
          }
          (None, Some(group)) => {
            classifier.visiting[current] = true
            stack.push({
              policy: current,
              group,
              next: 1,
              all_direct: true,
              all_proxy: true,
              all_reject: true,
              any_undefined: false,
              any_unknown: false,
              any_definition_unknown: false,
              cacheable: true,
            })
            current = group.members[0]
          }
          (None, None) =>
            delivered = Some(("UNKNOWN", "无法判定", false, true, "mixed"))
        }
      }
      Some(result) => {
        if stack.is_empty() {
          if result.3 {
            classifier.cache[policy] = (result.0, result.1, result.2, result.4)
          }
          return result
        }
        let frame = stack[stack.length() - 1]
        ignore(stack.pop())
        let (member_class, _, member_undefined, member_cacheable, member_kind) = result
        let updated : ClassifyFrame = {
          policy: frame.policy,
          group: frame.group,
          next: frame.next,
          all_direct: frame.all_direct && member_class == "DIRECT",
          all_proxy: frame.all_proxy && member_class == "PROXY",
          all_reject: frame.all_reject && member_class == "REJECT",
          any_undefined: frame.any_undefined || member_undefined,
          any_unknown: frame.any_unknown || member_class == "UNKNOWN",
          any_definition_unknown: frame.any_definition_unknown ||
          member_kind == "definition",
          cacheable: frame.cacheable && member_cacheable,
        }
        if updated.next < updated.group.members.length() {
          current = updated.group.members[updated.next]
          stack.push({
            policy: updated.policy,
            group: updated.group,
            next: updated.next + 1,
            all_direct: updated.all_direct,
            all_proxy: updated.all_proxy,
            all_reject: updated.all_reject,
            any_undefined: updated.any_undefined,
            any_unknown: updated.any_unknown,
            any_definition_unknown: updated.any_definition_unknown,
            cacheable: updated.cacheable,
          })
          delivered = None
        } else {
          classifier.visiting.remove(updated.policy)
          let group = updated.group
          let where_ = "策略组 " +
            updated.policy +
            "（第 " +
            group.no.to_string() +
            " 行，成员：" +
            join_names_cap(group.members, 10) +
            "）"
          let final_result = if updated.any_undefined {
            (
              "UNKNOWN",
              where_ +
              "有成员未在 [Proxy]/[Proxy Group] 定义（拼写错误？），" +
              "整组无法判定，不当代理",
              true,
              updated.cacheable,
              "mixed",
            )
          } else if updated.all_direct {
            (
              "DIRECT",
              where_ + "只含 DIRECT，实际为直连",
              false,
              updated.cacheable,
              "",
            )
          } else if updated.all_proxy {
            (
              "PROXY",
              where_ + "只含代理节点，实际走代理",
              false,
              updated.cacheable,
              "",
            )
          } else if updated.all_reject {
            (
              "REJECT",
              where_ + "只含 REJECT，实际为拒绝",
              false,
              updated.cacheable,
              "",
            )
          } else if updated.any_unknown {
            (
              "UNKNOWN",
              where_ +
              "成员含静态未知结果（引用成环/类型或重复定义问题/混合选择/" +
              "动态成员等），静态无法判定",
              false,
              updated.cacheable,
              if updated.any_definition_unknown {
                "definition"
              } else {
                "mixed"
              },
            )
          } else {
            let how = if group.kind == "select" {
              "取决于当前手动选择（select）"
            } else {
              "取决于自动选择结果（" + group.kind + "）"
            }
            (
              "UNKNOWN",
              where_ +
              "混合了直连/代理等成员，" +
              how +
              "，静态无法判定",
              false,
              updated.cacheable,
              "mixed",
            )
          }
          if final_result.3 {
            classifier.cache[updated.policy] = (
              final_result.0,
              final_result.1,
              final_result.2,
              final_result.4,
            )
          }
          delivered = Some(final_result)
        }
      }
    }
  }
  ("UNKNOWN", "无法判定", false, true, "mixed")
}

///|
/// 策略归类（一次性版，内部建索引；批量判定请用 policy_classifier +
/// classify_with 复用索引与缓存）。
pub fn classify_policy(
  policy : String,
  groups : Array[ProxyGroup],
  nodes : Array[ProxyNode],
) -> (String, String, Bool) {
  classify_with(policy_classifier(groups, nodes), policy)
}

///|
/// 策略归类（无组/节点上下文的简版，保留兼容）：DIRECT 直连、
/// REJECT 变体拒绝、其余未知。模拟主流程用 classify_with。
pub fn policy_class(policy : String) -> String {
  classify_policy(policy, [], []).0
}

///|
fn chars_of(s : String) -> Array[Char] {
  let out : Array[Char] = []
  for c in s {
    out.push(c)
  }
  out
}

///|
/// 通配符匹配：`*` 匹配任意长度（含空），其余字符逐字匹配。
/// 经典双指针 + 回溯实现，用于 DOMAIN-WILDCARD。
pub fn wildcard_match(pattern : String, text : String) -> Bool {
  let p = chars_of(pattern)
  let t = chars_of(text)
  let mut pi = 0
  let mut ti = 0
  let mut star = -1
  let mut retry = 0
  while ti < t.length() {
    if pi < p.length() && p[pi] == t[ti] {
      pi += 1
      ti += 1
    } else if pi < p.length() && p[pi] == '*' {
      star = pi
      retry = ti
      pi += 1
    } else if star >= 0 {
      pi = star + 1
      retry += 1
      ti = retry
    } else {
      return false
    }
  }
  while pi < p.length() && p[pi] == '*' {
    pi += 1
  }
  pi == p.length()
}

///|
fn parse_ipv4(s : String) -> Int64 {
  let parts : Array[String] = []
  for part in s.split(".") {
    parts.push(part.to_owned())
  }
  if parts.length() != 4 {
    return -1L
  }
  let mut value = 0L
  for part in parts {
    let text = trim_part(part)
    if text.is_empty() || text.length() > 3 {
      return -1L
    }
    let mut octet = 0L
    for c in text {
      if c < '0' || c > '9' {
        return -1L
      }
      octet = octet * 10L + (c.to_int() - '0'.to_int()).to_int64()
    }
    if octet > 255L {
      return -1L
    }
    value = value * 256L + octet
  }
  value
}

///|
/// IPv4 CIDR 匹配，如 192.168.0.0/16。解析失败返回 false。
pub fn cidr_match(cidr : String, ip : String) -> Bool {
  match cidr.split_once("/") {
    Some((network, prefix_text)) => {
      let net = parse_ipv4(trim_part(network.to_owned()))
      let addr = parse_ipv4(ip)
      let prefix_text_trimmed = trim_part(prefix_text.to_owned())
      let mut prefix = 0
      let mut prefix_ok = !prefix_text_trimmed.is_empty()
      for c in prefix_text_trimmed {
        if c < '0' || c > '9' {
          prefix_ok = false
        } else {
          prefix = prefix * 10 + (c.to_int() - '0'.to_int())
        }
      }
      if !prefix_ok {
        prefix = -1
      }
      if net < 0L || addr < 0L || prefix < 0 || prefix > 32 {
        false
      } else if prefix == 0 {
        true
      } else {
        let shift = 32 - prefix
        net >> shift == addr >> shift
      }
    }
    None => false
  }
}

///|
/// 规则是否带 no-resolve 参数。
fn has_no_resolve(rule : Rule) -> Bool {
  for option in rule.options {
    if option == "no-resolve" {
      return true
    }
  }
  false
}

///|
/// 规则的未知参数（no-resolve 之外一律未知：extended-matching、
/// pre-matching 会改变匹配语义，本地没建模；不认识的参数同理）。
/// 唯一例外：FINAL 的 dns-failed（Surge）只决定 DNS 失败时的兜底
/// 行为，不改变 FINAL 本身的首条命中判定，按已知参数处理。
/// 返回第一个未知参数名，没有则空串。带未知参数的规则判未知。
pub fn unknown_option(rule : Rule) -> String {
  for option in rule.options {
    if option != "no-resolve" &&
      !(rule.kind == "FINAL" && option == "dns-failed") {
      return option
    }
  }
  ""
}

///|
/// 规则是否可确定判定（格式正常且无未知参数）。静态检查拿它当
/// 「拦截/覆盖」证据前先过这一关。
pub fn rule_deterministic(rule : Rule) -> Bool {
  rule.format_problem.is_empty() && unknown_option(rule).is_empty()
}

///|
/// 未知规则的原因说明（按类型/参数分文案，SIM-05 用）。
fn uncertain_reason(rule : Rule) -> String {
  if !rule.format_problem.is_empty() {
    return rule.kind +
      " 规则格式可疑（" +
      rule.format_problem +
      "），真实 App 可能报错或忽略"
  }
  let opt = unknown_option(rule)
  if !opt.is_empty() {
    return rule.kind +
      " 规则带未建模参数 " +
      opt +
      "（如 extended-matching 会改变匹配语义）"
  }
  match rule.kind {
    "RULE-SET" => "RULE-SET 是远程规则集，本地无法展开"
    "IP-CIDR" | "IP-CIDR6" | "GEOIP" =>
      rule.kind +
      " 不带 no-resolve，要等域名解析成 IP 后才判定，解析结果静态不可知"
    "AND" | "OR" | "NOT" => "逻辑规则子条件本地不展开"
    "SRC-PORT" => "SRC-PORT 源端口是随机临时端口，静态不可知"
    "PROTOCOL" =>
      "PROTOCOL," +
      rule.pattern +
      " 单独使用在 Shadowrocket 无效（只能嵌套在 AND/OR 逻辑规则里），" +
      "Surge 可单独使用，静态无法确认当前 App 是否生效"
    _ => rule.kind + " 规则类型本地不建模"
  }
}

///|
/// 单条规则对一个域名的判定：Some(true) 确定命中，Some(false) 确定不命中，
/// None 本地无法判定（RULE-SET 远程集、需解析的 IP/GEOIP 规则、逻辑规则等）。
///
/// IP 类规则（IP-CIDR / IP-CIDR6 / GEOIP）对域名探针的语义
/// （Shadowrocket / Surge 一致）：
/// - 带 no-resolve：域名请求直接跳过这条规则（只对 IP 请求生效），
///   确定不命中；
/// - 不带 no-resolve：会先把域名解析成 IP 再判定，解析到哪个 IP
///   静态不可知——这条规则可能优先命中后面的域名规则，结果未知，
///   不能跳过假装它不存在。
/// 域名模式规范化：去前导点（.baidu.com）和尾随点（baidu.com.）。
fn normalize_domain_pattern(pattern : String) -> String {
  let mut out = pattern
  while out.has_prefix(".") {
    out = out[1:].to_owned()
  }
  while out.has_suffix(".") && out.length() > 1 {
    out = out[:out.length() - 1].to_owned()
  }
  out
}

///|
/// 端口模式是否覆盖目标端口：单端口 `3478` 或区间 `19302-19309`。
fn port_match(pattern : String, port : Int32) -> Bool {
  if !port_pattern_problem(pattern).is_empty() {
    return false
  }
  let text = trim_part(pattern)
  match text.split_once("-") {
    Some((lo_text, hi_text)) => {
      let lo = parse_port(lo_text.to_owned())
      let hi = parse_port(hi_text.to_owned())
      port >= lo && port <= hi
    }
    None => parse_port(text) == port
  }
}

///|
/// 端口模式的 (下限, 上限)，非法返回 (-1, -1)。
fn port_range(pattern : String) -> (Int32, Int32) {
  if !port_pattern_problem(pattern).is_empty() {
    return (-1, -1)
  }
  let text = trim_part(pattern)
  match text.split_once("-") {
    Some((lo_text, hi_text)) =>
      (parse_port(lo_text.to_owned()), parse_port(hi_text.to_owned()))
    None => {
      let port = parse_port(text)
      (port, port)
    }
  }
}

///|
fn rule_verdict(rule : Rule, probe : Probe) -> Bool? {
  // 格式可疑 / 带未知参数：判未知，不静默跳过、不当全匹配。
  if !rule.format_problem.is_empty() || !unknown_option(rule).is_empty() {
    return None
  }
  let domain = normalize_domain_pattern(trim_part(probe.domain.to_lower()))
  let pattern = normalize_domain_pattern(rule.pattern.to_lower())
  match rule.kind {
    "DOMAIN" => Some(domain == pattern)
    "DOMAIN-SUFFIX" =>
      Some(domain == pattern || domain.has_suffix("." + pattern))
    "DOMAIN-KEYWORD" => Some(domain.contains(pattern))
    "DOMAIN-WILDCARD" => Some(wildcard_match(pattern, domain))
    "FINAL" => Some(true)
    "IP-CIDR" => {
      let addr = parse_ipv4(domain)
      if addr >= 0L {
        Some(cidr_match(rule.pattern, domain))
      } else if has_no_resolve(rule) {
        Some(false)
      } else {
        None
      }
    }
    "IP-CIDR6" | "GEOIP" =>
      if has_no_resolve(rule) && parse_ipv4(domain) < 0L {
        Some(false)
      } else {
        // GEOIP 要查解析后 IP 的归属地（本地无数据库）、IP-CIDR6 要
        // 解析出 IPv6 地址，都静态不可知。
        None
      }
    // 端口规则按探针的流量假设真实判定（普通探针 TCP/443，
    // STUN 探针 UDP/3478）：排在域名规则前的 DEST-PORT,3478,REJECT
    // 对 STUN 探针就是确定命中，不跳过。
    "DST-PORT" | "DEST-PORT" => Some(port_match(rule.pattern, probe.port))
    // 源端口是随机临时端口，静态不可知。
    "SRC-PORT" => None
    // PROTOCOL 单独使用：Shadowrocket 不支持（只能嵌套在 AND/OR
    // 逻辑规则里，单独写会被忽略），Surge 可单独使用。静态无法确认
    // 当前 App 是否生效，判未知——绝不把 PROTOCOL,UDP,REJECT 当成
    // 确定的 UDP 拦截给 WebRTC 假保证。
    "PROTOCOL" => None
    _ => None
  }
}

///|
/// 对单个探针做首条命中模拟：按规则顺序走，第一条确定命中的规则决定
/// 策略（策略组按成员递归归类）；途中遇到的未知规则（RULE-SET、需解析
/// 的 IP/GEOIP）记下第一条，作为「可能优先命中」的不确定性证据。
pub fn simulate_probe(
  rules : Array[Rule],
  groups : Array[ProxyGroup],
  nodes : Array[ProxyNode],
  probe : Probe,
) -> SimResult {
  simulate_probe_with(rules, policy_classifier(groups, nodes), probe)
}

///|
/// 同 simulate_probe，但复用归类器（索引+缓存），批量探针用。
pub fn simulate_probe_with(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  probe : Probe,
) -> SimResult {
  let mut uncertain_no = 0
  let mut uncertain_raw = ""
  let mut uncertain_kind = ""
  for rule in rules {
    match rule_verdict(rule, probe) {
      Some(true) => {
        let (class, note, undefined, unknown_kind) = classify_with_kind(
          classifier,
          rule.policy,
        )
        return {
          domain: probe.domain,
          expect: probe.expect,
          label: probe.label,
          hit_no: rule.no,
          hit_raw: rule.raw,
          policy: rule.policy,
          policy_class: class,
          policy_note: note,
          policy_undefined: undefined,
          policy_unknown_kind: unknown_kind,
          uncertain_no,
          uncertain_raw,
          uncertain_kind,
        }
      }
      Some(false) => ()
      None =>
        if uncertain_no == 0 {
          uncertain_no = rule.no
          uncertain_raw = rule.raw
          uncertain_kind = uncertain_reason(rule)
        }
    }
  }
  {
    domain: probe.domain,
    expect: probe.expect,
    label: probe.label,
    hit_no: 0,
    hit_raw: "",
    policy: "",
    policy_class: "UNKNOWN",
    policy_note: "没有任何规则命中",
    policy_undefined: false,
    policy_unknown_kind: "",
    uncertain_no,
    uncertain_raw,
    uncertain_kind,
  }
}

///|
/// 对全部内置探针跑模拟（解析 [Rule] + [Proxy Group] + [Proxy]）。
pub fn simulate_all(content : String) -> Array[SimResult] {
  simulate_with_probes(content, builtin_probes())
}

///|
/// 对指定探针跑模拟（内置探针 + 用户 --probe 自定义探针）。
pub fn simulate_with_probes(
  content : String,
  probes : Array[Probe],
) -> Array[SimResult] {
  let lines = parse_lines(content)
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let results : Array[SimResult] = []
  for probe in probes {
    results.push(simulate_probe_with(rules, classifier, probe))
  }
  results
}

///|
/// 两个候选下标取更早的一个（-1 表示无候选）。
fn earlier_index(current : Int32, candidate : Int32) -> Int32 {
  if candidate >= 0 && (current < 0 || candidate < current) {
    candidate
  } else {
    current
  }
}

///|
/// 精确重复遮蔽只对「模式被完整捕获、语义已知」的规则类型成立：
/// AND/OR/NOT 的子条件不展开（模式为空），URL-REGEX 的正则可含
/// 逗号会被拆段截断，未知类型 App 可能整行忽略——这些同名同模式
/// 不能证明后者永远命中不到，不进精确索引（真实懒人配置里十几条
/// AND 规则曾被互报遮蔽）。
fn is_exact_shadow_kind(kind : String) -> Bool {
  match kind {
    "DOMAIN"
    | "DOMAIN-SUFFIX"
    | "DOMAIN-KEYWORD"
    | "DOMAIN-WILDCARD"
    | "IP-CIDR"
    | "IP-CIDR6"
    | "GEOIP"
    | "DST-PORT"
    | "DEST-PORT"
    | "SRC-PORT"
    | "SRC-IP"
    | "IP-ASN"
    | "RULE-SET"
    | "DOMAIN-SET"
    | "USER-AGENT"
    | "PROCESS-NAME"
    | "SCRIPT" => true
    _ => false
  }
}

///|
/// 遮蔽索引：对每条规则算出「最早完全遮蔽它的前置规则下标」，-1 表示
/// 没有（可达）。只判断能本地证明的情形：完全重复、关键词包含、
/// 后缀包含、`*.后缀` 通配覆盖子域、端口区间包含；FINAL 之后的规则
/// 遮蔽者记为 FINAL。格式可疑/带未知参数的规则不算遮蔽者（判定不
/// 确定）。用 HashMap 索引（精确/后缀/通配/关键词子串/端口线段树），
/// 万行配置近线性，不做两两比较。`*.baidu.com` 不匹配裸域，不误报
/// 遮蔽 `DOMAIN-SUFFIX,baidu.com`。
pub fn compute_shadowers(rules : Array[Rule]) -> Array[Int32] {
  let shadowers : Array[Int32] = []
  let exact : @hashmap.HashMap[String, Int32] = HashMap([])
  let suffix_map : @hashmap.HashMap[String, Int32] = HashMap([])
  let wildcard_map : @hashmap.HashMap[String, Int32] = HashMap([])
  let keyword_map : @hashmap.HashMap[String, Int32] = HashMap([])
  let keyword_lengths : Array[Bool] = Array::make(256, false)
  // 端口区间线段树：叶子按区间下限存最大上限及对应规则下标，
  // 查询下限 <= L 的前缀最大值，判断是否有区间完全包含 [L, H]。
  let seg_size = 65536
  let seg_hi : Array[Int32] = Array::make(seg_size * 2, -1)
  let seg_idx : Array[Int32] = Array::make(seg_size * 2, -1)
  let mut final_idx = -1
  let mut idx = 0
  while idx < rules.length() {
    let rule = rules[idx]
    if final_idx >= 0 {
      shadowers.push(final_idx)
      idx += 1
      continue
    }
    let pattern = normalize_domain_pattern(rule.pattern.to_lower())
    let mut best = -1
    // IP 类规则的 no-resolve 改变匹配语义：带 no-resolve 的在前不能
    // 遮蔽不带的（后者对域名请求仍可能解析后命中）；不带的在前能
    // 遮蔽带的（同 CIDR 对 IP 请求先命中）。精确索引按此分键。
    let is_ip_kind = rule.kind == "IP-CIDR" ||
      rule.kind == "IP-CIDR6" ||
      rule.kind == "GEOIP"
    let exact_flag = if is_ip_kind && has_no_resolve(rule) {
      "nr"
    } else {
      "plain"
    }
    match exact.get(rule.kind + "\n" + pattern + "\n" + exact_flag) {
      Some(c) =>
        if is_exact_shadow_kind(rule.kind) {
          best = earlier_index(best, c)
        }
      None => ()
    }
    if exact_flag == "nr" && is_exact_shadow_kind(rule.kind) {
      match exact.get(rule.kind + "\n" + pattern + "\nplain") {
        Some(c) => best = earlier_index(best, c)
        None => ()
      }
    }
    let is_domain_rule = rule.kind == "DOMAIN" ||
      rule.kind == "DOMAIN-SUFFIX" ||
      rule.kind == "DOMAIN-KEYWORD" ||
      rule.kind == "DOMAIN-WILDCARD"
    if is_domain_rule {
      // 关键词遮蔽：前置关键词是本模式的子串。只枚举已出现关键词的
      // 长度对应的子串，避免 O(L^2) 全枚举。
      let mut len = 1
      while len <= pattern.length() && len < 256 {
        if keyword_lengths[len] {
          let mut start = 0
          while start + len <= pattern.length() {
            match keyword_map.get(pattern[start:start + len].to_owned()) {
              Some(c) => best = earlier_index(best, c)
              None => ()
            }
            start += 1
          }
        }
        len += 1
      }
      if rule.kind == "DOMAIN" || rule.kind == "DOMAIN-SUFFIX" {
        // 后缀遮蔽：本模式本身及各级父后缀；通配遮蔽：严格父后缀
        // （*.baidu.com 只覆盖子域，不覆盖裸域 baidu.com）。
        match suffix_map.get(pattern) {
          Some(c) => best = earlier_index(best, c)
          None => ()
        }
        let chars = chars_of(pattern)
        let mut i = 0
        while i < chars.length() {
          if chars[i] == '.' {
            let parent = pattern[i + 1:].to_owned()
            match suffix_map.get(parent) {
              Some(c) => best = earlier_index(best, c)
              None => ()
            }
            match wildcard_map.get(parent) {
              Some(c) => best = earlier_index(best, c)
              None => ()
            }
          }
          i += 1
        }
      }
      if rule.kind == "DOMAIN-WILDCARD" && pattern.has_prefix("*.") {
        let base = pattern[2:].to_owned()
        match suffix_map.get(base) {
          Some(c) => best = earlier_index(best, c)
          None => ()
        }
        match wildcard_map.get(base) {
          Some(c) => best = earlier_index(best, c)
          None => ()
        }
        let chars = chars_of(base)
        let mut i = 0
        while i < chars.length() {
          if chars[i] == '.' {
            let parent = base[i + 1:].to_owned()
            match suffix_map.get(parent) {
              Some(c) => best = earlier_index(best, c)
              None => ()
            }
            match wildcard_map.get(parent) {
              Some(c) => best = earlier_index(best, c)
              None => ()
            }
          }
          i += 1
        }
      }
    }
    if rule.kind == "DST-PORT" || rule.kind == "DEST-PORT" {
      let (lo, hi) = port_range(rule.pattern)
      if lo >= 1 {
        // 查询下限 <= lo 的区间里上限最大者
        let mut l = seg_size
        let mut r = seg_size + lo + 1
        let mut best_hi = -1
        let mut best_port_idx = -1
        while l < r {
          if l % 2 == 1 {
            if seg_hi[l] > best_hi {
              best_hi = seg_hi[l]
              best_port_idx = seg_idx[l]
            }
            l += 1
          }
          if r % 2 == 1 {
            r -= 1
            if seg_hi[r] > best_hi {
              best_hi = seg_hi[r]
              best_port_idx = seg_idx[r]
            }
          }
          l /= 2
          r /= 2
        }
        if best_hi >= hi {
          best = earlier_index(best, best_port_idx)
        }
      }
    }
    shadowers.push(best)
    // 入索引：只有可确定判定的规则才能遮蔽别人
    if rule_deterministic(rule) {
      let exact_key = rule.kind + "\n" + pattern + "\n" + exact_flag
      if is_exact_shadow_kind(rule.kind) && exact.get(exact_key) is None {
        exact[exact_key] = idx
      }
      if rule.kind == "DOMAIN-SUFFIX" && suffix_map.get(pattern) is None {
        suffix_map[pattern] = idx
      }
      if rule.kind == "DOMAIN-WILDCARD" && pattern.has_prefix("*.") {
        let base = pattern[2:].to_owned()
        if wildcard_map.get(base) is None {
          wildcard_map[base] = idx
        }
      }
      if rule.kind == "DOMAIN-KEYWORD" && !pattern.is_empty() {
        if keyword_map.get(pattern) is None {
          keyword_map[pattern] = idx
        }
        if pattern.length() < 256 {
          keyword_lengths[pattern.length()] = true
        }
      }
      if rule.kind == "DST-PORT" || rule.kind == "DEST-PORT" {
        let (lo, hi) = port_range(rule.pattern)
        if lo >= 1 {
          let mut pos = seg_size + lo
          if hi > seg_hi[pos] {
            seg_hi[pos] = hi
            seg_idx[pos] = idx
            pos /= 2
            while pos >= 1 {
              let left = pos * 2
              let right = left + 1
              if seg_hi[left] >= seg_hi[right] {
                seg_hi[pos] = seg_hi[left]
                seg_idx[pos] = seg_idx[left]
              } else {
                seg_hi[pos] = seg_hi[right]
                seg_idx[pos] = seg_idx[right]
              }
              if pos == 1 {
                break
              }
              pos /= 2
            }
          }
        }
      }
      if rule.kind == "FINAL" && final_idx < 0 {
        final_idx = idx
      }
    }
    idx += 1
  }
  shadowers
}

///|
/// 规则是否可达：不在 FINAL 之后、且不被前置规则完全遮蔽。
pub fn rule_reachable_at(shadowers : Array[Int32], idx : Int32) -> Bool {
  shadowers[idx] < 0
}

///|
/// 跟随遮蔽链到真正生效的那条规则下标（遮蔽者本身可能又被遮蔽）。
pub fn effective_shadower(shadowers : Array[Int32], idx : Int32) -> Int32 {
  let mut current = shadowers[idx]
  while current >= 0 && shadowers[current] >= 0 {
    current = shadowers[current]
  }
  current
}

///|
/// 候选规则 idx 是否提供了 class 类别的有效覆盖：它自己可达且策略
/// 归类为 class；或它被遮蔽、但真正生效的遮蔽者策略归类为 class
/// （如 DOMAIN-KEYWORD,com,REJECT 在前，STUN 域名实际已被拒绝）。
/// 静态检查（RTC/RTE）统一用这个口径，不被 FINAL 后/被遮蔽的规则骗过。
pub fn rule_covers_class(
  rules : Array[Rule],
  shadowers : Array[Int32],
  idx : Int32,
  classifier : PolicyClassifier,
  class : String,
) -> Bool {
  let shadower = effective_shadower(shadowers, idx)
  if shadower >= 0 {
    // FINAL 之后一律不算数：候选规则不可达，FINAL 的策略另由
    // RTE-04/模拟诊断报告，不能冒充显式拦截/覆盖规则。
    if rules[shadower].kind == "FINAL" {
      return false
    }
    return classify_with(classifier, rules[shadower].policy).0 == class
  }
  if !rule_deterministic(rules[idx]) {
    return false
  }
  classify_with(classifier, rules[idx].policy).0 == class
}

///|
/// 第一条可确定判定的 FINAL 规则下标，没有则 -1。格式可疑/带未知
/// 参数的 FINAL 不算兜底屏障（判定未知，后面的规则仍可能命中）。
pub fn first_final_index(rules : Array[Rule]) -> Int32 {
  let mut i = 0
  while i < rules.length() {
    if rules[i].kind == "FINAL" && rule_deterministic(rules[i]) {
      return i
    }
    i += 1
  }
  -1
}

///|
/// 名称列表拼接，超过 cap 个截断并注明总数（报告不被万行配置刷屏）。
fn join_names_cap(names : Array[String], cap : Int32) -> String {
  let mut out = ""
  let mut i = 0
  while i < names.length() && i < cap {
    if !out.is_empty() {
      out += "、"
    }
    out += names[i]
    i += 1
  }
  if names.length() > cap {
    out += " 等共 " + names.length().to_string() + " 个"
  }
  out
}

///|
/// 定义层诊断（与探针无关，整份配置扫一遍）：
/// SIM-08 策略组成员未定义（拼写错误，整组判未知不当代理）
/// SIM-11 组/节点类型无法识别、同名重复定义（组/节点/组与节点同名）
/// SIM-12 策略组引用成环（单独文案，列出环上及受影响的组）
/// 发现条数封顶聚合，万行配置不刷屏。
fn check_definitions(
  groups : Array[ProxyGroup],
  nodes : Array[ProxyNode],
  classifier : PolicyClassifier,
) -> Array[Finding] {
  let findings : Array[Finding] = []
  let mut total = 0
  let cap = 20
  // 重复定义：同名组、同名节点、组与节点同名
  let seen_groups : @hashmap.HashMap[String, Int32] = HashMap([])
  let reported : @hashmap.HashMap[String, Bool] = HashMap([])
  for group in groups {
    match seen_groups.get(group.name) {
      Some(first_no) =>
        if !reported.get_or_default("g:" + group.name, false) {
          reported["g:" + group.name] = true
          total += 1
          if findings.length() < cap {
            findings.push(
              finding(
                "SIM-11",
                "警告",
                group.no,
                "策略组 " +
                group.name +
                " 重复定义（第 " +
                first_no.to_string() +
                " 行和第 " +
                group.no.to_string() +
                " 行），无法判定 App 用哪一份，相关策略判未知",
                "删掉重复的 " + group.name + " 定义，只保留一份",
              ),
            )
          }
        }
      None => seen_groups[group.name] = group.no
    }
    if classifier.node_index.get(group.name) is Some(_) &&
      !reported.get_or_default("x:" + group.name, false) {
      reported["x:" + group.name] = true
      total += 1
      if findings.length() < cap {
        findings.push(
          finding(
            "SIM-11",
            "警告",
            group.no,
            "策略 " +
            group.name +
            " 同时定义为策略组和节点，同名重复定义，相关策略判未知",
            "给策略组或节点改名，避免同名",
          ),
        )
      }
    }
  }
  let seen_nodes : @hashmap.HashMap[String, Int32] = HashMap([])
  for node in nodes {
    match seen_nodes.get(node.name) {
      Some(first_no) =>
        if !reported.get_or_default("n:" + node.name, false) {
          reported["n:" + node.name] = true
          total += 1
          if findings.length() < cap {
            findings.push(
              finding(
                "SIM-11",
                "警告",
                node.no,
                "节点 " +
                node.name +
                " 重复定义（第 " +
                first_no.to_string() +
                " 行和第 " +
                node.no.to_string() +
                " 行），无法判定 App 用哪一份，相关策略判未知",
                "删掉重复的 " + node.name + " 定义，只保留一份",
              ),
            )
          }
        }
      None => seen_nodes[node.name] = node.no
    }
  }
  // 类型无法识别
  for group in groups {
    if !is_known_group_kind(group.kind) {
      total += 1
      if findings.length() < cap {
        findings.push(
          finding(
            "SIM-11",
            "警告",
            group.no,
            "策略组 " +
            group.name +
            " 类型「" +
            group.kind +
            "」无法识别（应为 select/url-test/fallback/load-balance 等），整组判未知",
            "把 " + group.name + " 的类型改成 select 等合法类型",
          ),
        )
      }
    }
  }
  for node in nodes {
    if !is_known_node_kind(node.kind) {
      total += 1
      if findings.length() < cap {
        findings.push(
          finding(
            "SIM-11",
            "警告",
            node.no,
            "节点 " +
            node.name +
            " 类型「" +
            node.kind +
            "」无法识别，相关策略判未知，不当代理",
            "检查 " +
            node.name +
            " 的节点类型拼写（如 ss/vmess/trojan）",
          ),
        )
      }
    }
  }
  // 成员未定义（拼写错误）：整组判未知，报 SIM-08
  for group in groups {
    let undefined_members : Array[String] = []
    for member_name in group.members {
      let upper = member_name.to_upper()
      if upper == "DIRECT" || is_reject_policy(upper) {
        continue
      }
      if classifier.group_index.get(member_name) is None &&
        classifier.node_index.get(member_name) is None {
        undefined_members.push(member_name)
      }
    }
    if !undefined_members.is_empty() {
      total += 1
      if findings.length() < cap {
        findings.push(
          finding(
            "SIM-08",
            "警告",
            group.no,
            "策略组 " +
            group.name +
            "（第 " +
            group.no.to_string() +
            " 行）有成员未在 [Proxy]/[Proxy Group] 定义：" +
            join_names_cap(undefined_members, 10) +
            "（拼写错误？），整组判未知，工具不把未定义成员当代理节点",
            "检查成员名拼写，或在 [Proxy] 里补上该节点的定义",
          ),
        )
      }
    }
  }
  // 引用成环：迭代 DFS 染色找环上节点，再沿反向边找受影响的组
  let cycle_names = find_cycle_groups(groups, classifier)
  if !cycle_names.is_empty() {
    total += 1
    if findings.length() < cap {
      findings.push(
        finding(
          "SIM-12",
          "警告",
          0,
          "策略组引用成环：" +
          join_names_cap(cycle_names, 10) +
          "，环上及引用它们的组无法静态判定，判未知",
          "打破循环引用，让策略组最终落到 DIRECT/REJECT/已定义节点上",
        ),
      )
    }
  }
  if total > findings.length() {
    findings.push(
      finding(
        "SIM-11",
        "提示",
        0,
        "定义层问题共 " +
        total.to_string() +
        " 条，以上只列前 " +
        cap.to_string() +
        " 条，其余已聚合截断",
        "先修上面列出的定义问题，再重新体检看剩余项",
      ),
    )
  }
  findings
}

///|
/// 找引用成环的策略组（含引用环上组的受影响组）。迭代 DFS 染色，
/// O(组数+成员数)，深层嵌套不递归爆栈、不平方。
fn find_cycle_groups(
  groups : Array[ProxyGroup],
  classifier : PolicyClassifier,
) -> Array[String] {
  // 邻接：组名 -> 成员中的组名（只取每组第一份定义）
  let adjacency : @hashmap.HashMap[String, Array[String]] = HashMap([])
  let reverse : @hashmap.HashMap[String, Array[String]] = HashMap([])
  let names : Array[String] = []
  for group in groups {
    if adjacency.get(group.name) is Some(_) {
      continue
    }
    let edges : Array[String] = []
    for member_name in group.members {
      if classifier.group_index.get(member_name) is Some(_) {
        edges.push(member_name)
        match reverse.get(member_name) {
          Some(list) => list.push(group.name)
          None => reverse[member_name] = [group.name]
        }
      }
    }
    adjacency[group.name] = edges
    names.push(group.name)
  }
  // 0 未访 / 1 在栈上 / 2 已完成
  let color : @hashmap.HashMap[String, Int32] = HashMap([])
  let in_cycle : @hashmap.HashMap[String, Bool] = HashMap([])
  for root in names {
    if color.get_or_default(root, 0) != 0 {
      continue
    }
    let stack : Array[String] = [root]
    let child_at : Array[Int32] = [0]
    color[root] = 1
    while !stack.is_empty() {
      let top = stack[stack.length() - 1]
      let edges = match adjacency.get(top) {
        Some(list) => list
        None => []
      }
      let at = child_at[child_at.length() - 1]
      if at >= edges.length() {
        color[top] = 2
        ignore(stack.pop())
        ignore(child_at.pop())
        continue
      }
      child_at[child_at.length() - 1] = at + 1
      let next = edges[at]
      let next_color = color.get_or_default(next, 0)
      if next_color == 1 {
        // 栈上从 next 到栈顶都是环上节点
        let mut i = stack.length() - 1
        while i >= 0 {
          in_cycle[stack[i]] = true
          if stack[i] == next {
            break
          }
          i -= 1
        }
      } else if next_color == 0 {
        color[next] = 1
        stack.push(next)
        child_at.push(0)
      }
    }
  }
  if in_cycle.is_empty() {
    return []
  }
  // 受影响：沿反向边 BFS，引用环上组的组同样判未知
  let affected : @hashmap.HashMap[String, Bool] = HashMap([])
  let queue : Array[String] = []
  for name in names {
    if in_cycle.get_or_default(name, false) {
      affected[name] = true
      queue.push(name)
    }
  }
  let mut head = 0
  while head < queue.length() {
    let current = queue[head]
    head += 1
    match reverse.get(current) {
      Some(parents) =>
        for parent in parents {
          if !affected.get_or_default(parent, false) {
            affected[parent] = true
            queue.push(parent)
          }
        }
      None => ()
    }
  }
  let result : Array[String] = []
  for name in names {
    if affected.get_or_default(name, false) {
      result.push(name)
    }
  }
  result
}

///|
/// 基于模拟结果的诊断，带模拟证据：
/// SIM-01 期望直连却误走代理（耗节点流量）或被拒绝（打不开）
/// SIM-02 期望代理却误走直连（可能被墙/泄漏）或被拒绝（打不开）
/// SIM-03 期望拒绝却未被拒绝（STUN 存在暴露路径，是否真暴露需实测）
/// SIM-04 规则被前面的规则完全遮蔽，永远命中不到（封顶聚合）
/// SIM-05 结果不确定：命中前有未知规则可能优先命中，按未知原因分文案
/// SIM-06 探针没有任何确定规则命中（有未知规则时降级条件措辞）
/// SIM-07 命中的策略组混合/动态，结果取决于当前选择，静态未知
/// SIM-08 策略/成员未定义，行为不可控
/// SIM-09 FINAL 之后的规则永远命中不到（封顶聚合）
/// SIM-10 规则格式可疑（空模式/多余逗号/缺策略/非法端口/CIDR，封顶聚合）
/// SIM-11 组/节点类型无法识别、同名重复定义
/// SIM-12 策略组引用成环
/// 另外：命中前有未知规则（uncertain_no > 0）时，SIM-01/02/03 降级为
/// 「可能……」的条件性结论，不报确定误路由——未知规则实际命中时结论反转。
/// 自定义探针（--probe）与内置探针同一口径进诊断/JSON/退出码。
pub fn check_simulation(content : String) -> Array[Finding] {
  check_simulation_probes(content, builtin_probes())
}

///|
pub fn check_simulation_probes(
  content : String,
  probes : Array[Probe],
) -> Array[Finding] {
  let lines = parse_lines(content)
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_simulation_ctx(
    lines, rules, groups, nodes, classifier, shadowers, probes,
  )
}

///|
/// 同 check_simulation_probes，但复用调用方已解析的规则/组/节点/
/// 归类器/遮蔽索引（整份体检只解析一遍，不重复计算）。
pub fn check_simulation_ctx(
  lines : Array[ConfigLine],
  rules : Array[Rule],
  groups : Array[ProxyGroup],
  nodes : Array[ProxyNode],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
  probes : Array[Probe],
) -> Array[Finding] {
  let findings : Array[Finding] = []
  findings.append(check_config_format(lines))
  let uncertain_domains : Array[String] = []
  let uncertain_reasons : Array[String] = []
  let mut first_uncertain_no = 0
  let mut first_uncertain_raw = ""
  let unknown_domains : Array[String] = []
  let mut first_unknown_no = 0
  let mut first_unknown_note = ""
  let undefined_domains : Array[String] = []
  let mut first_undefined_no = 0
  let mut first_undefined_note = ""
  for probe in probes {
    let result = simulate_probe_with(rules, classifier, probe)
    if result.uncertain_no > 0 {
      uncertain_domains.push(probe.domain)
      let mut reason_seen = false
      for reason in uncertain_reasons {
        if reason == result.uncertain_kind {
          reason_seen = true
        }
      }
      if !reason_seen {
        uncertain_reasons.push(result.uncertain_kind)
      }
      if first_uncertain_no == 0 {
        first_uncertain_no = result.uncertain_no
        first_uncertain_raw = result.uncertain_raw
      }
    }
    if result.hit_no == 0 {
      if result.uncertain_no > 0 {
        findings.push(
          finding(
            "SIM-06",
            "提示",
            result.uncertain_no,
            "模拟证据：" +
            probe.domain +
            "（" +
            probe.label +
            "）没有命中任何确定规则；但第 " +
            result.uncertain_no.to_string() +
            " 行未知规则「" +
            result.uncertain_raw +
            "」可能命中（" +
            result.uncertain_kind +
            "），是否兜底静态无法确定。配置若缺 FINAL，未命中时行为不可控",
            "在 [Rule] 最后加 FINAL,<你的纯代理组名> 兜底，或把该域名规则写在未知规则之前",
          ),
        )
      } else {
        findings.push(
          finding(
            "SIM-06",
            "警告",
            0,
            "模拟证据：" +
            probe.domain +
            "（" +
            probe.label +
            "）没有命中任何规则，配置缺 FINAL 兜底时行为不可控",
            "在 [Rule] 最后加 FINAL,<你的纯代理组名> 兜底",
          ),
        )
      }
      continue
    }
    if result.policy_class == result.expect {
      continue
    }
    if result.policy_class == "UNKNOWN" {
      if result.policy_undefined {
        // 命中的是已定义策略组、但组内成员未定义：定义层 SIM-08 已报，
        // 这里不重复计数；规则直接引用未定义策略才在这里汇总。
        let hit_is_group = classifier.group_index.get(result.policy) is Some(_)
        if !hit_is_group {
          undefined_domains.push(probe.domain)
          if first_undefined_no == 0 {
            first_undefined_no = result.hit_no
            first_undefined_note = result.policy_note
          }
        }
      } else if result.policy_unknown_kind == "definition" {
        // 定义层 SIM-11/SIM-12 已单独报，不重复汇总成 SIM-07
        ()
      } else {
        unknown_domains.push(probe.domain)
        if first_unknown_no == 0 {
          first_unknown_no = result.hit_no
          first_unknown_note = result.policy_note
        }
      }
      continue
    }
    let evidence = "模拟证据：" +
      probe.domain +
      "（" +
      probe.label +
      "）首条命中第 " +
      result.hit_no.to_string() +
      " 行「" +
      result.hit_raw +
      "」，实际策略 " +
      result.policy +
      "（" +
      result.policy_note +
      "），期望 " +
      result.expect
    let conditional = result.uncertain_no > 0
    let caveat = if conditional {
      "。但第 " +
      result.uncertain_no.to_string() +
      " 行未知规则「" +
      result.uncertain_raw +
      "」可能优先命中（" +
      result.uncertain_kind +
      "），以下只是可能结论，静态无法确定"
    } else {
      ""
    }
    let is_custom = probe.label == "自定义探针"
    if result.expect == "REJECT" {
      let subject = if probe.label.contains("STUN") {
        "STUN"
      } else {
        "该域名流量"
      }
      findings.push(
        finding(
          "SIM-03",
          if conditional {
            "警告"
          } else {
            "严重"
          },
          result.hit_no,
          evidence +
          (if conditional {
            "。" + subject + "可能未被拒绝"
          } else {
            "。" + subject + "未被拒绝"
          }) +
          (if probe.label.contains("STUN") {
            "，WebRTC 可能绕过代理暴露真实 IP"
          } else {
            ""
          }) +
          caveat,
          if probe.label.contains("STUN") {
            "在该规则之前加 DOMAIN-KEYWORD,stun,REJECT"
          } else {
            "在该规则之前加该域名的 DOMAIN-SUFFIX,…,REJECT 拒绝规则"
          },
        ),
      )
    } else if result.expect == "DIRECT" {
      let subject = if is_custom { "该域名流量" } else { "国内流量" }
      if result.policy_class == "REJECT" {
        findings.push(
          finding(
            "SIM-01",
            if conditional {
              "提示"
            } else {
              "警告"
            },
            result.hit_no,
            evidence +
            (if conditional {
              "。" + subject + "可能被拒绝（REJECT），会打不开"
            } else {
              "。" + subject + "被拒绝（REJECT），会打不开"
            }) +
            caveat,
            "删掉/改掉第 " +
            result.hit_no.to_string() +
            " 行的拒绝规则，或在它之前加该域名的直连规则",
          ),
        )
      } else {
        findings.push(
          finding(
            "SIM-01",
            if conditional {
              "提示"
            } else {
              "警告"
            },
            result.hit_no,
            evidence +
            (if conditional {
              "。" + subject + "可能误走代理，白耗节点流量"
            } else {
              "。" + subject + "误走代理，白耗节点流量"
            }) +
            caveat,
            "在第 " +
            result.hit_no.to_string() +
            " 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则",
          ),
        )
      }
    } else {
      let subject = if is_custom { "该域名流量" } else { "国外流量" }
      if result.policy_class == "REJECT" {
        findings.push(
          finding(
            "SIM-02",
            if conditional {
              "警告"
            } else {
              "严重"
            },
            result.hit_no,
            evidence +
            (if conditional {
              "。" + subject + "可能被拒绝（REJECT），会打不开"
            } else {
              "。" + subject + "被拒绝（REJECT），会打不开"
            }) +
            caveat,
            "删掉/改掉第 " +
            result.hit_no.to_string() +
            " 行的拒绝规则，或在它之前加该域名的代理规则",
          ),
        )
      } else {
        findings.push(
          finding(
            "SIM-02",
            if conditional {
              "警告"
            } else {
              "严重"
            },
            result.hit_no,
            evidence +
            (if conditional {
              "。" +
              subject +
              "可能误走直连，可能打不开或暴露真实出口"
            } else {
              "。" +
              subject +
              "误走直连，可能打不开或暴露真实出口"
            }) +
            caveat,
            "删掉/改掉第 " +
            result.hit_no.to_string() +
            " 行的直连，或在它之前加该域名的代理规则",
          ),
        )
      }
    }
  }
  // 遮蔽检测（索引版）：封顶列 20 条，其余聚合一条注明总数
  let mut shadow_total = 0
  let mut shadow_listed = 0
  let mut j = 0
  while j < rules.length() {
    let shadower = shadowers[j]
    if shadower >= 0 &&
      rules[shadower].kind != "FINAL" &&
      rules[j].format_problem.is_empty() &&
      unknown_option(rules[j]).is_empty() {
      // 带未知参数的被遮蔽者不报：extended-matching 等会扩宽匹配
      // 范围，前置普通规则未必完全覆盖它，「永远命中不到」说不满。
      shadow_total += 1
      if shadow_listed < 20 {
        shadow_listed += 1
        findings.push(
          finding(
            "SIM-04",
            "警告",
            rules[j].no,
            "模拟证据：第 " +
            rules[j].no.to_string() +
            " 行「" +
            rules[j].raw +
            "」被第 " +
            rules[shadower].no.to_string() +
            " 行「" +
            rules[shadower].raw +
            "」完全遮蔽，永远命中不到",
            "把第 " +
            rules[j].no.to_string() +
            " 行挪到第 " +
            rules[shadower].no.to_string() +
            " 行之前，或删掉它",
          ),
        )
      }
    }
    j += 1
  }
  if shadow_total > shadow_listed {
    findings.push(
      finding(
        "SIM-04",
        "提示",
        0,
        "被完全遮蔽的规则共 " +
        shadow_total.to_string() +
        " 条，以上只列前 " +
        shadow_listed.to_string() +
        " 条，其余已聚合截断",
        "先处理上面列出的遮蔽规则，再重新体检看剩余项",
      ),
    )
  }
  // 格式可疑规则：封顶列 20 条，其余聚合
  let mut format_total = 0
  let mut format_listed = 0
  for rule in rules {
    if !rule.format_problem.is_empty() {
      format_total += 1
      if format_listed < 20 {
        format_listed += 1
        findings.push(
          finding(
            "SIM-10",
            "警告",
            rule.no,
            "第 " +
            rule.no.to_string() +
            " 行格式可疑：" +
            rule.format_problem +
            "「" +
            rule.raw +
            "」，模拟判未知，不静默跳过也不当全匹配",
            "按 类型,模式,策略 的格式修正这一行",
          ),
        )
      }
    }
  }
  if format_total > format_listed {
    findings.push(
      finding(
        "SIM-10",
        "提示",
        0,
        "格式可疑的规则共 " +
        format_total.to_string() +
        " 条，以上只列前 " +
        format_listed.to_string() +
        " 条，其余已聚合截断",
        "先修正上面列出的格式问题，再重新体检看剩余项",
      ),
    )
  }
  if !uncertain_domains.is_empty() {
    let mut reasons = ""
    for reason in uncertain_reasons {
      if !reasons.is_empty() {
        reasons += "；"
      }
      reasons += reason
    }
    findings.push(
      finding(
        "SIM-05",
        "提示",
        first_uncertain_no,
        "模拟说明：" +
        join_names_cap(uncertain_domains, 20) +
        " 先经过未知规则（首个在第 " +
        first_uncertain_no.to_string() +
        " 行「" +
        first_uncertain_raw +
        "」）：" +
        reasons +
        "，可能优先命中，结果静态未知",
        "想让结果可预测，把关键域名的 DOMAIN-SUFFIX 规则写在未知规则之前；" +
        "IP/GEOIP 规则只想对 IP 请求生效时加 no-resolve",
      ),
    )
  }
  if !unknown_domains.is_empty() {
    findings.push(
      finding(
        "SIM-07",
        "提示",
        first_unknown_no,
        "模拟说明：" +
        join_names_cap(unknown_domains, 20) +
        " 命中的策略组结果静态未知（" +
        first_unknown_note +
        "），是否符合期望取决于 App 里当前选中的成员，工具不误报为误路由",
        "在 App 里确认该策略组当前选择；想让分流可预测，把关键域名改成明确的 DIRECT 或纯代理组",
      ),
    )
  }
  if !undefined_domains.is_empty() {
    findings.push(
      finding(
        "SIM-08",
        "警告",
        first_undefined_no,
        "模拟证据：" +
        join_names_cap(undefined_domains, 20) +
        " 命中的策略未定义（" +
        first_undefined_note +
        "），工具不把它当代理给出确定结论",
        "检查策略名拼写，或在 [Proxy Group] 里补上该策略组的定义",
      ),
    )
  }
  // FINAL 之后的所有规则永远命中不到（含重复 FINAL），封顶聚合
  let final_at = first_final_index(rules)
  if final_at >= 0 {
    let dead_rules : Array[String] = []
    let dead_total = rules.length() - final_at - 1
    let mut i = final_at + 1
    while i < rules.length() && dead_rules.length() < 20 {
      dead_rules.push(
        "第 " + rules[i].no.to_string() + " 行「" + rules[i].raw + "」",
      )
      i += 1
    }
    if !dead_rules.is_empty() {
      findings.push(
        finding(
          "SIM-09",
          "警告",
          rules[final_at].no,
          "模拟证据：FINAL 在第 " +
          rules[final_at].no.to_string() +
          " 行，其后规则永远命中不到：" +
          join_names_cap(dead_rules, 20) +
          (if dead_total > 20 {
            " 等共 " + dead_total.to_string() + " 条"
          } else {
            ""
          }),
          "把 FINAL 挪到 [Rule] 最后一行，或删掉其后无用规则",
        ),
      )
    }
  }
  findings.append(check_definitions(groups, nodes, classifier))
  findings
}

///|
/// 模拟表文本：每个探针一行，域名、期望、实际策略、命中行号和规则。
pub fn format_simulation(results : Array[SimResult]) -> String {
  let mut out = "规则命中模拟（按配置顺序首条命中）：\n"
  for result in results {
    // ✓?/✗? 表示确定命中结论成立的前提是前面的未知规则不抢先。
    let mark = if result.hit_no == 0 || result.policy_class == "UNKNOWN" {
      "？"
    } else if result.policy_class == result.expect {
      if result.uncertain_no > 0 {
        "✓?"
      } else {
        "✓"
      }
    } else if result.uncertain_no > 0 {
      "✗?"
    } else {
      "✗"
    }
    out += "  " +
      mark +
      " " +
      result.domain +
      "（" +
      result.label +
      "）期望 " +
      result.expect +
      " → 实际 " +
      (if result.hit_no == 0 { "无命中" } else { result.policy }) +
      (if result.hit_no > 0 {
        "（第 " +
        result.hit_no.to_string() +
        " 行「" +
        result.hit_raw +
        "」；" +
        result.policy_note +
        "）"
      } else {
        ""
      }) +
      (if result.uncertain_no > 0 {
        "；注意第 " +
        result.uncertain_no.to_string() +
        " 行未知规则「" +
        result.uncertain_raw +
        "」可能优先命中，结果未知"
      } else {
        ""
      }) +
      "\n"
  }
  out
}
