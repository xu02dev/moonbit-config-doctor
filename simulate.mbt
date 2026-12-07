/// 规则命中模拟引擎：把 [Rule] 段解析成结构化规则，按配置顺序对一组
/// 代表性测试域名做首条命中模拟（first-match，和 Shadowrocket/Surge
/// 实际分流语义一致），再基于模拟结果做误路由/遮蔽诊断。
/// 每条诊断都带证据：测试域名、命中行号、命中的规则原文、实际策略、
/// 期望策略——不再是关键词猜测。
///
/// 诚实边界：RULE-SET 是远程规则集，本地无法展开；GEOIP 需要先解析
/// 域名拿到 IP。这两类规则在模拟中标为「未知」：如果它排在确定命中
/// 规则之前，结果标注为可能被它抢先；如果只命中到它，结果就是未知，
/// 工具不会假装判断。

///|
/// 一条结构化分流规则。kind 统一大写，如 DOMAIN-SUFFIX / RULE-SET / FINAL；
/// pattern 是匹配对象（域名/后缀/关键词/CIDR/端口/规则集 URL，FINAL 为空）；
/// policy 是策略（DIRECT / REJECT / Proxy / 策略组名，保留原文大小写）。
pub struct Rule {
  no : Int32
  raw : String
  kind : String
  pattern : String
  policy : String
}

///|
/// 一个测试探针：域名 + 期望策略类别（DIRECT / PROXY / REJECT）+ 说明。
pub struct Probe {
  domain : String
  expect : String
  label : String
}

///|
/// 一个探针的模拟结果。hit_no 为 0 表示没有任何规则命中（连 FINAL 都没有）；
/// uncertain_no 是排在命中规则之前的第一个「未知」规则（RULE-SET/GEOIP）
/// 行号，0 表示没有——有它说明实际结果可能被远程规则集抢先改变。
pub struct SimResult {
  domain : String
  expect : String
  label : String
  hit_no : Int32
  hit_raw : String
  policy : String
  policy_class : String
  uncertain_no : Int32
  uncertain_raw : String
}

///|
/// 内置测试域名：国内常用、国外常用、AI、STUN 四类代表。
/// 期望策略是分流配置的通行目标：国内直连、国外走代理、STUN 拒绝。
pub fn builtin_probes() -> Array[Probe] {
  [
    { domain: "www.douyin.com", expect: "DIRECT", label: "国内短视频", },
    { domain: "v.douyin.com", expect: "DIRECT", label: "国内短视频", },
    { domain: "api.weixin.qq.com", expect: "DIRECT", label: "国内社交", },
    { domain: "www.baidu.com", expect: "DIRECT", label: "国内搜索", },
    { domain: "www.taobao.com", expect: "DIRECT", label: "国内电商", },
    { domain: "www.google.com", expect: "PROXY", label: "国外搜索", },
    { domain: "www.youtube.com", expect: "PROXY", label: "国外视频", },
    { domain: "chatgpt.com", expect: "PROXY", label: "AI 服务", },
    { domain: "claude.ai", expect: "PROXY", label: "AI 服务", },
    { domain: "github.com", expect: "PROXY", label: "国外开发", },
    { domain: "stun.l.google.com", expect: "REJECT", label: "WebRTC STUN", },
  ]
}

///|
fn trim_part(s : String) -> String {
  s.trim().to_owned()
}

///|
/// 把 [Rule] 段的行解析成结构化规则。无法识别的行（逻辑规则 AND/OR 等）
/// 保留 kind 原样，模拟时按未知处理，不丢弃、不假装。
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
    let (pattern, policy) = if kind == "FINAL" {
      ("", if parts.length() > 1 { parts[1] } else { "" })
    } else if parts.length() >= 3 {
      (parts[1], parts[2])
    } else if parts.length() == 2 {
      ("", parts[1])
    } else {
      ("", "")
    }
    rules.push({ no: line.no, raw: line.text, kind, pattern, policy, })
  }
  rules
}

///|
/// 策略归类：DIRECT 直连、REJECT* 拒绝、其余（Proxy/策略组名）视为走代理。
pub fn policy_class(policy : String) -> String {
  let upper = policy.to_upper()
  if upper == "DIRECT" {
    "DIRECT"
  } else if upper.has_prefix("REJECT") {
    "REJECT"
  } else if upper.is_empty() {
    "UNKNOWN"
  } else {
    "PROXY"
  }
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
/// 单条规则对一个域名的判定：Some(true) 确定命中，Some(false) 确定不命中，
/// None 本地无法判定（RULE-SET 远程集、GEOIP 需解析、IP 规则对域名、
/// 端口规则对域名、逻辑规则等）。
fn rule_verdict(rule : Rule, domain : String) -> Bool? {
  let pattern = rule.pattern.to_lower()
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
      } else {
        // 域名探针没有解析出 IP，IP 规则在真实流量里要等解析后才判定，
        // 不构成对域名首条命中的不确定性（GEOIP 同理需解析，但它按
        // 国家判定域名归属，保留未知）。
        Some(false)
      }
    }
    // 端口规则按连接端口判定，域名探针（默认 443）不会命中 STUN 端口段
    "DST-PORT" | "DEST-PORT" | "SRC-PORT" | "IP-CIDR6" => Some(false)
    _ => None
  }
}

///|
/// 对单个探针做首条命中模拟：按规则顺序走，第一条确定命中的规则决定
/// 策略；途中遇到的未知规则记下第一条，作为不确定性证据。
pub fn simulate_probe(rules : Array[Rule], probe : Probe) -> SimResult {
  let domain = probe.domain.to_lower()
  let mut uncertain_no = 0
  let mut uncertain_raw = ""
  for rule in rules {
    match rule_verdict(rule, domain) {
      Some(true) =>
        return {
          domain: probe.domain,
          expect: probe.expect,
          label: probe.label,
          hit_no: rule.no,
          hit_raw: rule.raw,
          policy: rule.policy,
          policy_class: policy_class(rule.policy),
          uncertain_no,
          uncertain_raw,
        }
      Some(false) => ()
      None =>
        if uncertain_no == 0 {
          uncertain_no = rule.no
          uncertain_raw = rule.raw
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
    uncertain_no,
    uncertain_raw,
  }
}

///|
/// 对全部内置探针跑模拟。
pub fn simulate_all(content : String) -> Array[SimResult] {
  let rules = parse_rules(parse_lines(content))
  let results : Array[SimResult] = []
  for probe in builtin_probes() {
    results.push(simulate_probe(rules, probe))
  }
  results
}

///|
/// 前面的规则 a 是否完全遮蔽后面的规则 b（b 永远命中不到）。
/// 只判断能本地证明的情形：关键词包含、后缀包含、完全重复、
/// `*.后缀` 通配包含。证明不了的一律不报，避免误报。
fn shadows(a : Rule, b : Rule) -> Bool {
  let ap = a.pattern.to_lower()
  let bp = b.pattern.to_lower()
  let b_is_domain_rule = b.kind == "DOMAIN" ||
    b.kind == "DOMAIN-SUFFIX" ||
    b.kind == "DOMAIN-KEYWORD" ||
    b.kind == "DOMAIN-WILDCARD"
  if !b_is_domain_rule {
    return false
  }
  if a.kind == b.kind && ap == bp {
    return true
  }
  if a.kind == "DOMAIN-KEYWORD" && bp.contains(ap) {
    return true
  }
  if a.kind == "DOMAIN-SUFFIX" &&
    (b.kind == "DOMAIN" || b.kind == "DOMAIN-SUFFIX") &&
    (bp == ap || bp.has_suffix("." + ap)) {
    return true
  }
  if a.kind == "DOMAIN-WILDCARD" && ap.has_prefix("*.") {
    let suffix = ap[2:].to_owned()
    if (b.kind == "DOMAIN" || b.kind == "DOMAIN-SUFFIX") &&
      (bp == suffix || bp.has_suffix("." + suffix)) {
      return true
    }
  }
  false
}

///|
/// 基于模拟结果的诊断，全部带证据：
/// SIM-01 国内域名确定误走代理（耗节点流量）
/// SIM-02 国外/AI 域名确定误走直连（可能被墙/泄漏真实出口）
/// SIM-03 STUN 域名未被拒绝（WebRTC 暴露真实 IP）
/// SIM-04 规则被前面的规则完全遮蔽，永远命中不到
/// SIM-05 结果不确定：命中前有 RULE-SET/GEOIP 未知规则可能抢先（汇总一条）
/// SIM-06 探针没有任何规则命中（缺 FINAL 兜底的具体证据）
pub fn check_simulation(content : String) -> Array[Finding] {
  let lines = parse_lines(content)
  let rules = parse_rules(lines)
  let findings : Array[Finding] = []
  let uncertain_domains : Array[String] = []
  let mut first_uncertain_no = 0
  for probe in builtin_probes() {
    let result = simulate_probe(rules, probe)
    if result.uncertain_no > 0 {
      uncertain_domains.push(probe.domain)
      if first_uncertain_no == 0 {
        first_uncertain_no = result.uncertain_no
      }
    }
    if result.hit_no == 0 {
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
          "在 [Rule] 最后加 FINAL,Proxy 兜底",
        ),
      )
      continue
    }
    if result.policy_class == result.expect {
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
      "，期望 " +
      result.expect
    if result.expect == "REJECT" {
      findings.push(
        finding(
          "SIM-03",
          "严重",
          result.hit_no,
          evidence +
          "。STUN 未被拒绝，WebRTC 可能绕过代理暴露真实 IP",
          "在该规则之前加 DOMAIN-KEYWORD,stun,REJECT",
        ),
      )
    } else if result.expect == "DIRECT" {
      findings.push(
        finding(
          "SIM-01",
          "警告",
          result.hit_no,
          evidence + "。国内流量误走代理，白耗节点流量",
          "在第 " +
          result.hit_no.to_string() +
          " 行之前加该域名的 DOMAIN-SUFFIX,…,DIRECT 直连规则",
        ),
      )
    } else {
      findings.push(
        finding(
          "SIM-02",
          "严重",
          result.hit_no,
          evidence +
          "。国外流量误走直连，可能打不开或暴露真实出口",
          "删掉/改掉第 " +
          result.hit_no.to_string() +
          " 行的直连，或在它之前加该域名的代理规则",
        ),
      )
    }
  }
  // 遮蔽检测：两两比较，b 被更靠前的 a 完全覆盖。
  let mut j = 0
  while j < rules.length() {
    let mut i = 0
    let mut reported = false
    while i < j && !reported {
      if shadows(rules[i], rules[j]) {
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
            rules[i].no.to_string() +
            " 行「" +
            rules[i].raw +
            "」完全遮蔽，永远命中不到",
            "把第 " +
            rules[j].no.to_string() +
            " 行挪到第 " +
            rules[i].no.to_string() +
            " 行之前，或删掉它",
          ),
        )
        reported = true
      }
      i += 1
    }
    j += 1
  }
  if !uncertain_domains.is_empty() {
    let mut names = ""
    for name in uncertain_domains {
      if !names.is_empty() {
        names += "、"
      }
      names += name
    }
    findings.push(
      finding(
        "SIM-05",
        "提示",
        first_uncertain_no,
        "模拟说明：" +
        names +
        " 在命中确定规则前先经过 RULE-SET/GEOIP 未知规则（首个在第 " +
        first_uncertain_no.to_string() +
        " 行），远程规则集本地无法展开，实际结果可能被它抢先改变",
        "想让结果可预测，把关键域名的 DOMAIN-SUFFIX 规则写在规则集之前",
      ),
    )
  }
  findings
}

///|
/// 模拟表文本：每个探针一行，域名、期望、实际策略、命中行号和规则。
pub fn format_simulation(results : Array[SimResult]) -> String {
  let mut out = "规则命中模拟（按配置顺序首条命中）：\n"
  for result in results {
    let mark = if result.hit_no == 0 {
      "？"
    } else if result.policy_class == result.expect {
      "✓"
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
        "」）"
      } else {
        ""
      }) +
      (if result.uncertain_no > 0 {
        "；注意第 " +
        result.uncertain_no.to_string() +
        " 行未知规则（RULE-SET/GEOIP）可能抢先"
      } else {
        ""
      }) +
      "\n"
  }
  out
}
