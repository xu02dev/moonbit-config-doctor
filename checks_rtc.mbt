/// WebRTC 类检查：STUN 域名/端口未拦截会让浏览器把真实 IP 发给 STUN 服务器，
/// 绕过代理。判定复用结构化规则 + 遮蔽索引 + 策略归类，统一可达性口径：
/// FINAL 之后、被前置规则完全遮蔽的规则不算拦截（遮蔽者本身是 REJECT
/// 时按遮蔽者算，如 DOMAIN-KEYWORD,com,REJECT 在前）；节点名带 stun、
/// 格式可疑/带未知参数的规则都骗不过。STUN 端口已拦截、或 STUN
/// 探针域名已被域名规则拒绝时，RTC-01 不报严重，只提示没有通用
/// stun 关键词拦截。PROTOCOL,UDP,REJECT 单独使用在 Shadowrocket
/// 无效（只能嵌套逻辑规则），不算 UDP 拦截证据，不给假保证。
/// 注意 App 内的「禁用 STUN」开关配置文件管不了，报告里会单独提醒。

///|
/// 某个 STUN 端口是否被有效拦截：可达的 DST-PORT/DEST-PORT（认区间，
/// DST-PORT 是 Shadowrocket 拼写、DEST-PORT 是 Surge 拼写，两种都认）
/// 策略归类 REJECT。
fn stun_port_covered(
  rules : Array[Rule],
  shadowers : Array[Int32],
  classifier : PolicyClassifier,
  port : Int32,
) -> Bool {
  let mut i = 0
  while i < rules.length() {
    if (rules[i].kind == "DST-PORT" || rules[i].kind == "DEST-PORT") &&
      port_match(rules[i].pattern, port) &&
      rule_covers_class(rules, shadowers, i, classifier, "REJECT") {
      return true
    }
    i += 1
  }
  false
}

///|
/// 模式里是否含 stun/turn 这个完整 token（按非字母数字切分）：
/// `return` 含子串 turn 但不是 TURN 拦截，`stun.example.com`、
/// `turn-server`、`stun` 本身算。
fn pattern_has_stun_token(pattern : String) -> Bool {
  let mut token = ""
  for c in pattern + "." {
    let is_alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
    if is_alnum {
      token += "\{c}"
    } else {
      if token == "stun" || token == "turn" {
        return true
      }
      token = ""
    }
  }
  false
}

///|
/// FINAL 是否为可确定判定的 REJECT 兜底：未命中前置规则的流量
/// （含 STUN）都会被拒绝，RTC 严重结论须降级为带前提的提示。
fn final_is_reject(rules : Array[Rule], classifier : PolicyClassifier) -> Bool {
  let final_at = first_final_index(rules)
  final_at >= 0 &&
  classify_with(classifier, rules[final_at].policy).0 == "REJECT"
}

///|
/// RTC-01 STUN/TURN 域名未拦截：需要一条有效覆盖 REJECT 的域名规则
/// （关键词/后缀/精确/通配，模式含 stun/turn 完整 token）。没有通用
/// 拦截但 3478 端口已拦截、STUN 探针域名已被域名规则拒绝、或 FINAL
/// 为 REJECT 时降级为提示，不报严重（其它 STUN 服务器域名仍可能
/// 放行，措辞带前提，与模拟表 SIM-03 口径一致）。
pub fn check_stun_domain(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_stun_domain_ctx(rules, classifier, shadowers)
}

///|
/// 同 check_stun_domain，复用已解析规则/归类器/遮蔽索引。
pub fn check_stun_domain_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
) -> Array[Finding] {
  let mut i = 0
  while i < rules.length() {
    let rule = rules[i]
    let pattern = rule.pattern.to_lower()
    let is_domain_rule = rule.kind == "DOMAIN" ||
      rule.kind == "DOMAIN-SUFFIX" ||
      rule.kind == "DOMAIN-KEYWORD" ||
      rule.kind == "DOMAIN-WILDCARD"
    if is_domain_rule &&
      pattern_has_stun_token(pattern) &&
      rule_covers_class(rules, shadowers, i, classifier, "REJECT") {
      return []
    }
    i += 1
  }
  if stun_port_covered(rules, shadowers, classifier, 3478) {
    return [
      finding(
        "RTC-01",
        "提示",
        0,
        "没有 STUN 域名拦截规则，但 UDP/3478 已被端口规则拒绝，" +
        "STUN 探针流量已被拦截；其它端口的 STUN/TURN 域名流量仍可能直连",
        "保险起见再加 DOMAIN-KEYWORD,stun,REJECT，并放在 FINAL 之前",
      ),
    ]
  }
  // STUN 探针域名已被某条域名规则拒绝（如 DOMAIN-SUFFIX,com,REJECT）：
  // 与模拟表一致不报严重，但没有通用 stun 拦截，其它 STUN 服务器
  // 域名仍可能放行，降级提示。
  let stun_probe : Probe = {
    domain: "stun.l.google.com",
    expect: "REJECT",
    label: "WebRTC STUN",
    protocol: "UDP",
    port: 3478,
  }
  let mut k = 0
  while k < rules.length() {
    let rule = rules[k]
    let is_domain_rule = rule.kind == "DOMAIN" ||
      rule.kind == "DOMAIN-SUFFIX" ||
      rule.kind == "DOMAIN-KEYWORD" ||
      rule.kind == "DOMAIN-WILDCARD"
    if is_domain_rule &&
      rule_verdict(rule, stun_probe) == Some(true) &&
      rule_covers_class(rules, shadowers, k, classifier, "REJECT") {
      return [
        finding(
          "RTC-01",
          "提示",
          0,
          "没有通用 STUN 域名拦截规则，但 STUN 探针域名 " +
          "stun.l.google.com 已被第 " +
          rule.no.to_string() +
          " 行域名规则拒绝；其它 STUN/TURN 服务器域名仍可能直连",
          "保险起见再加 DOMAIN-KEYWORD,stun,REJECT，并放在 FINAL 之前",
        ),
      ]
    }
    k += 1
  }
  if final_is_reject(rules, classifier) {
    return [
      finding(
        "RTC-01",
        "提示",
        0,
        "没有 STUN 域名拦截规则，但 FINAL 为 REJECT，未命中前置规则的" +
        "STUN 流量会被拒绝；排在 FINAL 前的直连/代理规则仍可能放行" +
        "STUN 域名，结合模拟表 SIM-03 确认",
        "保险起见再加 DOMAIN-KEYWORD,stun,REJECT，并放在 FINAL 之前",
      ),
    ]
  }
  [
    finding(
      "RTC-01", "严重", 0, "没有可达的 STUN 域名拦截规则（域名规则 + REJECT 策略），WebRTC 可能暴露真实 IP",
      "加 DOMAIN-KEYWORD,stun,REJECT（或更精确的 DOMAIN-SUFFIX 规则），并放在 FINAL 之前",
    ),
  ]
}

///|
/// RTC-02 STUN 端口（3478、5349、19302）未拦截：DST-PORT/DEST-PORT
/// 两种拼写都认，端口区间（如 19302-19309）也认；规则须有效覆盖
/// REJECT（可达且策略归类 REJECT，或被 REJECT 规则遮蔽）。
/// FINAL 为 REJECT 且没有前置
/// 端口/协议规则显式放行该端口时降级提示（未命中流量会被拒绝，
/// 但前置域名规则仍可能放行，结合 SIM-03 确认）。
pub fn check_stun_ports(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_stun_ports_ctx(rules, classifier, shadowers)
}

///|
/// 同 check_stun_ports，复用已解析规则/归类器/遮蔽索引。
pub fn check_stun_ports_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
) -> Array[Finding] {
  let findings : Array[Finding] = []
  let final_reject = final_is_reject(rules, classifier)
  for port in [3478, 5349, 19302] {
    if stun_port_covered(rules, shadowers, classifier, port) {
      continue
    }
    // FINAL 之前有端口/协议规则覆盖该端口且策略不是 REJECT：
    // 显式放行，FINAL 兜底救不了，保持严重。
    let mut explicit_allow = false
    let final_at = first_final_index(rules)
    let mut i = 0
    while i < rules.length() && (final_at < 0 || i < final_at) {
      let rule = rules[i]
      let covers_port = (
          (rule.kind == "DST-PORT" || rule.kind == "DEST-PORT") &&
          port_match(rule.pattern, port)
        ) ||
        (rule.kind == "PROTOCOL" && rule.pattern.to_upper() == "UDP")
      if covers_port &&
        rule_deterministic(rule) &&
        classify_with(classifier, rule.policy).0 != "REJECT" {
        explicit_allow = true
      }
      i += 1
    }
    if final_reject && !explicit_allow {
      findings.push(
        finding(
          "RTC-02",
          "提示",
          0,
          "STUN 端口 " +
          port.to_string() +
          " 没有显式拦截规则，但 FINAL 为 REJECT，未命中前置规则的" +
          "UDP 流量会被拒绝；前置域名规则仍可能放行该端口的 STUN " +
          "流量，结合模拟表 SIM-03 确认",
          "保险起见加 DST-PORT," +
          port.to_string() +
          ",REJECT（区间写法如 19302-19309 也可；Surge 拼写 DEST-PORT）",
        ),
      )
    } else {
      findings.push(
        finding(
          "RTC-02",
          "严重",
          0,
          "STUN 端口 " +
          port.to_string() +
          " 未拦截，UDP 包可能绕过代理",
          "加 DST-PORT," +
          port.to_string() +
          ",REJECT（区间写法如 19302-19309 也可；Surge 拼写 DEST-PORT）",
        ),
      )
    }
  }
  findings
}

///|
/// RTC-03 伪造 stun-response-ip：有些泄漏检测站会把伪造应答误判成泄漏，
/// 排查时容易被误导；真拦截靠 RTC-01/02 的 REJECT 规则。精确 key 匹配。
pub fn check_stun_response(lines : Array[ConfigLine]) -> Array[Finding] {
  for line in lines {
    if line.section == "general" && key_of(line) == "stun-response-ip" {
      return [
        finding(
          "RTC-03",
          "提示",
          line.no,
          "配置了 stun-response-ip 伪造应答，泄漏检测站可能误判",
          "删掉伪造应答，改用 STUN 域名/端口 REJECT 真拦截",
        ),
      ]
    }
  }
  []
}
