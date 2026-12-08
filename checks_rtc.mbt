/// WebRTC 类检查：STUN 域名/端口未拦截会让浏览器把真实 IP 发给 STUN 服务器，
/// 绕过代理。判定复用结构化规则 + 遮蔽索引 + 策略归类，统一可达性口径：
/// FINAL 之后、被前置规则完全遮蔽的规则不算拦截（遮蔽者本身是 REJECT
/// 时按遮蔽者算，如 DOMAIN-KEYWORD,com,REJECT 在前）；节点名带 stun、
/// 格式可疑/带未知参数的规则都骗不过。PROTOCOL,UDP,REJECT 或 STUN
/// 端口已拦截时，RTC-01 不报严重（与模拟口径一致，STUN 探针 UDP/3478
/// 已被拒绝），只提示域名层未拦截。
/// 注意 App 内的「禁用 STUN」开关配置文件管不了，报告里会单独提醒。

///|
/// 是否有可达的 PROTOCOL,UDP 规则有效覆盖 REJECT（拦截全部 UDP）。
fn udp_reject_covered(
  rules : Array[Rule],
  shadowers : Array[Int32],
  classifier : PolicyClassifier,
) -> Bool {
  let mut i = 0
  while i < rules.length() {
    if rules[i].kind == "PROTOCOL" &&
      rules[i].pattern.to_upper() == "UDP" &&
      rule_covers_class(rules, shadowers, i, classifier, "REJECT") {
      return true
    }
    i += 1
  }
  false
}

///|
/// 某个 STUN 端口是否被有效拦截：可达的 DST-PORT/DEST-PORT（认区间）
/// 策略归类 REJECT，或 PROTOCOL,UDP,REJECT 覆盖全部 UDP。
fn stun_port_covered(
  rules : Array[Rule],
  shadowers : Array[Int32],
  classifier : PolicyClassifier,
  port : Int32,
) -> Bool {
  if udp_reject_covered(rules, shadowers, classifier) {
    return true
  }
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
/// RTC-01 STUN/TURN 域名未拦截：需要一条有效覆盖 REJECT 的域名规则
/// （关键词/后缀/精确/通配，模式含 stun 或 turn）。没有域名拦截但
/// PROTOCOL,UDP,REJECT 或 3478 端口已拦截时降级为提示，不报严重。
pub fn check_stun_domain(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  let mut i = 0
  while i < rules.length() {
    let rule = rules[i]
    let pattern = rule.pattern.to_lower()
    let is_domain_rule = rule.kind == "DOMAIN" ||
      rule.kind == "DOMAIN-SUFFIX" ||
      rule.kind == "DOMAIN-KEYWORD" ||
      rule.kind == "DOMAIN-WILDCARD"
    if is_domain_rule &&
      (pattern.contains("stun") || pattern.contains("turn")) &&
      rule_covers_class(rules, shadowers, i, classifier, "REJECT") {
      return []
    }
    i += 1
  }
  if udp_reject_covered(rules, shadowers, classifier) ||
    stun_port_covered(rules, shadowers, classifier, 3478) {
    return [
      finding(
        "RTC-01",
        "提示",
        0,
        "没有 STUN 域名拦截规则，但 UDP/3478 已被拒绝（PROTOCOL,UDP,REJECT 或端口规则），" +
        "STUN 探针流量已被拦截；其它端口的 STUN/TURN 域名流量仍可能直连",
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
/// REJECT（可达且策略归类 REJECT，或被 REJECT 规则遮蔽），
/// PROTOCOL,UDP,REJECT 覆盖全部端口。
pub fn check_stun_ports(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  let findings : Array[Finding] = []
  for port in [3478, 5349, 19302] {
    if !stun_port_covered(rules, shadowers, classifier, port) {
      findings.push(
        finding(
          "RTC-02",
          "严重",
          0,
          "STUN 端口 " +
          port.to_string() +
          " 未拦截，UDP 包可能绕过代理",
          "加 DEST-PORT," +
          port.to_string() +
          ",REJECT（区间写法如 19302-19309 也可）",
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
