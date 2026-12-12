/// 路由类检查：规则集顺序、国内大流量 CDN 未直连、PCDN 未拒绝、FINAL 兜底。
/// 这类问题不泄漏，但会让国内流量误走代理，白耗节点流量。
/// 判定复用结构化规则、遮蔽索引和策略归类，统一可达性口径：
/// FINAL 之后/被完全遮蔽的规则不算数（遮蔽者策略决定实际覆盖）。

///|
/// RTE-01 Global 规则集（代理）排在 China 规则集（直连）前面：
/// 国内域名可能先命中代理。按两条规则的实际策略类别判定，不只看
/// URL 字样；任一条不可达（FINAL 后/被遮蔽）不报；类别未知或带
/// 未知参数时降级为提示的条件性结论。
pub fn check_ruleset_order(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_ruleset_order_ctx(rules, classifier, shadowers)
}

///|
/// 同 check_ruleset_order，复用已解析规则/归类器/遮蔽索引。
pub fn check_ruleset_order_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
) -> Array[Finding] {
  let mut global_at = -1
  let mut china_at = -1
  let mut i = 0
  while i < rules.length() {
    if rules[i].kind == "RULE-SET" && rule_reachable_at(shadowers, i) {
      let pattern = rules[i].pattern.to_lower()
      if global_at < 0 && pattern.contains("global") {
        global_at = i
      }
      if china_at < 0 && pattern.contains("china") {
        china_at = i
      }
    }
    i += 1
  }
  if global_at < 0 || china_at < 0 || global_at > china_at {
    return []
  }
  let global_r = rules[global_at]
  let china_r = rules[china_at]
  let global_class = classify_with(classifier, global_r.policy).0
  let china_class = classify_with(classifier, china_r.policy).0
  let deterministic = rule_deterministic(global_r) &&
    rule_deterministic(china_r)
  if global_class == "PROXY" && china_class == "DIRECT" && deterministic {
    [
      finding(
        "RTE-01",
        "警告",
        global_r.no,
        "Global 规则集（策略 " +
        global_r.policy +
        "，走代理）排在 China 规则集（策略 " +
        china_r.policy +
        "，直连）前面，国内域名可能先命中代理",
        "把 China 规则集（DIRECT）挪到 Global 规则集前面",
      ),
    ]
  } else if global_class == "UNKNOWN" ||
    china_class == "UNKNOWN" ||
    !deterministic {
    [
      finding(
        "RTE-01",
        "提示",
        global_r.no,
        "Global 规则集排在 China 规则集前面，但策略类别静态未知（Global=" +
        global_r.policy +
        "，China=" +
        china_r.policy +
        "），是否误走代理取决于策略组当前选择",
        "确认两个规则集的策略：China 应直连且排在 Global 之前",
      ),
    ]
  } else {
    []
  }
}

///|
/// RTE-02 字节系国内大流量 CDN（zjcdn/bytecdn，仅查这两个）没有显式
/// 直连规则。覆盖方式：DOMAIN-SUFFIX 后缀覆盖、DOMAIN-KEYWORD 关键词
/// 是 CDN 域名子串、DOMAIN-WILDCARD 通配覆盖子域（裸域 DOMAIN 只匹配
/// 单个主机名，不覆盖 CDN 子域，不算数）；规则须有效覆盖 DIRECT
/// （可达，或被 DIRECT 规则遮蔽）。降级为提示：China 规则集可能已
/// 收录直连，缺显式规则不等于确定误走代理，需结合模拟表/实测确认。
pub fn check_domestic_cdn(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_domestic_cdn_ctx(rules, classifier, shadowers)
}

///|
/// 同 check_domestic_cdn，复用已解析规则/归类器/遮蔽索引。
pub fn check_domestic_cdn_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
) -> Array[Finding] {
  let findings : Array[Finding] = []
  for cdn in ["zjcdn.com", "bytecdn.cn"] {
    let mut covered = false
    let mut i = 0
    while i < rules.length() && !covered {
      let pattern = normalize_domain_pattern(rules[i].pattern.to_lower())
      let covers_cdn = !pattern.is_empty() &&
        (
          (
            rules[i].kind == "DOMAIN-SUFFIX" &&
            (pattern == cdn || cdn.has_suffix("." + pattern))
          ) ||
          (rules[i].kind == "DOMAIN-KEYWORD" && cdn.contains(pattern)) ||
          (
            rules[i].kind == "DOMAIN-WILDCARD" &&
            (pattern == "*." + cdn || wildcard_match(pattern, "x." + cdn))
          )
        )
      if covers_cdn &&
        rule_covers_class(rules, shadowers, i, classifier, "DIRECT") {
        covered = true
      }
      i += 1
    }
    if !covered {
      findings.push(
        finding(
          "RTE-02",
          "提示",
          0,
          "字节系 CDN " +
          cdn +
          " 没有显式直连规则；China 规则集可能已收录，静态无法确定是否误走代理",
          "保险起见在 Global 规则集之前加 DOMAIN-SUFFIX," +
          cdn +
          ",DIRECT",
        ),
      )
    }
  }
  findings
}

///|
/// RTE-03 PCDN 域名规则未拒绝：PCDN 会占用上行带宽偷偷跑流量。
/// 只看可达的域名类规则（FINAL 后/被遮蔽的不算数，遮蔽者是 REJECT
/// 时实际已被拒绝），不看节点名等无关行。
pub fn check_pcdn(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  check_pcdn_ctx(rules, classifier, shadowers)
}

///|
/// 同 check_pcdn，复用已解析规则/归类器/遮蔽索引。
pub fn check_pcdn_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
  shadowers : Array[Int32],
) -> Array[Finding] {
  let findings : Array[Finding] = []
  let mut i = 0
  while i < rules.length() {
    let rule = rules[i]
    let is_domain_rule = rule.kind == "DOMAIN" ||
      rule.kind == "DOMAIN-SUFFIX" ||
      rule.kind == "DOMAIN-KEYWORD" ||
      rule.kind == "DOMAIN-WILDCARD"
    if is_domain_rule &&
      rule.format_problem.is_empty() &&
      rule_reachable_at(shadowers, i) &&
      rule.pattern.to_lower().contains("pcdn") &&
      classify_with(classifier, rule.policy).0 != "REJECT" {
      let unknown = classify_with(classifier, rule.policy).0 == "UNKNOWN"
      findings.push(
        finding(
          "RTE-03",
          "提示",
          rule.no,
          if unknown {
            "PCDN 相关域名规则策略静态未知，不能确认已拒绝，可能占用上行带宽"
          } else {
            "PCDN 相关域名规则策略不是 REJECT，可能占用上行带宽"
          },
          "把该规则策略改成 REJECT",
        ),
      )
    }
    i += 1
  }
  findings
}

///|
/// RTE-04 FINAL 兜底：没有可确定判定的 FINAL 时未命中流量行为不可控；
/// FINAL 策略归类为直连（含只含 DIRECT 的策略组）会让国外流量直连；
/// 归类未知（混合组/未定义）降级提示。
pub fn check_final(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  check_final_ctx(rules, classifier)
}

///|
/// 同 check_final，复用已解析规则/归类器。
pub fn check_final_ctx(
  rules : Array[Rule],
  classifier : PolicyClassifier,
) -> Array[Finding] {
  let final_at = first_final_index(rules)
  if final_at >= 0 {
    let rule = rules[final_at]
    let (class, note, _) = classify_with(classifier, rule.policy)
    if class == "DIRECT" {
      return [
        finding(
          "RTE-04",
          "警告",
          rule.no,
          "FINAL 兜底实际为直连（" +
          note +
          "），未命中的国外流量会直连",
          "改成 FINAL,<你的纯代理组名>，让兜底流量走代理",
        ),
      ]
    } else if class == "UNKNOWN" {
      return [
        finding(
          "RTE-04",
          "提示",
          rule.no,
          "FINAL 兜底策略静态未知（" +
          note +
          "），未命中流量去向取决于当前选择",
          "把 FINAL 改成明确的纯代理组，让兜底行为可预测",
        ),
      ]
    } else {
      return []
    }
  }
  for rule in rules {
    if rule.kind == "FINAL" {
      return [
        finding(
          "RTE-04",
          "提示",
          rule.no,
          "FINAL 规则格式可疑或带未知参数，兜底判定未知，未命中流量行为不可控",
          "把 FINAL 改成 FINAL,<你的纯代理组名> 并放在最后一行",
        ),
      ]
    }
  }
  [
    finding(
      "RTE-04", "提示", 0, "没有 FINAL 兜底规则，未命中任何规则的流量行为不可控",
      "在 [Rule] 最后加 FINAL,<你的纯代理组名>",
    ),
  ]
}
