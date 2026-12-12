/// 汇总全部检查并格式化报告（文本 / JSON）。

///|
/// 对整份配置跑全部检查：静态检查（DNS/WebRTC/路由）+
/// 规则命中模拟诊断（SIM-*，带模拟证据），返回发现列表（严重在前）。
pub fn check_config(content : String) -> Array[Finding] {
  check_config_probes(content, builtin_probes())
}

///|
/// 同 check_config，但模拟诊断使用指定探针（内置 + --probe 自定义），
/// 自定义探针的误路由同样进发现列表和退出码。
pub fn check_config_probes(
  content : String,
  probes : Array[Probe],
) -> Array[Finding] {
  // 整份体检只解析一遍：规则/组/节点/归类器/遮蔽索引各算一次，
  // 各检查共用（此前每项检查各自重解析，万行配置重复计算近十遍）。
  let lines = parse_lines(content)
  let rules = parse_rules(lines)
  let groups = parse_proxy_groups(lines)
  let nodes = parse_proxy_nodes(lines)
  let classifier = policy_classifier(groups, nodes)
  let shadowers = compute_shadowers(rules)
  let all : Array[Finding] = []
  all.append(check_dns_servers(lines))
  all.append(check_geoip_ctx(rules, shadowers))
  all.append(check_ipv6(lines))
  all.append(check_stun_domain_ctx(rules, classifier, shadowers))
  all.append(check_stun_ports_ctx(rules, classifier, shadowers))
  all.append(check_stun_response(lines))
  all.append(check_ruleset_order_ctx(rules, classifier, shadowers))
  all.append(check_domestic_cdn_ctx(rules, classifier, shadowers))
  all.append(check_pcdn_ctx(rules, classifier, shadowers))
  all.append(check_final_ctx(rules, classifier))
  all.append(
    check_simulation_ctx(
      lines, rules, groups, nodes, classifier, shadowers, probes,
    ),
  )
  let sorted : Array[Finding] = []
  // 格式守卫 CFG-01 置顶：输入格式不对时先说清，其余结论才有上下文
  for item in all {
    if item.code == "CFG-01" {
      sorted.push(item)
    }
  }
  for level in ["严重", "警告", "提示"] {
    for item in all {
      if item.level == level && item.code != "CFG-01" {
        sorted.push(item)
      }
    }
  }
  sorted
}

///|
fn count_level(findings : Array[Finding], level : String) -> Int32 {
  let mut n = 0
  for item in findings {
    if item.level == level {
      n += 1
    }
  }
  n
}

///|
/// 文本报告：每条发现带编号、级别、行号、说明和修复建议。
pub fn format_report(findings : Array[Finding], source_name : String) -> String {
  let mut out = "Config Doctor 体检报告：" + source_name + "\n"
  if findings.is_empty() {
    out += "✅ 没发现静态问题（不保证实际出口无泄漏，是否真漏需实测，见 README「能力边界与证据链」）。\n"
  } else {
    out += "共 " +
      findings.length().to_string() +
      " 条：严重 " +
      count_level(findings, "严重").to_string() +
      "，警告 " +
      count_level(findings, "警告").to_string() +
      "，提示 " +
      count_level(findings, "提示").to_string() +
      "\n\n"
    for item in findings {
      let where_ = if item.line > 0 {
        "第 " + item.line.to_string() + " 行"
      } else {
        "整份配置"
      }
      out += "[" +
        item.level +
        "] " +
        item.code +
        "（" +
        where_ +
        "）" +
        item.message +
        "\n  修复：" +
        item.fix +
        "\n"
    }
  }
  out += "\n需在 App 里确认（配置文件管不了）：Shadowrocket 设置 → UDP → " +
    "开启「禁用 STUN」、关闭 UDP 转发、全局路由选「配置」。\n" +
    "说明：本工具只做本地静态检查，不联网、不上传配置；报告会回显规则原文，" +
    "分享前请先脱敏（规则集 URL 可能带 token）。探针期望是通行默认画像" +
    "（国内直连/国外代理/STUN 拒绝，普通探针按 TCP/443、STUN 按 UDP/3478 模拟）。\n"
  out
}

///|
/// 完整文本报告：体检发现 + 规则命中模拟表。
pub fn format_report_full(content : String, source_name : String) -> String {
  format_report_full_probes(content, source_name, builtin_probes())
}

///|
/// 完整文本报告（指定探针，含 --probe 自定义探针）。
pub fn format_report_full_probes(
  content : String,
  source_name : String,
  probes : Array[Probe],
) -> String {
  format_report(check_config_probes(content, probes), source_name) +
  "\n" +
  format_simulation(simulate_with_probes(content, probes))
}

///|
fn json_escape(s : String) -> String {
  // 快路径：无需要转义的字符时原样返回。逐字拼接对长字符串是
  // 平方级（大策略组的归类说明曾让 JSON 输出慢到分钟级）。
  let mut needs_escape = false
  for c in s {
    if c == '"' || c == '\\' || c < ' ' {
      needs_escape = true
      break
    }
  }
  if !needs_escape {
    return s
  }
  let hex = "0123456789abcdef"
  let mut out = ""
  for c in s {
    match c {
      '"' => out += "\\\""
      '\\' => out += "\\\\"
      '\n' => out += "\\n"
      '\r' => out += "\\r"
      '\t' => out += "\\t"
      _ =>
        if c < ' ' {
          let code = c.to_int()
          let digits = chars_of(hex)
          out += "\\u00\{digits[code / 16]}\{digits[code % 16]}"
        } else {
          out += "\{c}"
        }
    }
  }
  out
}

///|
/// JSON 报告，方便接脚本或 CI。
pub fn format_json(findings : Array[Finding]) -> String {
  let mut out = "{\"findings\":["
  let mut first = true
  for item in findings {
    if !first {
      out += ","
    }
    first = false
    out += "{\"code\":\"" +
      item.code +
      "\",\"level\":\"" +
      item.level +
      "\",\"line\":" +
      item.line.to_string() +
      ",\"message\":\"" +
      json_escape(item.message) +
      "\",\"fix\":\"" +
      json_escape(item.fix) +
      "\"}"
  }
  out += "]}"
  out
}

///|
/// 完整 JSON 报告：findings + simulation 数组（每个探针的期望/实际/命中行）。
pub fn format_json_full(content : String) -> String {
  format_json_full_probes(content, builtin_probes())
}

///|
/// 完整 JSON 报告（指定探针）：findings 与 simulation 都含自定义探针。
pub fn format_json_full_probes(
  content : String,
  probes : Array[Probe],
) -> String {
  format_json_parts(
    check_config_probes(content, probes),
    simulate_with_probes(content, probes),
  )
}

///|
/// simulate 子命令的 JSON：findings 只含模拟诊断（SIM-*），
/// simulation 含全部探针（含自定义）。与文本版口径一致。
pub fn format_json_simulation(
  content : String,
  probes : Array[Probe],
) -> String {
  format_json_parts(
    check_simulation_probes(content, probes),
    simulate_with_probes(content, probes),
  )
}

///|
/// JSON 报告拼装：findings + simulation（调用方算好传入，避免重复体检）。
pub fn format_json_parts(
  findings : Array[Finding],
  results : Array[SimResult],
) -> String {
  let mut out = "{\"findings\":["
  let mut first = true
  for item in findings {
    if !first {
      out += ","
    }
    first = false
    out += "{\"code\":\"" +
      item.code +
      "\",\"level\":\"" +
      item.level +
      "\",\"line\":" +
      item.line.to_string() +
      ",\"message\":\"" +
      json_escape(item.message) +
      "\",\"fix\":\"" +
      json_escape(item.fix) +
      "\"}"
  }
  out += "],\"simulation\":["
  first = true
  for result in results {
    if !first {
      out += ","
    }
    first = false
    out += "{\"domain\":\"" +
      json_escape(result.domain) +
      "\",\"label\":\"" +
      json_escape(result.label) +
      "\",\"expect\":\"" +
      result.expect +
      "\",\"policy\":\"" +
      json_escape(result.policy) +
      "\",\"policy_class\":\"" +
      result.policy_class +
      "\",\"policy_note\":\"" +
      json_escape(result.policy_note) +
      "\",\"hit_line\":" +
      result.hit_no.to_string() +
      ",\"hit_rule\":\"" +
      json_escape(result.hit_raw) +
      "\",\"uncertain_line\":" +
      result.uncertain_no.to_string() +
      "}"
  }
  out += "]}"
  out
}
