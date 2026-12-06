/// 汇总全部检查并格式化报告（文本 / JSON）。

///|
/// 对整份配置跑全部 11 条检查，返回发现列表（严重在前）。
pub fn check_config(content : String) -> Array[Finding] {
  let lines = parse_lines(content)
  let all : Array[Finding] = []
  all.append(check_dns_servers(lines))
  all.append(check_geoip(lines))
  all.append(check_ipv6(lines))
  all.append(check_stun_domain(lines))
  all.append(check_stun_ports(lines))
  all.append(check_stun_response(lines))
  all.append(check_ruleset_order(lines))
  all.append(check_domestic_cdn(lines))
  all.append(check_pcdn(lines))
  all.append(check_final(lines))
  let sorted : Array[Finding] = []
  for level in ["严重", "警告", "提示"] {
    for item in all {
      if item.level == level {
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
    out += "✅ 没发现问题。\n"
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
    "开启「禁用 STUN」、关闭 UDP 转发、全局路由选「配置」。\n"
  out
}

///|
fn json_escape(s : String) -> String {
  let mut out = ""
  for c in s {
    match c {
      '"' => out += "\\\""
      '\\' => out += "\\\\"
      '\n' => out += "\\n"
      _ => out += "\{c}"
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
