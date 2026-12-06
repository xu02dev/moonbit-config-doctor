/// 路由类检查：规则集顺序、国内大流量 CDN 未直连、PCDN 未拒绝、FINAL 兜底。
/// 这类问题不泄漏，但会让国内流量误走代理，白耗节点流量。

///|
/// RTE-01 Global 规则集排在 China 前面：国内域名先命中代理规则集。
pub fn check_ruleset_order(lines : Array[ConfigLine]) -> Array[Finding] {
  let global_line = find_line(lines, ["rule-set", "global"])
  let china_line = find_line(lines, ["rule-set", "china"])
  if global_line > 0 && china_line > 0 && global_line < china_line {
    [
      finding(
        "RTE-01", "警告", global_line, "Global 规则集排在 China 规则集前面，国内域名可能先命中代理",
        "把 China 规则集（DIRECT）挪到 Global 规则集前面",
      ),
    ]
  } else {
    []
  }
}

///|
/// RTE-02 常见国内大流量 CDN 未直连：字节系（zjcdn/bytecdn）等视频 CDN
/// 没被规则集收录时，会落到 FINAL,PROXY 白耗节点流量。
pub fn check_domestic_cdn(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for cdn in ["zjcdn.com", "bytecdn.cn"] {
    if find_line(lines, [cdn, "direct"]) == 0 {
      findings.push(
        finding(
          "RTE-02",
          "警告",
          0,
          "国内大流量 CDN " +
          cdn +
          " 没有直连规则，可能误走代理耗流量",
          "在 Global 规则集之前加 DOMAIN-SUFFIX," + cdn + ",DIRECT",
        ),
      )
    }
  }
  findings
}

///|
/// RTE-03 PCDN 域名出现但未拒绝：PCDN 会占用上行带宽偷偷跑流量。
pub fn check_pcdn(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for line in lines {
    if has(line, "pcdn") && !has(line, "reject") {
      findings.push(
        finding(
          "RTE-03",
          "提示",
          line.no,
          "PCDN 相关域名未拒绝，可能占用上行带宽",
          "把该规则策略改成 REJECT",
        ),
      )
    }
  }
  findings
}

///|
/// RTE-04 FINAL 兜底：没有 FINAL 时未命中流量行为不可控；
/// FINAL,DIRECT 会让本应走代理的流量直连。
pub fn check_final(lines : Array[ConfigLine]) -> Array[Finding] {
  let final_line = find_line(lines, ["final"])
  if final_line == 0 {
    [
      finding(
        "RTE-04", "提示", 0, "没有 FINAL 兜底规则，未命中任何规则的流量行为不可控",
        "在 [Rule] 最后加 FINAL,Proxy（或你的代理组名）",
      ),
    ]
  } else if find_line(lines, ["final", "direct"]) > 0 {
    [
      finding(
        "RTE-04", "警告", final_line, "FINAL 兜底是 DIRECT，未命中的国外流量会直连",
        "改成 FINAL,Proxy，让兜底流量走代理",
      ),
    ]
  } else {
    []
  }
}
