/// WebRTC 类检查：STUN 域名/端口未拦截会让浏览器把真实 IP 发给 STUN 服务器，
/// 绕过代理。注意 App 内的「禁用 STUN」开关配置文件管不了，报告里会单独提醒。

///|
/// RTC-01 STUN/TURN 域名未拦截。
pub fn check_stun_domain(lines : Array[ConfigLine]) -> Array[Finding] {
  if find_line(lines, ["stun", "reject"]) > 0 {
    []
  } else {
    [
      finding(
        "RTC-01", "严重", 0, "没有拦截 STUN 域名的规则，WebRTC 可能暴露真实 IP",
        "加 DOMAIN-KEYWORD,stun,REJECT（或更精确的 DOMAIN-SUFFIX 规则）",
      ),
    ]
  }
}

///|
/// RTC-02 STUN 端口未拦截：3478（STUN）、5349（STUN over TLS）、
/// 19302–19309（Google STUN 常用段，至少拦 19302）。
pub fn check_stun_ports(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for port in ["3478", "5349", "19302"] {
    if find_line(lines, ["dest-port", port, "reject"]) == 0 {
      findings.push(
        finding(
          "RTC-02",
          "严重",
          0,
          "STUN 端口 " + port + " 未拦截，UDP 包可能绕过代理",
          "加 DEST-PORT," + port + ",REJECT",
        ),
      )
    }
  }
  findings
}

///|
/// RTC-03 伪造 stun-response-ip：有些泄漏检测站会把伪造应答误判成泄漏，
/// 排查时容易被误导；真拦截靠 RTC-01/02 的 REJECT 规则。
pub fn check_stun_response(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for line in lines {
    if has(line, "stun-response-ip") {
      findings.push(
        finding(
          "RTC-03",
          "提示",
          line.no,
          "配置了 stun-response-ip 伪造应答，泄漏检测站可能误判",
          "删掉伪造应答，改用 STUN 域名/端口 REJECT 真拦截",
        ),
      )
    }
  }
  findings
}
