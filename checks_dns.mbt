/// DNS 类检查：明文 DNS、系统 DNS 回退、GEOIP 缺 no-resolve、IPv6 未关。

///|
fn starts_with_digit(s : String) -> Bool {
  if s.is_empty() {
    return false
  }
  let c = s[0]
  c >= '0' && c <= '9'
}

///|
/// DNS-01 明文 DNS：dns-server 里出现 IP 型服务器（未加密，运营商可见查询）。
/// DNS-02 系统 DNS 回退：dns-server / fallback-dns-server 里有 system，
/// 加密 DNS 一超时就回退到运营商解析，等于泄漏。
pub fn check_dns_servers(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for line in lines {
    if line.section != "general" {
      continue
    }
    let value = value_of(line, "dns-server")
    let fallback = value_of(line, "fallback-dns-server")
    let combined = value + "," + fallback
    if combined.contains("system") {
      findings.push(
        finding(
          "DNS-02",
          "严重",
          line.no,
          "DNS 配置包含 system 回退，加密 DNS 超时时会回退到系统/运营商解析",
          "删掉 system，只保留加密 DNS（https://…/dns-query 或 tls://…）",
        ),
      )
    }
    for token in combined.split(",") {
      let server = token.to_owned().trim().to_owned()
      if starts_with_digit(server) {
        findings.push(
          finding(
            "DNS-01",
            "警告",
            line.no,
            "明文 DNS 服务器 " +
            server +
            " 未加密，查询内容对运营商可见",
            "换成加密 DNS，如 https://dns.example.com/dns-query",
          ),
        )
        break
      }
    }
  }
  findings
}

///|
/// DNS-03 GEOIP 缺 no-resolve：判断 IP 归属前会先在本地解析域名，
/// 本应走代理的域名也被本地 DNS 解析一遍。
pub fn check_geoip(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for line in lines {
    if has(line, "geoip") && !has(line, "no-resolve") {
      findings.push(
        finding(
          "DNS-03",
          "严重",
          line.no,
          "GEOIP 规则缺 no-resolve，域名会先被本地 DNS 解析",
          "改成 GEOIP,CN,DIRECT,no-resolve",
        ),
      )
    }
  }
  findings
}

///|
/// DNS-04 IPv6 打开：很多分流规则只覆盖 IPv4，IPv6 流量可能绕过代理直连。
pub fn check_ipv6(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  for line in lines {
    if line.section == "general" && value_of(line, "ipv6") == "true" {
      findings.push(
        finding(
          "DNS-04",
          "警告",
          line.no,
          "ipv6 = true，IPv6 流量可能绕过只覆盖 IPv4 的分流规则",
          "不需要 IPv6 时改成 ipv6 = false，并拒绝 SVCB/HTTPS 查询",
        ),
      )
    }
  }
  findings
}
