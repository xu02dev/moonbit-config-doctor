/// DNS 类检查：明文 DNS、系统 DNS 回退、GEOIP 缺 no-resolve、IPv6 未关、
/// 未配置 DNS。判定按精确 key + token 结构和结构化规则，不做全文子串
/// 匹配：`ipv6-vif` 不是 `ipv6`，`reject-svcb = true` 是保护不是开启，
/// `system.example.com` 不是 system 回退，`https://1.1.1.1/dns-query`
/// 是加密 DoH 不是明文，RULE-SET 的 URL 里带 geoip 字样不误报。
/// GEOIP 检查统一可达性口径：FINAL 之后/被完全遮蔽的规则不算数。

///|
fn is_encrypted_dns_token(token : String) -> Bool {
  token.has_prefix("https://") ||
  token.has_prefix("tls://") ||
  token.has_prefix("quic://") ||
  token.has_prefix("h3://")
}

///|
/// DNS-01 明文 DNS（裸 IP/主机名 token，未加密，运营商可见查询）。
/// DNS-02 系统 DNS 回退（token 恰好是 system）。
/// DNS-05 没配置 dns-server（没写、或写了空值），走 App/系统默认，
/// 静态无法确认是否加密。key 精确匹配，`dns-server-foo` 不算。
pub fn check_dns_servers(lines : Array[ConfigLine]) -> Array[Finding] {
  let findings : Array[Finding] = []
  let mut saw_dns_server = false
  for line in lines {
    if line.section != "general" {
      continue
    }
    let key = key_of(line)
    if key != "dns-server" && key != "fallback-dns-server" {
      continue
    }
    let value = match line.lower.split_once("=") {
      Some((_, rest)) => rest.to_owned()
      None => ""
    }
    let mut plain_reported = false
    let mut saw_token = false
    for token_raw in value.split(",") {
      let token = token_raw.to_owned().trim().to_owned()
      if token.is_empty() {
        continue
      }
      saw_token = true
      if token == "system" {
        findings.push(
          finding(
            "DNS-02",
            "严重",
            line.no,
            "DNS 配置包含 system 回退，加密 DNS 超时时会回退到系统/运营商解析",
            "删掉 system，只保留加密 DNS（https://…/dns-query 或 tls://…）",
          ),
        )
      } else if !is_encrypted_dns_token(token) && !plain_reported {
        findings.push(
          finding(
            "DNS-01",
            "警告",
            line.no,
            "明文 DNS 服务器 " +
            token +
            " 未加密，查询内容对运营商可见",
            "换成加密 DNS，如 https://dns.example.com/dns-query",
          ),
        )
        plain_reported = true
      }
    }
    if key == "dns-server" && saw_token {
      saw_dns_server = true
    }
  }
  if !saw_dns_server {
    findings.push(
      finding(
        "DNS-05", "提示", 0, "没有配置 dns-server（或值为空），走 App/系统默认解析，静态无法确认是否加密",
        "在 [General] 明确写加密 DNS，如 dns-server = https://dns.example.com/dns-query",
      ),
    )
  }
  findings
}

///|
/// DNS-03 GEOIP 规则缺 no-resolve：判断 IP 归属前会先在本地解析域名，
/// 本应走代理的域名也被本地 DNS 解析一遍。只看 kind=GEOIP 的结构化
/// 规则和它的参数；FINAL 之后/被完全遮蔽/格式可疑的 GEOIP 不算数
/// （不可达或已由 SIM-10 报告）。
pub fn check_geoip(lines : Array[ConfigLine]) -> Array[Finding] {
  let rules = parse_rules(lines)
  let shadowers = compute_shadowers(rules)
  let findings : Array[Finding] = []
  let mut i = 0
  while i < rules.length() {
    let rule = rules[i]
    if rule.kind == "GEOIP" &&
      rule.format_problem.is_empty() &&
      rule_reachable_at(shadowers, i) &&
      !has_no_resolve(rule) {
      findings.push(
        finding(
          "DNS-03",
          "严重",
          rule.no,
          "GEOIP 规则缺 no-resolve，域名会先被本地 DNS 解析",
          "改成 GEOIP,CN,DIRECT,no-resolve",
        ),
      )
    }
    i += 1
  }
  findings
}

///|
/// DNS-04 IPv6 打开：很多分流规则只覆盖 IPv4，IPv6 流量可能绕过代理直连。
/// 精确 key 匹配：只认 `ipv6 = true` 和显式开启 SVCB 的写法
/// （`svcb = true` / `enable-svcb = true`）；`ipv6-vif`、`reject-svcb = true`
/// （拒绝 SVCB 是保护）都不误报。没写不等于已关闭，README 边界注明。
pub fn check_ipv6(lines : Array[ConfigLine]) -> Array[Finding] {
  for line in lines {
    if line.section != "general" {
      continue
    }
    if value_of(line, "ipv6") == "true" {
      return [
        finding(
          "DNS-04",
          "警告",
          line.no,
          "ipv6 = true，IPv6 流量可能绕过只覆盖 IPv4 的分流规则",
          "不需要 IPv6 时改成 ipv6 = false，并拒绝 SVCB/HTTPS 查询",
        ),
      ]
    }
    if value_of(line, "svcb") == "true" ||
      value_of(line, "enable-svcb") == "true" {
      return [
        finding(
          "DNS-04",
          "警告",
          line.no,
          "SVCB/HTTPS 查询被显式开启，可能绕过分流规则拿到直连地址",
          "关闭 SVCB 查询，或拒绝 SVCB/HTTPS 类型的 DNS 查询",
        ),
      ]
    }
  }
  []
}
