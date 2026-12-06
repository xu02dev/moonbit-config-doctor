/// 用脱敏示例配置验证检查逻辑：bad 应触发多条严重项，good 应干净。

///|
const BAD_CONF : String =
  #|[General]
  #|dns-server = 223.5.5.5, system
  #|ipv6 = true
  #|
  #|[Rule]
  #|RULE-SET,https://example.com/Global.list,Proxy
  #|RULE-SET,https://example.com/China.list,DIRECT
  #|GEOIP,CN,DIRECT
  #|FINAL,Proxy
  #|

///|
const GOOD_CONF : String =
  #|[General]
  #|dns-server = https://dns.example.com/dns-query
  #|ipv6 = false
  #|
  #|[Rule]
  #|DOMAIN-SUFFIX,stun.example.com,REJECT
  #|DEST-PORT,3478,REJECT
  #|DEST-PORT,5349,REJECT
  #|DEST-PORT,19302,REJECT
  #|DOMAIN-SUFFIX,zjcdn.com,DIRECT
  #|DOMAIN-SUFFIX,bytecdn.cn,DIRECT
  #|RULE-SET,https://example.com/China.list,DIRECT
  #|RULE-SET,https://example.com/Global.list,Proxy
  #|GEOIP,CN,DIRECT,no-resolve
  #|FINAL,Proxy
  #|

///|
fn has_code(findings : Array[Finding], code : String) -> Bool {
  for item in findings {
    if item.code == code {
      return true
    }
  }
  false
}

///|
test "bad.conf triggers the serious checks" {
  let findings = check_config(BAD_CONF)
  assert_true(has_code(findings, "DNS-01"))
  assert_true(has_code(findings, "DNS-02"))
  assert_true(has_code(findings, "DNS-03"))
  assert_true(has_code(findings, "DNS-04"))
  assert_true(has_code(findings, "RTC-01"))
  assert_true(has_code(findings, "RTC-02"))
  assert_true(has_code(findings, "RTE-01"))
  assert_true(has_code(findings, "RTE-02"))
}

///|
test "good.conf is clean" {
  let findings = check_config(GOOD_CONF)
  assert_eq(findings.length(), 0)
}

///|
test "json report contains codes" {
  let json = format_json(check_config(BAD_CONF))
  assert_true(json.contains("DNS-02"))
}
