/// 用脱敏示例配置验证检查逻辑：bad 应触发多条严重项并能模拟出
/// 误路由证据，good 应干净且模拟全部符合期望。

///|
const BAD_CONF : String =
  #|[General]
  #|dns-server = 223.5.5.5, system
  #|ipv6 = true
  #|
  #|[Rule]
  #|DOMAIN-SUFFIX,douyin.com,Proxy
  #|DOMAIN-SUFFIX,google.com,DIRECT
  #|DOMAIN-KEYWORD,com,Proxy
  #|DOMAIN-SUFFIX,baidu.com,DIRECT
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
  #|DOMAIN-KEYWORD,stun,REJECT
  #|DEST-PORT,3478,REJECT
  #|DEST-PORT,5349,REJECT
  #|DEST-PORT,19302,REJECT
  #|DOMAIN-SUFFIX,douyin.com,DIRECT
  #|DOMAIN-SUFFIX,zjcdn.com,DIRECT
  #|DOMAIN-SUFFIX,bytecdn.cn,DIRECT
  #|DOMAIN-SUFFIX,weixin.qq.com,DIRECT
  #|DOMAIN-SUFFIX,baidu.com,DIRECT
  #|DOMAIN-SUFFIX,taobao.com,DIRECT
  #|DOMAIN-SUFFIX,google.com,Proxy
  #|DOMAIN-SUFFIX,youtube.com,Proxy
  #|DOMAIN-SUFFIX,chatgpt.com,Proxy
  #|DOMAIN-SUFFIX,claude.ai,Proxy
  #|DOMAIN-SUFFIX,github.com,Proxy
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
fn sim_of(content : String, domain : String) -> SimResult {
  for result in simulate_all(content) {
    if result.domain == domain {
      return result
    }
  }
  {
    domain: "",
    expect: "",
    label: "",
    hit_no: -1,
    hit_raw: "",
    policy: "",
    policy_class: "",
    uncertain_no: 0,
    uncertain_raw: "",
  }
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
test "json report contains codes and simulation" {
  let json = format_json_full(BAD_CONF)
  assert_true(json.contains("DNS-02"))
  assert_true(json.contains("\"simulation\""))
  assert_true(json.contains("www.douyin.com"))
}

///|
test "simulation proves domestic misrouting in bad.conf" {
  // 抖音首条命中 DOMAIN-SUFFIX,douyin.com,Proxy：国内误走代理，有行号证据
  let douyin = sim_of(BAD_CONF, "www.douyin.com")
  assert_eq(douyin.policy_class, "PROXY")
  assert_eq(douyin.expect, "DIRECT")
  assert_true(douyin.hit_raw.contains("douyin.com"))
  // 百度直连规则被前面的 DOMAIN-KEYWORD,com 遮蔽，实际命中关键词规则
  let baidu = sim_of(BAD_CONF, "www.baidu.com")
  assert_eq(baidu.policy_class, "PROXY")
  assert_true(baidu.hit_raw.contains("DOMAIN-KEYWORD,com"))
  // Google 被写成直连：国外误走直连
  let google = sim_of(BAD_CONF, "www.google.com")
  assert_eq(google.policy_class, "DIRECT")
  assert_eq(google.expect, "PROXY")
  // STUN 没有被拒绝（命中关键词 com 走代理）
  let stun = sim_of(BAD_CONF, "stun.l.google.com")
  assert_true(stun.policy_class != "REJECT")
  let findings = check_config(BAD_CONF)
  assert_true(has_code(findings, "SIM-01"))
  assert_true(has_code(findings, "SIM-02"))
  assert_true(has_code(findings, "SIM-03"))
  assert_true(has_code(findings, "SIM-04"))
}

///|
test "simulation of good.conf matches every expectation" {
  for result in simulate_all(GOOD_CONF) {
    assert_eq(result.policy_class, result.expect)
    assert_eq(result.uncertain_no, 0)
  }
  assert_eq(sim_of(GOOD_CONF, "www.douyin.com").policy, "DIRECT")
  assert_eq(sim_of(GOOD_CONF, "chatgpt.com").policy_class, "PROXY")
  assert_eq(sim_of(GOOD_CONF, "stun.l.google.com").policy_class, "REJECT")
}

///|
test "ruleset before definite rule is reported as uncertain, not guessed" {
  let conf =
    #|[Rule]
    #|RULE-SET,https://example.com/China.list,DIRECT
    #|DOMAIN-SUFFIX,douyin.com,Proxy
    #|FINAL,Proxy
    #|
  let douyin = sim_of(conf, "www.douyin.com")
  assert_eq(douyin.policy_class, "PROXY")
  assert_true(douyin.uncertain_no > 0)
  assert_true(has_code(check_simulation(conf), "SIM-05"))
}

///|
test "wildcard and cidr matching" {
  assert_true(wildcard_match("*.google.com", "stun.l.google.com"))
  assert_true(wildcard_match("stun.*.*", "stun.l.google.com"))
  assert_false(wildcard_match("*.google.com", "www.baidu.com"))
  assert_true(cidr_match("192.168.0.0/16", "192.168.1.10"))
  assert_false(cidr_match("192.168.0.0/16", "10.0.0.1"))
  assert_true(cidr_match("0.0.0.0/0", "8.8.8.8"))
}
