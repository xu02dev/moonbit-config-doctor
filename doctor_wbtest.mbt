/// 测试分两层：
/// 1) 直接读 fixtures/*.conf 真实文件，断言 README 宣称的数字
///    （bad 发现总数/分级、good 干净、boundary 边界判定），防漂移；
/// 2) 每条驳回/审查修复一个内嵌回归用例（M1–M7）。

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
fn count_code(findings : Array[Finding], code : String) -> Int32 {
  let mut n = 0
  for item in findings {
    if item.code == code {
      n += 1
    }
  }
  n
}

///|
fn count_level_of(findings : Array[Finding], level : String) -> Int32 {
  let mut n = 0
  for item in findings {
    if item.level == level {
      n += 1
    }
  }
  n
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
    policy_note: "",
    policy_undefined: false,
    policy_unknown_kind: "",
    uncertain_no: 0,
    uncertain_raw: "",
    uncertain_kind: "",
  }
}

///|
async test "fixtures/bad.conf matches README numbers" {
  let content = @fs.read_text("fixtures/bad.conf")
  let findings = check_config(content)
  assert_eq(findings.length(), 20)
  assert_eq(count_level_of(findings, "严重"), 8)
  assert_eq(count_level_of(findings, "警告"), 9)
  assert_eq(count_level_of(findings, "提示"), 3)
  for
    code in [
      "DNS-01", "DNS-02", "DNS-03", "DNS-04", "RTC-01", "RTC-02", "RTE-01", "RTE-02",
      "SIM-01", "SIM-02", "SIM-03", "SIM-04", "SIM-05",
    ] {
    assert_true(has_code(findings, code))
  }
  // 抖音首条命中 Proxy 组（只含节点）：国内误走代理，有行号证据
  let douyin = sim_of(content, "www.douyin.com")
  assert_eq(douyin.policy_class, "PROXY")
  assert_true(douyin.hit_raw.contains("douyin.com"))
  // 百度直连规则被 DOMAIN-KEYWORD,com 遮蔽
  let baidu = sim_of(content, "www.baidu.com")
  assert_eq(baidu.policy_class, "PROXY")
  assert_true(baidu.hit_raw.contains("DOMAIN-KEYWORD,com"))
  assert_eq(sim_of(content, "www.google.com").policy_class, "DIRECT")
  assert_true(sim_of(content, "stun.l.google.com").policy_class != "REJECT")
}

///|
async test "fixtures/good.conf is clean and probes all match" {
  let content = @fs.read_text("fixtures/good.conf")
  assert_eq(check_config(content).length(), 0)
  for result in simulate_all(content) {
    assert_eq(result.policy_class, result.expect)
    assert_eq(result.uncertain_no, 0)
  }
}

///|
async test "fixtures/boundary.conf proves the boundary cases" {
  let content = @fs.read_text("fixtures/boundary.conf")
  // 只含 DIRECT 的组（含嵌套）判直连，不误报代理
  assert_eq(sim_of(content, "www.douyin.com").policy_class, "DIRECT")
  assert_eq(sim_of(content, "www.baidu.com").policy_class, "DIRECT")
  // DIRECT+节点混合组判未知，报 SIM-07 不报确定误路由
  let google = sim_of(content, "www.google.com")
  assert_eq(google.policy_class, "UNKNOWN")
  let findings = check_simulation(content)
  assert_true(has_code(findings, "SIM-07"))
  // 不带 no-resolve 的 IP-CIDR 在域名规则前：可能优先命中，未知
  assert_true(sim_of(content, "www.douyin.com").uncertain_no > 0)
  assert_true(has_code(findings, "SIM-05"))
  // 纯代理组判代理；STUN 域名规则在 IP 规则前，确定拒绝
  assert_eq(sim_of(content, "www.youtube.com").policy_class, "PROXY")
  assert_eq(sim_of(content, "stun.l.google.com").policy_class, "REJECT")
  assert_eq(sim_of(content, "stun.l.google.com").uncertain_no, 0)
}

///|
test "M1/M3 group classification: direct-only, nested, mixed, undefined" {
  let conf =
    #|[Proxy]
    #|NodeHK = ss, hk.example.com, 443
    #|
    #|[Proxy Group]
    #|DirectOnly = select, DIRECT
    #|Nested = select, DirectOnly
    #|Mixed = url-test, DIRECT, NodeHK, url=http://example.com/generate_204, interval=300
    #|ProxyOnly = select, NodeHK
    #|
    #|[Rule]
    #|DOMAIN-SUFFIX,douyin.com,Nested
    #|DOMAIN-SUFFIX,google.com,Mixed
    #|DOMAIN-SUFFIX,youtube.com,ProxyOnly
    #|DOMAIN-SUFFIX,github.com,NoSuchGroup
    #|DOMAIN-SUFFIX,claude.ai,REJECTXYZ
    #|FINAL,ProxyOnly
    #|
  assert_eq(sim_of(conf, "www.douyin.com").policy_class, "DIRECT")
  assert_eq(sim_of(conf, "www.google.com").policy_class, "UNKNOWN")
  assert_eq(sim_of(conf, "www.youtube.com").policy_class, "PROXY")
  // 未定义策略不当代理：UNKNOWN + SIM-08
  let github = sim_of(conf, "github.com")
  assert_eq(github.policy_class, "UNKNOWN")
  assert_true(github.policy_undefined)
  assert_true(has_code(check_simulation(conf), "SIM-08"))
  // REJECTXYZ 不是 REJECT 变体（白名单），且未定义
  assert_eq(sim_of(conf, "claude.ai").policy_class, "UNKNOWN")
}

///|
test "M2 unknown rule before hit downgrades to conditional" {
  let conf =
    #|[Proxy]
    #|NodeHK = ss, hk.example.com, 443
    #|
    #|[Proxy Group]
    #|ProxyOnly = select, NodeHK
    #|
    #|[Rule]
    #|RULE-SET,https://example.com/China.list,DIRECT
    #|DOMAIN-SUFFIX,douyin.com,ProxyOnly
    #|FINAL,ProxyOnly
    #|
  let douyin = sim_of(conf, "www.douyin.com")
  assert_eq(douyin.policy_class, "PROXY")
  assert_true(douyin.uncertain_no > 0)
  let findings = check_simulation(conf)
  assert_true(has_code(findings, "SIM-05"))
  for item in findings {
    if item.code == "SIM-01" {
      // 条件性结论：降为提示且措辞含「可能」
      assert_eq(item.level, "提示")
      assert_true(item.message.contains("可能"))
    }
  }
  assert_true(format_simulation(simulate_all(conf)).contains("✗?"))
}

///|
test "M4 ip and port rules: no-resolve, resolution unknown, stun port" {
  // 不带 no-resolve 的 IP-CIDR/IP-CIDR6/GEOIP 在前：未知，可能优先命中
  for
    ip_rule in [
      "IP-CIDR,203.0.113.0/24,REJECT", "IP-CIDR6,2001:db8::/32,REJECT", "GEOIP,CN,DIRECT",
    ] {
    let conf = "[Rule]\n" +
      ip_rule +
      "\nDOMAIN-SUFFIX,douyin.com,DIRECT\nFINAL,DIRECT\n"
    assert_true(sim_of(conf, "www.douyin.com").uncertain_no > 0)
  }
  // 带 no-resolve：对域名探针确定跳过
  for
    ip_rule in [
      "IP-CIDR,203.0.113.0/24,REJECT,no-resolve", "IP-CIDR6,2001:db8::/32,REJECT,no-resolve",
      "GEOIP,CN,DIRECT,no-resolve",
    ] {
    let conf = "[Rule]\n" +
      ip_rule +
      "\nDOMAIN-SUFFIX,douyin.com,DIRECT\nFINAL,DIRECT\n"
    assert_eq(sim_of(conf, "www.douyin.com").uncertain_no, 0)
    assert_eq(sim_of(conf, "www.douyin.com").policy_class, "DIRECT")
  }
  // STUN 探针 UDP/3478：端口规则在域名规则前确定命中（含区间写法）
  let port_conf =
    #|[Rule]
    #|DEST-PORT,19302-19309,REJECT
    #|DST-PORT,3478,REJECT
    #|FINAL,DIRECT
    #|
  assert_eq(sim_of(port_conf, "stun.l.google.com").policy_class, "REJECT")
  // 普通探针 TCP/443 不命中 STUN 端口
  assert_eq(sim_of(port_conf, "www.google.com").policy_class, "DIRECT")
}

///|
test "M5 static checks use structured rules, not keywords" {
  // STUN 规则在 FINAL 之后不可达，不算拦截；节点名带 stun 也不算
  let conf =
    #|[General]
    #|dns-server = https://1.1.1.1/dns-query, system.example.com
    #|
    #|[Proxy]
    #|stun-node = ss, hk.example.com, 443
    #|
    #|[Rule]
    #|RULE-SET,https://example.com/geoip-list.txt,DIRECT
    #|FINAL,DIRECT
    #|DOMAIN-KEYWORD,stun,REJECT
    #|DEST-PORT,3478,REJECT
    #|
  let findings = check_config(conf)
  assert_true(has_code(findings, "RTC-01"))
  assert_true(has_code(findings, "RTC-02"))
  // https://1.1.1.1 是加密 DoH 不报明文；system.example.com 是明文
  // 主机名报 DNS-01，但不是 system 回退、不报 DNS-02
  assert_true(has_code(findings, "DNS-01"))
  assert_false(has_code(findings, "DNS-02"))
  // RULE-SET URL 带 geoip 字样不触发 DNS-03
  assert_false(has_code(findings, "DNS-03"))
  // FINAL 之后规则不可达
  assert_true(has_code(findings, "SIM-09"))
  // RTE-01 策略反过来（Global 直连/China 代理）不报
  let reversed =
    #|[Proxy]
    #|NodeHK = ss, hk.example.com, 443
    #|
    #|[Proxy Group]
    #|ProxyOnly = select, NodeHK
    #|
    #|[Rule]
    #|RULE-SET,https://example.com/Global.list,DIRECT
    #|RULE-SET,https://example.com/China.list,ProxyOnly
    #|FINAL,ProxyOnly
    #|
  assert_false(has_code(check_config(reversed), "RTE-01"))
}

///|
test "M6 parser robustness: bom, trailing comments, dot patterns, logic rules" {
  let conf = "\u{feff}[Rule] # 规则段\n" +
    "DOMAIN-SUFFIX,.baidu.com,DIRECT # 国内直连\n" +
    "AND,((DOMAIN-SUFFIX,google.com),(DEST-PORT,443)),DIRECT\n" +
    "FINAL,DIRECT ; 兜底\n"
  assert_eq(sim_of(conf, "www.baidu.com").policy_class, "DIRECT")
  // 逻辑规则判未知（可能优先命中），不硬拆、不乱猜策略
  let google = sim_of(conf, "www.google.com")
  assert_true(google.uncertain_no > 0)
  assert_eq(google.policy_class, "DIRECT")
}

///|
test "M7 wildcard does not shadow bare domain suffix" {
  let conf =
    #|[Rule]
    #|DOMAIN-WILDCARD,*.baidu.com,DIRECT
    #|DOMAIN-SUFFIX,baidu.com,DIRECT
    #|DOMAIN,api.baidu.com,DIRECT
    #|FINAL,DIRECT
    #|
  let findings = check_simulation(conf)
  // DOMAIN-SUFFIX,baidu.com 含裸域，不被 *.baidu.com 完全遮蔽；
  // DOMAIN,api.baidu.com 是子域，被遮蔽，只报一条
  assert_eq(count_code(findings, "SIM-04"), 1)
}

///|
test "json report escapes control characters and contains simulation" {
  let conf = "[Rule]\nDOMAIN-SUFFIX,douyin.com,DIRECT\nFINAL,DIRECT\n"
  let json = format_json_full(conf)
  assert_true(json.contains("\"simulation\""))
  assert_true(json.contains("www.douyin.com"))
  assert_true(json.contains("\"policy_note\""))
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

///|
test "member typo is unknown not proxy; invalid types and dynamic members" {
  let conf =
    #|[Proxy]
    #|NodeHK = ss, hk.example.com, 443
    #|BadNode = ssx, bad.example.com, 443
    #|Node=HK = ss, eq.example.com, 443
    #|
    #|[Proxy Group]
    #|Typo = select, NodeHKk
    #|BadKind = selct, NodeHK
    #|EqMember = select, Node=HK
    #|Dyn = select, include-other-group=Typo
    #|
    #|[Rule]
    #|DOMAIN-SUFFIX,google.com,Typo
    #|DOMAIN-SUFFIX,youtube.com,BadKind
    #|DOMAIN-SUFFIX,github.com,EqMember
    #|DOMAIN-SUFFIX,claude.ai,Dyn
    #|DOMAIN-SUFFIX,chatgpt.com,BadNode
    #|FINAL,DIRECT
    #|
  // 成员拼写错误：整组未知不当代理，报 SIM-08
  assert_eq(sim_of(conf, "www.google.com").policy_class, "UNKNOWN")
  assert_true(has_code(check_simulation(conf), "SIM-08"))
  // 组类型/节点类型乱写：未知 + SIM-11
  assert_eq(sim_of(conf, "www.youtube.com").policy_class, "UNKNOWN")
  assert_eq(sim_of(conf, "chatgpt.com").policy_class, "UNKNOWN")
  assert_true(has_code(check_simulation(conf), "SIM-11"))
  // 含 = 的成员名不误丢，节点已定义时判代理
  assert_eq(sim_of(conf, "github.com").policy_class, "PROXY")
  // include-other-group 是动态成员：未知
  assert_eq(sim_of(conf, "claude.ai").policy_class, "UNKNOWN")
}

///|
test "custom probe flows into diagnosis, json and serious findings" {
  let conf = "[Rule]\nFINAL,DIRECT\n"
  let probes = builtin_probes()
  probes.push({
    domain: "example.com",
    expect: "PROXY",
    label: "自定义探针",
    protocol: "TCP",
    port: 443,
  })
  let findings = check_config_probes(conf, probes)
  let mut custom_serious = false
  for item in findings {
    if item.code == "SIM-02" &&
      item.message.contains("example.com") &&
      item.level == "严重" {
      custom_serious = true
    }
  }
  assert_true(custom_serious)
  let json = format_json_full_probes(conf, probes)
  assert_true(json.contains("example.com"))
  assert_true(json.contains("SIM-02"))
  let sim_json = format_json_simulation(conf, probes)
  assert_true(sim_json.contains("example.com"))
  assert_true(sim_json.contains("SIM-02"))
}

///|
test "reject actual wording says rejected, not misrouted" {
  let conf =
    #|[Rule]
    #|DOMAIN-SUFFIX,douyin.com,REJECT
    #|DOMAIN-SUFFIX,google.com,REJECT
    #|FINAL,DIRECT
    #|
  let findings = check_simulation(conf)
  let mut saw_domestic = false
  let mut saw_foreign = false
  for item in findings {
    if item.code == "SIM-01" && item.message.contains("douyin") {
      saw_domestic = true
      assert_true(item.message.contains("被拒绝"))
      assert_false(item.message.contains("误走代理"))
    }
    if item.code == "SIM-02" && item.message.contains("google") {
      saw_foreign = true
      assert_true(item.message.contains("被拒绝"))
      assert_false(item.message.contains("误走直连"))
    }
  }
  assert_true(saw_domestic)
  assert_true(saw_foreign)
}

///|
test "unknown options and non-tcp-udp protocol are unknown" {
  for opt in ["extended-matching", "pre-matching", "some-unknown-option"] {
    let conf = "[Rule]\nDOMAIN-SUFFIX,google.com,DIRECT," +
      opt +
      "\nFINAL,DIRECT\n"
    let google = sim_of(conf, "www.google.com")
    assert_true(google.uncertain_no > 0)
    assert_true(google.uncertain_kind.contains(opt))
  }
  for proto in ["HTTPS", "DOH", "QUIC", "HTTP"] {
    let conf = "[Rule]\nPROTOCOL," + proto + ",REJECT\nFINAL,DIRECT\n"
    let google = sim_of(conf, "www.google.com")
    assert_true(google.uncertain_no > 0)
    assert_eq(google.policy_class, "DIRECT")
  }
  // PROTOCOL 单独使用：Shadowrocket 无效（只能嵌套逻辑规则）、
  // Surge 有效，静态无法确认，判未知，不当确定拦截
  let udp_conf = "[Rule]\nPROTOCOL,UDP,REJECT\nFINAL,DIRECT\n"
  assert_true(sim_of(udp_conf, "stun.l.google.com").uncertain_no > 0)
  assert_eq(sim_of(udp_conf, "stun.l.google.com").policy_class, "DIRECT")
  assert_true(sim_of(udp_conf, "www.google.com").uncertain_no > 0)
}

///|
test "malformed rules are reported and unknown, not full match" {
  // 空关键词不能全匹配
  let empty_kw =
    #|[Rule]
    #|DOMAIN-KEYWORD,,REJECT
    #|FINAL,DIRECT
    #|
  let douyin = sim_of(empty_kw, "www.douyin.com")
  assert_eq(douyin.policy_class, "DIRECT")
  assert_true(douyin.uncertain_no > 0)
  assert_true(has_code(check_simulation(empty_kw), "SIM-10"))
  // 非法端口/区间、非法 CIDR、多余逗号、缺策略
  for
    bad_rule in [
      "DEST-PORT,0-3478,REJECT", "DEST-PORT,4000-3000,REJECT", "DEST-PORT,99999,REJECT",
      "DEST-PORT,abc,REJECT", "IP-CIDR,999.0.0.0/24,REJECT", "IP-CIDR,10.0.0.0/33,REJECT",
      "IP-CIDR6,not-an-ip/32,REJECT", "DOMAIN-SUFFIX,google.com,,DIRECT", "DOMAIN-SUFFIX,google.com",
      "DOMAIN-SUFFIX,,DIRECT", "FINAL",
    ] {
    let conf = "[Rule]\n" + bad_rule + "\nFINAL,DIRECT\n"
    assert_true(has_code(check_simulation(conf), "SIM-10"))
  }
}

///|
test "static checks share reachability: final, shadow, udp, suffix cover" {
  // PROTOCOL,UDP,REJECT 单独使用在 Shadowrocket 无效：不算拦截，
  // RTC-01/RTC-02 仍报（不给 WebRTC 假保证）
  let udp_conf =
    #|[General]
    #|dns-server = https://dns.example.com/dns-query
    #|
    #|[Rule]
    #|PROTOCOL,UDP,REJECT
    #|FINAL,DIRECT
    #|
  assert_true(has_code(check_config(udp_conf), "RTC-01"))
  assert_eq(count_code(check_config(udp_conf), "RTC-02"), 3)
  // STUN 拦截规则被 DOMAIN-KEYWORD,tun,DIRECT 遮蔽：不算拦截
  let shadowed =
    #|[Rule]
    #|DOMAIN-KEYWORD,tun,DIRECT
    #|DOMAIN-KEYWORD,stun,REJECT
    #|FINAL,DIRECT
    #|
  assert_true(has_code(check_config(shadowed), "RTC-01"))
  // 被 DOMAIN-KEYWORD,tun,REJECT 遮蔽：实际已拒绝，不报 RTC-01
  let shadowed_reject =
    #|[Rule]
    #|DOMAIN-KEYWORD,tun,REJECT
    #|DOMAIN-KEYWORD,stun,REJECT
    #|FINAL,DIRECT
    #|
  assert_false(has_code(check_config(shadowed_reject), "RTC-01"))
  // RTE-02：裸域 DOMAIN 不算覆盖子域；FINAL 后的后缀规则不算
  let bare_domain =
    #|[Rule]
    #|DOMAIN,zjcdn.com,DIRECT
    #|DOMAIN,bytecdn.cn,DIRECT
    #|FINAL,DIRECT
    #|DOMAIN-SUFFIX,zjcdn.com,DIRECT
    #|
  assert_eq(count_code(check_config(bare_domain), "RTE-02"), 2)
  // DNS-03/RTE-01/RTE-03：FINAL 之后不算数
  let after_final =
    #|[Rule]
    #|FINAL,DIRECT
    #|GEOIP,CN,DIRECT
    #|RULE-SET,https://example.com/Global.list,DIRECT
    #|RULE-SET,https://example.com/China.list,DIRECT
    #|DOMAIN-KEYWORD,pcdn,DIRECT
    #|
  let findings = check_config(after_final)
  assert_false(has_code(findings, "DNS-03"))
  assert_false(has_code(findings, "RTE-01"))
  assert_false(has_code(findings, "RTE-03"))
}

///|
test "exact general keys, slash comments, duplicates and cycles" {
  let conf =
    #|[General]
    #|dns-server =
    #|ipv6-vif = true
    #|reject-svcb = true
    #|
    #|[Rule]
    #|// DOMAIN-SUFFIX,google.com,REJECT
    #|FINAL,DIRECT
    #|
  let findings = check_config(conf)
  // dns-server 空值算未配置；ipv6-vif/reject-svcb 不误报 DNS-04
  assert_true(has_code(findings, "DNS-05"))
  assert_false(has_code(findings, "DNS-04"))
  // // 整行注释不生效，google 落到 FINAL 直连
  assert_eq(sim_of(conf, "www.google.com").policy_class, "DIRECT")
  // 重复定义 + 循环引用单独诊断
  let dup_cycle =
    #|[Proxy]
    #|NodeHK = ss, hk.example.com, 443
    #|
    #|[Proxy Group]
    #|Dup = select, DIRECT
    #|Dup = select, NodeHK
    #|A = select, B
    #|B = select, A
    #|
    #|[Rule]
    #|DOMAIN-SUFFIX,google.com,Dup
    #|DOMAIN-SUFFIX,youtube.com,A
    #|FINAL,DIRECT
    #|
  assert_eq(sim_of(dup_cycle, "www.google.com").policy_class, "UNKNOWN")
  assert_eq(sim_of(dup_cycle, "www.youtube.com").policy_class, "UNKNOWN")
  assert_true(has_code(check_simulation(dup_cycle), "SIM-11"))
  assert_true(has_code(check_simulation(dup_cycle), "SIM-12"))
}

///|
test "json escapes real control characters" {
  // 格式可疑规则原文进 SIM-10 发现，控制字符必须转义后进 JSON
  let conf = "[Rule]\nDOMAIN-KEYWORD,exa\u{0001}mple\u{0008},,REJECT\nFINAL,DIRECT\n"
  let json = format_json_full(conf)
  assert_true(json.contains("\\u0001"))
  assert_true(json.contains("\\u0008"))
  assert_false(json.contains("\u{0001}"))
  assert_false(json.contains("\u{0008}"))
}

///|
test "sim06 conditional wording and sim05 reason by kind" {
  let conf = "[Rule]\nRULE-SET,https://example.com/China.list,DIRECT\n"
  let findings = check_simulation(conf)
  let mut saw_sim06 = false
  let mut saw_sim05 = false
  for item in findings {
    if item.code == "SIM-06" {
      saw_sim06 = true
      assert_eq(item.level, "提示")
      assert_true(item.message.contains("可能"))
    }
    if item.code == "SIM-05" {
      saw_sim05 = true
      assert_true(item.message.contains("RULE-SET 是远程规则集"))
    }
  }
  assert_true(saw_sim06)
  assert_true(saw_sim05)
}

///|
test "shadow findings capped and deep nested groups classify" {
  // 30 条重复规则：SIM-04 列 20 条 + 聚合 1 条
  let mut conf = "[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\n"
  let mut i = 0
  while i < 30 {
    conf += "DOMAIN-SUFFIX,example.com,DIRECT\n"
    i += 1
  }
  conf += "FINAL,DIRECT\n"
  assert_eq(count_code(check_simulation(conf), "SIM-04"), 21)
  // 200 层嵌套组（索引+记忆化，不平方爆炸）
  let mut nested = "[Proxy Group]\nG0 = select, DIRECT\n"
  i = 1
  while i < 200 {
    nested += "G" + i.to_string() + " = select, G" + (i - 1).to_string() + "\n"
    i += 1
  }
  nested += "[Rule]\nDOMAIN-SUFFIX,douyin.com,G199\nFINAL,DIRECT\n"
  assert_eq(sim_of(nested, "www.douyin.com").policy_class, "DIRECT")
}

///|
test "unsupported format guard CFG-01 comes first" {
  // Clash YAML / 空文件 / 无 [Rule] 段：明确报格式不支持，不假装体检
  let clash = "proxies:\n  - name: HK\nrules:\n  - MATCH,DIRECT\n"
  let findings = check_config(clash)
  assert_true(findings.length() > 0)
  assert_eq(findings[0].code, "CFG-01")
  assert_eq(findings[0].level, "严重")
  assert_eq(count_code(check_config(""), "CFG-01"), 1)
  assert_eq(
    count_code(check_config("[General]\ndns-server = system\n"), "CFG-01"),
    1,
  )
  // 有 [Rule] 段的正常配置不报 CFG-01
  assert_eq(count_code(check_config("[Rule]\nFINAL,DIRECT\n"), "CFG-01"), 0)
}

///|
test "clean report does not promise no leak" {
  let report = format_report([], "x.conf")
  assert_true(report.contains("没发现静态问题"))
  assert_true(report.contains("不保证实际出口无泄漏"))
}

///|
test "adversarial audit regressions" {
  // 深层嵌套组迭代归类不爆栈（递归版约 8 万层段错误）
  let groups : Array[ProxyGroup] = []
  groups.push({
    name: "G0",
    kind: "select",
    members: ["DIRECT"],
    has_dynamic_members: false,
    no: 1,
    raw: "",
  })
  let mut i = 1
  while i < 100000 {
    groups.push({
      name: "G" + i.to_string(),
      kind: "select",
      members: ["G" + (i - 1).to_string()],
      has_dynamic_members: false,
      no: i + 1,
      raw: "",
    })
    i += 1
  }
  assert_eq(classify_policy("G99999", groups, []).0, "DIRECT")
  // no-resolve 在前不遮蔽不带 no-resolve 的同 CIDR/GEOIP 规则
  let shadow = "[Rule]\n" +
    "IP-CIDR,1.2.3.0/24,DIRECT,no-resolve\n" +
    "IP-CIDR,1.2.3.0/24,REJECT\n" +
    "GEOIP,CN,DIRECT,no-resolve\n" +
    "GEOIP,CN,REJECT\n" +
    "FINAL,REJECT\n"
  assert_eq(count_code(check_config(shadow), "SIM-04"), 0)
  // 完全相同的重复规则仍报遮蔽
  let dup = "[Rule]\nIP-CIDR,1.2.3.0/24,DIRECT\nIP-CIDR,1.2.3.0/24,REJECT\nFINAL,DIRECT\n"
  assert_eq(count_code(check_config(dup), "SIM-04"), 1)
  // return 含子串 turn 不是 STUN 拦截
  let rtc = "[Rule]\nDOMAIN-KEYWORD,return,REJECT\nFINAL,DIRECT\n"
  let rtc_findings = check_config(rtc)
  assert_eq(count_code(rtc_findings, "RTC-01"), 1)
  for item in rtc_findings {
    if item.code == "RTC-01" {
      assert_eq(item.level, "严重")
    }
  }
  // FINAL,REJECT 时 RTC-01/02 降级提示不报严重
  let final_reject = check_config("[Rule]\nFINAL,REJECT\n")
  for item in final_reject {
    if item.code == "RTC-01" || item.code == "RTC-02" {
      assert_eq(item.level, "提示")
    }
  }
  // FINAL 前显式放行 STUN 端口仍报严重
  let allow = "[Rule]\nDEST-PORT,3478,DIRECT\nFINAL,REJECT\n"
  let mut saw_serious_rtc02 = false
  for item in check_config(allow) {
    if item.code == "RTC-02" && item.level == "严重" {
      saw_serious_rtc02 = true
    }
  }
  assert_true(saw_serious_rtc02)
  // 自定义探针尾随点规范化
  let probe_results = simulate_with_probes(
    "[Rule]\nDOMAIN-SUFFIX,example.com,REJECT\nFINAL,DIRECT\n",
    [
      {
        domain: "example.com.",
        expect: "REJECT",
        label: "自定义探针",
        protocol: "TCP",
        port: 443,
      },
    ],
  )
  assert_eq(probe_results[0].policy_class, "REJECT")
  // DNS 重复 system 只报一条 DNS-02、不误报 DNS-01；ipv6+SVCB 都报
  let dns = "[General]\ndns-server = system, system\nsvcb = true\nipv6 = true\n[Rule]\nFINAL,DIRECT\n"
  let dns_findings = check_config(dns)
  assert_eq(count_code(dns_findings, "DNS-02"), 1)
  assert_eq(count_code(dns_findings, "DNS-01"), 0)
  assert_eq(count_code(dns_findings, "DNS-04"), 2)
  // 畸形 IPv6 CIDR 与只有点的域名模式报 SIM-10
  let badfmt = "[Rule]\n" +
    "IP-CIDR6,:::/32,REJECT\n" +
    "IP-CIDR6,1:2:3:4:5:6:7:8:9/32,REJECT\n" +
    "DOMAIN-SUFFIX,..,DIRECT\n" +
    "FINAL,DIRECT\n"
  assert_eq(count_code(check_config(badfmt), "SIM-10"), 3)
  // CR 单独换行可解析
  assert_eq(count_code(check_config("[Rule]\rFINAL,DIRECT\r"), "CFG-01"), 0)
  // 成环只报 SIM-12，不重复报 SIM-07
  let cycle = "[Proxy Group]\nA = select, B\nB = select, C\nC = select, B\n[Rule]\nFINAL,A\n"
  let cycle_findings = check_config(cycle)
  assert_eq(count_code(cycle_findings, "SIM-12"), 1)
  assert_eq(count_code(cycle_findings, "SIM-07"), 0)
  // 大策略组成员名单封顶，归类说明不刷屏
  let mut big = "[Proxy]\n"
  i = 0
  while i < 50 {
    big += "N" + i.to_string() + " = ss, h.example.com, 443\n"
    i += 1
  }
  big += "[Proxy Group]\nProxy = select"
  i = 0
  while i < 50 {
    big += ", N" + i.to_string()
    i += 1
  }
  big += "\n[Rule]\nFINAL,Proxy\n"
  let note = sim_of(big, "www.google.com").policy_note
  assert_true(note.contains("等共 50 个"))
  assert_true(note.length() < 300)
}

///|
test "second semantic audit: shadow kinds, dns keys, fix wording" {
  // AND/OR/URL-REGEX 不互报遮蔽（子条件/正则不展开，模式不完整）
  let logic = "[Rule]\n" +
    "AND,((DOMAIN-SUFFIX,a.com),(DST-PORT,443)),DIRECT\n" +
    "AND,((DOMAIN-SUFFIX,b.com),(DST-PORT,80)),DIRECT\n" +
    "OR,((DOMAIN,x.com)),DIRECT\n" +
    "OR,((DOMAIN,y.com)),DIRECT\n" +
    "URL-REGEX,^https://a\\.com/.{1,3}$,DIRECT\n" +
    "URL-REGEX,^https://a\\.com/.{1,3}/x$,DIRECT\n" +
    "FINAL,DIRECT\n"
  assert_eq(count_code(check_config(logic), "SIM-04"), 0)
  // 带未知参数的被遮蔽者不报完全遮蔽（extended-matching 扩宽匹配）
  let ext = "[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\n" +
    "DOMAIN-SUFFIX,example.com,DIRECT,extended-matching\nFINAL,DIRECT\n"
  assert_eq(count_code(check_config(ext), "SIM-04"), 0)
  // ssr 节点与 external 策略组是合法类型，不报 SIM-11
  let kinds = "[Proxy]\nN = ssr, h.example.com, 443\n" +
    "[Proxy Group]\nProxy = select, N\nExt = external, policy-path=https://example.com/l\n" +
    "[Rule]\nFINAL,Proxy\n"
  assert_false(has_code(check_config(kinds), "SIM-11"))
  assert_eq(sim_of(kinds, "www.google.com").policy_class, "PROXY")
  // Surge encrypted-dns-server 算已配置加密 DNS，不报 DNS-05
  let enc = "[General]\nencrypted-dns-server = https://dns.example.com/dns-query\n[Rule]\nFINAL,DIRECT\n"
  assert_false(has_code(check_config(enc), "DNS-05"))
  // Shadowrocket 分开的 DNS key 也检查；allow-dns-svcb 报 DNS-04
  let dnskeys = "[General]\ndns-server = https://dns.example.com/dns-query\n" +
    "direct-dns-server = 223.5.5.5\nproxy-dns-server = system\n" +
    "allow-dns-svcb = true\ndns-direct-system = true\n[Rule]\nFINAL,DIRECT\n"
  let dk = check_config(dnskeys)
  assert_eq(count_code(dk, "DNS-01"), 1)
  assert_eq(count_code(dk, "DNS-02"), 2)
  assert_eq(count_code(dk, "DNS-04"), 1)
  // FINAL 的 dns-failed 参数不判未知，兜底确定判定
  let ff = "[Proxy]\nN = ss, h.example.com, 443\n[Proxy Group]\nProxy = select, N\n" +
    "[Rule]\nFINAL,Proxy,dns-failed\n"
  assert_eq(sim_of(ff, "www.google.com").policy_class, "PROXY")
  assert_eq(sim_of(ff, "www.google.com").uncertain_no, 0)
  assert_false(has_code(check_config(ff), "RTE-04"))
  // GEOIP 修复建议保留原国家与策略，只加 no-resolve
  let geo = check_config("[Rule]\nGEOIP,US,REJECT\nFINAL,DIRECT\n")
  let mut geo_fix_ok = false
  for item in geo {
    if item.code == "DNS-03" && item.fix.contains("GEOIP,US,REJECT,no-resolve") {
      geo_fix_ok = true
    }
  }
  assert_true(geo_fix_ok)
  // RTC-01：STUN 探针已被域名规则拒绝时降级提示，不报严重
  let rtc = check_config("[Rule]\nDOMAIN-SUFFIX,com,REJECT\nFINAL,DIRECT\n")
  for item in rtc {
    if item.code == "RTC-01" {
      assert_true(item.level != "严重")
    }
  }
  // RTE-02：关键词/通配直连覆盖算显式直连
  let rte = check_config(
    "[Rule]\nDOMAIN-KEYWORD,zjcdn,DIRECT\nDOMAIN-WILDCARD,*.bytecdn.cn,DIRECT\nFINAL,DIRECT\n",
  )
  assert_eq(count_code(rte, "RTE-02"), 0)
}
