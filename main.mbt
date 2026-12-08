/// Config Doctor 入口：
///   moon run . -- check fixtures/bad.conf            体检报告 + 模拟表
///   moon run . -- simulate fixtures/bad.conf         只看规则命中模拟
///   moon run . -- check fixtures/good.conf --format json
///   moon run . -- simulate fixtures/good.conf --probe example.com:DIRECT
/// 退出码：0 无严重发现；1 有严重发现（方便接 CI）；2 用法/文件错误。

///|
fn usage() -> Unit {
  println(
    "用法：config-doctor check <配置文件> [--format text|json] [--probe 域名:DIRECT|PROXY|REJECT]",
  )
  println(
    "      config-doctor simulate <配置文件> [--format text|json] [--probe 域名:DIRECT|PROXY|REJECT]",
  )
  println("示例：moon run . -- check fixtures/bad.conf")
}

///|
fn has_serious(findings : Array[Finding]) -> Bool {
  for item in findings {
    if item.level == "严重" {
      return true
    }
  }
  false
}

///|
async fn main {
  let argv = @env.args()
  let mut path = ""
  let mut format = "text"
  let mut command = ""
  let probes = builtin_probes()
  let mut i = 1
  while i < argv.length() {
    let arg = argv[i]
    if arg == "--format" {
      if i + 1 >= argv.length() ||
        (argv[i + 1] != "text" && argv[i + 1] != "json") {
        println("错误：--format 只接受 text 或 json")
        usage()
        @env.exit(2)
      }
      format = argv[i + 1]
      i += 2
    } else if arg == "--probe" {
      if i + 1 >= argv.length() {
        println("错误：--probe 需要 域名:DIRECT|PROXY|REJECT")
        usage()
        @env.exit(2)
      }
      match argv[i + 1].split_once(":") {
        Some((domain, expect)) => {
          let expect_upper = expect.to_owned().to_upper()
          if domain.is_empty() ||
            (
              expect_upper != "DIRECT" &&
              expect_upper != "PROXY" &&
              expect_upper != "REJECT"
            ) {
            println("错误：--probe 格式应为 域名:DIRECT|PROXY|REJECT")
            usage()
            @env.exit(2)
          }
          probes.push({
            domain: domain.to_owned(),
            expect: expect_upper,
            label: "自定义探针",
            protocol: "TCP",
            port: 443,
          })
        }
        None => {
          println("错误：--probe 格式应为 域名:DIRECT|PROXY|REJECT")
          usage()
          @env.exit(2)
        }
      }
      i += 2
    } else if arg == "check" || arg == "simulate" {
      if !command.is_empty() {
        println("错误：只能指定一个子命令（check 或 simulate）")
        usage()
        @env.exit(2)
      }
      command = arg
      i += 1
    } else if arg.has_prefix("-") {
      println("错误：未知参数 " + arg)
      usage()
      @env.exit(2)
    } else if path.is_empty() {
      path = arg
      i += 1
    } else {
      println("错误：多余的参数 " + arg)
      usage()
      @env.exit(2)
    }
  }
  if command.is_empty() || path.is_empty() {
    usage()
    @env.exit(2)
  }
  if !@fs.exists(path) {
    println("错误：文件不存在：" + path)
    @env.exit(2)
  }
  // 目录、非法 UTF-8、无权限等读取异常：友好报错退出 2，不抛栈
  let content = @fs.read_text(path) catch {
    _ => {
      println(
        "错误：无法读取文件（可能是目录、不是合法 UTF-8 文本或无权限）：" +
        path,
      )
      @env.exit(2)
      ""
    }
  }
  if command == "simulate" {
    let sim_findings = check_simulation_probes(content, probes)
    if format == "json" {
      println(
        format_json_parts(sim_findings, simulate_with_probes(content, probes)),
      )
    } else {
      println("Config Doctor 规则命中模拟：" + path)
      println(format_simulation(simulate_with_probes(content, probes)))
      if sim_findings.is_empty() {
        println("模拟诊断：全部探针策略符合期望。")
      } else {
        for item in sim_findings {
          println("[" + item.level + "] " + item.code + " " + item.message)
          println("  修复：" + item.fix)
        }
      }
    }
    if has_serious(sim_findings) {
      @env.exit(1)
    }
  } else if format == "json" {
    let findings = check_config_probes(content, probes)
    println(format_json_parts(findings, simulate_with_probes(content, probes)))
    if has_serious(findings) {
      @env.exit(1)
    }
  } else {
    let findings = check_config_probes(content, probes)
    println(
      format_report(findings, path) +
      "\n" +
      format_simulation(simulate_with_probes(content, probes)),
    )
    if has_serious(findings) {
      @env.exit(1)
    }
  }
}
