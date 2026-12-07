/// Config Doctor 入口：
///   moon run . -- check fixtures/bad.conf            体检报告 + 模拟表
///   moon run . -- simulate fixtures/bad.conf         只看规则命中模拟
///   moon run . -- check fixtures/good.conf --format json

///|
async fn main {
  let argv = @env.args()
  let mut path = ""
  let mut format = "text"
  let mut command = "check"
  let mut i = 1
  while i < argv.length() {
    let arg = argv[i]
    if arg == "--format" && i + 1 < argv.length() {
      format = argv[i + 1]
      i += 2
    } else if arg == "check" || arg == "simulate" {
      command = arg
      i += 1
    } else if path.is_empty() {
      path = arg
      i += 1
    } else {
      i += 1
    }
  }
  if path.is_empty() {
    println("用法：config-doctor check <配置文件> [--format text|json]")
    println("      config-doctor simulate <配置文件>")
    println("示例：moon run . -- check fixtures/bad.conf")
    return
  }
  let content = @fs.read_text(path)
  if command == "simulate" {
    println("Config Doctor 规则命中模拟：" + path)
    println(format_simulation(simulate_all(content)))
    let sim_findings = check_simulation(content)
    if sim_findings.is_empty() {
      println("模拟诊断：全部探针策略符合期望。")
    } else {
      for item in sim_findings {
        println("[" + item.level + "] " + item.code + " " + item.message)
        println("  修复：" + item.fix)
      }
    }
  } else if format == "json" {
    println(format_json_full(content))
  } else {
    println(format_report_full(content, path))
  }
}
