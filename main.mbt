/// Config Doctor 入口：
///   moon run . -- fixtures/bad.conf
///   moon run . -- fixtures/good.conf --format json

///|
async fn main {
  let argv = @env.args()
  let mut path = ""
  let mut format = "text"
  let mut i = 1
  while i < argv.length() {
    let arg = argv[i]
    if arg == "--format" && i + 1 < argv.length() {
      format = argv[i + 1]
      i += 2
    } else if arg == "check" {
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
    println("示例：moon run . -- fixtures/bad.conf")
    return
  }
  let content = @fs.read_text(path)
  let findings = check_config(content)
  if format == "json" {
    println(format_json(findings))
  } else {
    println(format_report(findings, path))
  }
}
