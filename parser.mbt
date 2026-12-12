/// Config Doctor — 分流配置体检工具
/// 解析 Shadowrocket / Surge 风格 .conf：按行保留行号、所属段落和原文，
/// 检查规则只做静态文本分析，不执行配置、不联网。

///|
/// 一条体检发现：编号、级别（严重/警告/提示）、行号（0 表示整份配置缺失某项）、
/// 问题说明和修复建议。
pub struct Finding {
  code : String
  level : String
  line : Int32
  message : String
  fix : String
}

///|
/// 配置里的一行有效内容（已去掉空行和注释行）。
pub struct ConfigLine {
  no : Int32
  section : String
  text : String
  lower : String
}

///|
pub fn finding(
  code : String,
  level : String,
  line : Int32,
  message : String,
  fix : String,
) -> Finding {
  { code, level, line, message, fix, }
}

///|
/// 剥行尾注释：` # ...` / ` ; ...` / ` // ...`（注释符前有空格）。
/// URL 里的 `#`、节点密码里紧贴的 `#` 前面没空格，不会被误剥。
fn strip_trailing_comment(text : String) -> String {
  let chars : Array[Char] = []
  for c in text {
    chars.push(c)
  }
  let mut i = 1
  while i < chars.length() {
    let prev = chars[i - 1]
    if (prev == ' ' || prev == '\t') && (chars[i] == '#' || chars[i] == ';') {
      return text[:i - 1].to_owned().trim().to_owned()
    }
    if (prev == ' ' || prev == '\t') &&
      chars[i] == '/' &&
      i + 1 < chars.length() &&
      chars[i + 1] == '/' {
      return text[:i - 1].to_owned().trim().to_owned()
    }
    i += 1
  }
  text
}

///|
/// 把整份配置拆成带行号和段落名的行。段落名统一小写，如 general / rule。
/// 处理文件头 BOM、整行注释（# / ; / //）、行尾注释，段落头可带行尾注释。
pub fn parse_lines(content : String) -> Array[ConfigLine] {
  let lines : Array[ConfigLine] = []
  let mut section = ""
  let mut no = 0
  // 统一换行：CRLF 和老式 CR 单独换行都认
  let normalized = content
    .replace(old="\r\n", new="\n")
    .replace(old="\r", new="\n")
  for raw in normalized.split("\n") {
    no += 1
    let mut text = raw.to_owned().trim().to_owned()
    if no == 1 && text.has_prefix("\u{feff}") {
      text = text[1:].to_owned().trim().to_owned()
    }
    text = strip_trailing_comment(text)
    if text.is_empty() ||
      text.has_prefix("#") ||
      text.has_prefix(";") ||
      text.has_prefix("//") {
      continue
    }
    if text.has_prefix("[") && text.has_suffix("]") {
      section = text[1:text.length() - 1]
        .to_owned()
        .trim()
        .to_owned()
        .to_lower()
      continue
    }
    lines.push({ no, section, text, lower: text.to_lower(), })
  }
  lines
}

///|
/// 某一行（小写后）是否包含子串。
pub fn has(line : ConfigLine, needle : String) -> Bool {
  line.lower.contains(needle)
}

///|
/// 全文任意一行是否同时包含所有子串，返回第一条命中的行号，没有则 0。
pub fn find_line(lines : Array[ConfigLine], needles : Array[String]) -> Int32 {
  for line in lines {
    let mut all = true
    for needle in needles {
      if !line.lower.contains(needle) {
        all = false
        break
      }
    }
    if all {
      return line.no
    }
  }
  0
}

///|
/// 取 `key = value` 形式行的 key 部分（小写、去空格），不是该形式返回空串。
/// 精确匹配 key：`ipv6-vif` 不是 `ipv6`，`reject-svcb` 不是 `svcb`。
pub fn key_of(line : ConfigLine) -> String {
  match line.lower.split_once("=") {
    Some((key, _)) => key.to_owned().trim().to_owned()
    None => ""
  }
}

///|
/// 取 `key = value` 形式行的 value 部分（小写、去空格）；key 必须精确
/// 相等（`ipv6-vif = true` 不会冒充 `ipv6 = true`），否则返回空串。
pub fn value_of(line : ConfigLine, key : String) -> String {
  if key_of(line) != key {
    return ""
  }
  match line.lower.split_once("=") {
    Some((_, value)) => value.to_owned().trim().to_owned()
    None => ""
  }
}

///|
/// 格式守卫：没有 [Rule] 段（或段内无有效行）时明确报 CFG-01，
/// 避免把 Clash YAML、空文件、乱码当成有效分流配置给出误导性结论。
/// 本工具只支持 Shadowrocket .conf 为主、Surge 语法子集。
pub fn check_config_format(lines : Array[ConfigLine]) -> Array[Finding] {
  let mut has_rule = false
  for line in lines {
    if line.section == "rule" {
      has_rule = true
    }
  }
  if has_rule {
    []
  } else {
    [
      finding(
        "CFG-01", "严重", 0, "没有找到 [Rule] 段：这可能不是 Shadowrocket/Surge 风格 .conf 配置（Clash YAML、空文件或其它格式不在支持范围），以下结论不适用于这份输入",
        "确认文件是 Shadowrocket .conf（或 Surge 语法子集）且包含 [Rule] 段；Clash YAML 请先转换格式再检查",
      ),
    ]
  }
}
