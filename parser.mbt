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
/// 把整份配置拆成带行号和段落名的行。段落名统一小写，如 general / rule。
pub fn parse_lines(content : String) -> Array[ConfigLine] {
  let lines : Array[ConfigLine] = []
  let mut section = ""
  let mut no = 0
  for raw in content.split("\n") {
    no += 1
    let text = raw.to_owned().trim().to_owned()
    if text.is_empty() || text.has_prefix("#") || text.has_prefix(";") {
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
/// 取 `key = value` 形式行的 value 部分（小写、去空格），不是该形式返回空串。
pub fn value_of(line : ConfigLine, key : String) -> String {
  if !line.lower.has_prefix(key) {
    return ""
  }
  match line.lower.split_once("=") {
    Some((_, value)) => value.to_owned().trim().to_owned()
    None => ""
  }
}
