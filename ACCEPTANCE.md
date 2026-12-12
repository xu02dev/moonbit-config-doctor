# 验收对照（审核者快速复核）

> 审核者只花几分钟时看这一页：每条要求对应到可直接复核的文件或命令。
> 能力边界与证据链见 README「能力边界与证据链」；本页不重复承诺，只给证据位置。

## 官方验收标准对照（MoonBit 黑客松）
| 官方要求 | 本项目证据 | 复核方式 |
|---|---|---|
| MoonBit 为主 | 全部源码为 MoonBit（8 个 .mbt 文件，约 4933 行含测试）；仅依赖官方标准库 | 仓库根目录文件列表；`moon.mod` |
| 仓库公开、提交可追踪 | GitHub 公开仓库，提交按 feat/fix/docs/test 分批 | https://github.com/xu02dev/moonbit-config-doctor/commits |
| 清晰 README、可运行示例、必要测试 | README 含边界/证据链/用法/真实输出；fixtures 三个代表输入；25 个测试 | `moon test`；`moon run . -- check fixtures/bad.conf` |
| 工作有效（实质新增） | V1 关键词检查 → V2 规则命中模拟引擎 → V3 策略组分类/IP 不确定性 → V4 边界证据链前置 → V5 格式守卫 CFG-01 + CI + 本对照页 | 见 CHANGELOG.md |
| 开源合规 | MIT 许可证；原创项目，未移植/未参考已有开源项目代码 | LICENSE；README「原创与参考说明」 |
| AI 可解释 | 分工与验证方式如实说明；申报书为作者手写 | README「AI 使用说明」 |
| 持续集成 | GitHub Actions：fmt/check --deny-warn/test + 三个冒烟（坏配置退出 1、好配置退出 0、不支持格式报 CFG-01） | `.github/workflows/ci.yml`；仓库 Actions 页 |

## 申报核心功能对照（承诺 → 静态证据 → 必须实测的部分）
| 申报承诺 | 静态能证明的（证据） | 静态不能证明、必须实测的 |
|---|---|---|
| DNS 泄漏检查 | 明文/系统回退/GEOIP 缺 no-resolve/IPv6 的行号定位（DNS-01~05，fixtures/bad.conf） | 查询实际走了哪条解析路径（DNS 泄漏测试站） |
| WebRTC 泄漏检查 | STUN 域名/端口拦截缺失、STUN 探针命中行（RTC-01~03、SIM-03） | 浏览器是否已暴露真实 IP（WebRTC 测试页 srflx） |
| 国内软件是否走代理 | 11 个代表探针首条命中模拟（SIM-01、RTE-02） | 全部国内流量的实际出口（探针只是代表域名） |
| 规则顺序冲突 | 遮蔽/不可达/规则集顺序（SIM-04/09、RTE-01），文本可证 | 远程 RULE-SET 内部顺序（标未知 SIM-05） |
| 后续：IP 分流/纯度/解锁 | 未实现，静态版不承诺 | 需联网实测，后续版本再做 |

## 30 秒复核
```bash
git clone https://github.com/xu02dev/moonbit-config-doctor.git
cd moonbit-config-doctor
moon fmt --check && moon check --deny-warn && moon test   # 25 个测试全部通过
moon run . -- check fixtures/bad.conf    # 20 条发现（严重 8/警告 9/提示 3），退出码 1
moon run . -- check fixtures/good.conf   # 没发现静态问题，退出码 0
moon run . -- simulate fixtures/boundary.conf  # 边界判定：DIRECT-only 组/混合组/IP 规则未知
```

## 已知未完成（不藏）
- 未发布到 mooncakes.io（初审通过后发布）；当前以 GitHub 仓库 + `moon run` 为交付形态。
- IP 纯度/流媒体与 AI 解锁/真实出口需联网实测，未实现（见上表）。
- Clash YAML 不在支持范围，喂入会报 CFG-01 而不是假装体检。
- Surge 仅语法子集，专有语法判未知并标注。
