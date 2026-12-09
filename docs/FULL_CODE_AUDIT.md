# Cysec-Scan 全库暗病审计报告

> 基于 2026-11-04 代码静态阅读 + 10.91.28.129 实机验证。只分析不改代码。
> 任务执行内容的专项分析见 `docs/TASK_PHASES_AUDIT.md`（14 项暗病），本报告覆盖其余全部模块，两份合读为完整审计。
> 分级：**P1** 高（应尽快修）/ **P2** 中（规划修复）/ **P3** 低（知悉即可或择机处理）。

---

## 一、总体架构

```
前端(React/vite, web/) ⇄ API(Gin, internal/api) ⇄ 引擎(internal/engine)
                                ⇄ 存储(internal/store: SQLite/MySQL 双方言)
引擎 → 插件(plugins/builtin: 端口/服务/Web 探测) · 爬虫与检测(internal/weakness, internal/wih)
     · 规则库(internal/vulnrule: xray/afrog/nuclei + git 模板源) · 测绘(internal/mapper)
     · 代理(internal/netproxy) · 反连(internal/oob) · AI 研判(internal/ai) · 资源控制(internal/resctrl)
报告(internal/report: xlsx/docx) · 认证(internal/auth)
```

---

## 二、发现清单

### P1-1 测绘/盘他/代理凭据经只读接口明文暴露给全部角色
- 位置：router.go:184（`GET /api/system/mapping`，仅 `authed` 无角色限制）返回 `mapper.Current()` 原文——含 FOFA/Quake/Shodan/0.zone/ZoomEye **五家 API Key 与盘他认证头（pan_auth）**；router.go:179（`GET /api/system/proxy`，同无角色限制）返回代理**用户名/密码**（netproxy Config `json:"password"` 无掩码）。
- 影响：viewer（只读角色）登录即可拿走全部测绘凭据与代理账密——凭据是外部付费账户（0.zone VIP、盘他积分），泄露即被盗用。
- 对照：`GET /api/system/ai`（router.go:662-668）已做 Key 掩码——**同一问题在 AI 模块修了，测绘/代理没修，口径不一致**。
- 建议：三处 GET 统一掩码回显（写回沿用 AI 的「掩码保留原值」模式）；`GET /system/*` 配置类路由收口为 admin。

### P2-1 三条异步扫描队列「满即静默丢弃」
- 位置：nucleiphase.go:29（nuclei 队列 512）、autoscan.go:22（实时新 Web 漏扫队列 1024）、aianalyze.go:23（AI 研判队列 8192）。
- 现象：大批量导入/大扫描时队列打满，后续任务直接丢弃；nuclei/autoscan 丢弃只写服务端 stdout 日志，**任务日志与界面均不可见**——「以为扫了其实没扫」。AI 队列有限流日志但同样不回写任务。
- 建议：丢弃计数回写任务日志（warn 级）+ 界面统计条；nuclei 关键提交可改阻塞+超时。

### P2-2 OOB 反连监听绑定 0.0.0.0
- 位置：oob.go:235 `net.Listen("tcp", "0.0.0.0:port")`。
- 现象：反连回调服务对所有网卡可达，同网段任意主机可探测/访问该 HTTP 服务（有 Token 校验，但暴露面不必要）。
- 建议：默认绑定 127.0.0.1，需要外网反连时由配置显式开放；或在设置页提示防火墙要求。

### P3-1 会话令牌无过期清理且明文入库
- 位置：store tokens 表、auth.go Verify（过期只在验证时判断，不删除）。
- 现象：tokens 表随时间无限膨胀；过期/登出前的 token 明文留存 DB（脱库即得历史会话串）。
- 建议：启动时与定期清理过期行；入库存 sha256(token)。

### P3-2 SSE 查询参数认证 `?token=`
- 位置：auth.go:172（EventSource 无法带 header 的已知权衡）。
- 现象：token 进入反向代理/访问日志。内网部署可接受；若前置公网网关需改用短时一次性 ticket。
- 建议：保持现状 + 文档标注；或 SSE 握手下发一次性 ticket。

### P3-3 登录限流为内存实现
- 位置：auth.go:33-46（10 分钟窗口 8 次失败，按 IP+用户名，重启清零）。
- 现象：单机部署定位下合理；重启即清零可被用于绕过限流节奏（仍受 bcrypt 成本约束）。分布式部署不适用。
- 建议：维持现状；若上多实例再引入共享存储。

### P3-4 AI 配置「掩码写回」前缀匹配静默丢新 Key
- 位置：router.go:679-688。
- 现象：保存时 Key 含 `****` 且与旧 Key 前 4 字符一致 → 服务端**静默保留旧 Key**。用户本想换 Key 而只改了后段时，新 Key 被丢弃且界面提示「已保存」，造成「改了没生效」的困惑。
- 建议：前端禁止用户提交含 `****` 的值（由前端保留原值逻辑完成），后端遇 `****` 直接报错提示重新输入。

### P3-5 AI 研判提示词含页面可控内容（提示注入面）
- 位置：aianalyze.go（VulnContext 携带标题/详情/证据原文进入提示词）。
- 现象：恶意页面可构造诱导性文本影响 AI 研判输出（如伪装「此为误报」）。影响边界：仅弱点标记建议，最终标记仍有人工确认环节；不产生命令执行。
- 建议：提示词中显式声明「以下为不可信页面内容，仅作检测依据」；AI 结论默认不自动落 confirmed。

### P3-6 POC 导入权限边界与上游模板信任链
- 位置：pocfiles.go（import 允许 auditor）；vulnrule/update.go（git fetch + **hard reset** 强制同步上游）。
- 现象：auditor（半信任角色）可向 POC 仓库写入规则文件 = 可影响后续全部扫描行为；模板源上游被劫持/恶意 PR 时，硬重置会把恶意规则拉入并即刻参与扫描。规则执行层为 nuclei/xray/afrog DSL（非命令拼接），git 参数已防注入（ValidGitURL 拒绝 `-` 开头与空白符），风险限于「检测行为被操纵」。
- 建议：POC 写操作收紧为 admin；模板源固定为可信 fork + 审核后合入的使用规程。

### P3-7 JSON 导出无行数上限
- 位置：router.go:1785 附近（export 接口 JSON 分支 `c.JSON(200, rows)`）。
- 现象：弱点/资产数万行时一次性载入内存序列化，浏览器端亦同；无分页/流式。当前规模（数千行）可接受。
- 建议：超阈值（如 5 万行）时提示改用 CSV（同为全量但流式 flush）。

### P3-8 MySQL 方言 translate 的覆盖面依赖用例回归
- 位置：store/mysql.go:83（SQLite 语法运行时翻译）+ mysql_test.go。
- 现象：业务 SQL 按 SQLite 风格书写、运行时翻译为 MySQL；翻译规则收敛良好（INSERT OR IGNORE/REPLACE 等有测试），但**新增 SQL 语法时需同步补 translate 用例**，否则 MySQL 后端静默出错（有单测防漂移，属维护性风险而非现行缺陷）。
- 建议：维持「新增语句必须带 mysql_test 断言」的规约。

---

## 三、验证为「已做对」的实践（正面清单）

- 认证：bcrypt + 24 字节随机 token + 过期校验 + 改密吊销其他会话 + 登录限流 + 默认口令启动告警。
- 注入防护：SQL 全参数化；POC 路径 `safePocPath` 段级穿越拦截 + Abs 前缀校验；git URL 校验（拒绝 `-` 开头/空白/NUL）；CSV 公式注入 `csvSanitize`（=+-@ 前缀）+ csv.Writer 正确引用；xlsx/docx 写入统一 `sanitizeXMLText`（本轮已修 Word 损坏根因）。
- SSRF：爬取/核验目标仅 http/https 且拒绝内网/环回/保留地址（panleak/subdomain/oob 各自校验）；测绘 API 直连不走代理（口径明确）。
- 存储：Upsert 全家桶幂等 + 拉黑单点拦截；分批删除规避 SQLite 变量上限（有注释复盘）；MySQL 翻译有测试。
- 引擎：取消/暂停贯穿各阶段；任务防重入守卫；周期重排防覆盖收尾竞态；泛解析过滤（带测试）。
- AI：读接口 Key 掩码、写接口掩码保留原值（除 P3-4 的前缀 quirk）。
- 0.0.0.0 相关：Web 服务本身绑 0.0.0.0 是部署需要（OOB 见 P2-2）。

## 四、范围与未覆盖项

- 未深读（低风险纯工具）：consolelog、resctrl（只读系统内存+设 GOMAXMEM）、charset（GBK 归一，已有报告链路验证）、ua。
- 未审计：deploy/docker-compose.mysql.yml 的数据库口令强度、前端 npm 依赖漏洞（需 npm audit，运行环境外）。
- 前端整体为内网工具形态：token 存 localStorage（XSS 窃取面，依赖无 CSP 头——建议后续加基础 CSP），未做依赖审计。
- 任务执行内容专项（内联阻塞/串行补扫/无任务并发上限/进度口径等 14 项）见 `docs/TASK_PHASES_AUDIT.md`，此处不重复。

## 五、修复优先级建议

1. **P1-1** 三处配置 GET 掩码 + 角色收口——改动极小（仿 getAIConfig），泄露面立减。
2. **P2-1/P2-2** 队列丢弃回写任务日志；OOB 默认 127.0.0.1。
3. P3 按需：token 哈希化+过期清理与 AI 掩码写回报错化最值得先做。
