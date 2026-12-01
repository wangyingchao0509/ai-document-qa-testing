# 知档演示系统 安全测试报告

## 版本 V1.0　｜　测试日期 2026-11-26　｜　被测地址 http://demo.example.internal/

> **一句话结论**：未发现可利用的高危漏洞——4 个注入点 × 3 类载荷全部未执行、8 种目录遍历编码变体全部失败、危险方法全 405、CORS 无反射、全站 0 个第三方依赖。11 项风险全部来自**部署配置与客户端存储**：只开 HTTP、11 个安全响应头全缺、可被第三方页面嵌套、业务状态存在 localStorage 可被任意改写。
>
> 换句话说：**代码层没问题，部署层没做过上线检查。**

## 1　报告概述

### 1.1 测试目的

本次测试针对"知档"人员档案智能识别演示系统开展一轮执行级安全测试，目标有三个：

1. 验证系统在**传输、响应头、输入处理、访问控制、数据存储**五个面上的实际防护水平，给出可复现的结论，而非纸面核查；
2. 识别**演示环境可接受、但上线前必须整改**的风险项，避免把演示期的临时妥协带入真实系统；
3. 为开发与运维提供**可直接落地的修复动作**，包括 nginx 配置片段与代码层改动点。

本次测试不替代渗透测试与代码审计。演示系统无后端、无鉴权、无真实数据，因此结论主要反映**部署配置与前端实现**的安全性。

### 1.2 测试范围

| 维度 | 覆盖内容 | 是否覆盖 |
| --- | --- | --- |
| 传输安全 | HTTPS 可用性、HSTS、明文传输、混合内容 | 是 |
| 响应头配置 | CSP、XFO、XCTO、Referrer-Policy、Permissions-Policy、COOP/CORP | 是 |
| 输入处理 | 反射型 XSS、存储型 XSS、DOM 注入、URL 参数注入、目录遍历、路径绕过 | 是 |
| 访问控制 | 前端路由直达、功能开关、管理入口暴露 | 是 |
| 数据安全 | 本地存储敏感信息、客户端数据完整性、导出脱敏 | 是 |
| 部署暴露面 | 敏感文件、目录列表、source map、软 404、服务器版本 | 是 |
| 协议与配置 | CORS、HTTP 方法、Host 头、开放重定向、速率限制、缓存策略 | 是 |
| 认证与会话 | 登录、会话、越权、密码策略 | 不适用（系统无认证体系） |
| 服务端漏洞 | SQL 注入、命令执行、SSRF、反序列化 | 不适用（无后端接口） |
| 业务逻辑 | 审批流绕过、并发竞态 | 部分（仅前端状态层） |

### 1.3 测试依据

- GB/T 22239-2019《信息安全技术 网络安全等级保护基本要求》（三级，参考）
- OWASP ASVS 4.0.3 Level 1 / Level 2
- OWASP Top 10 2021
- OWASP WSTG v4.2（Web 安全测试指南）
- 《知档演示系统 安全测试执行方案 V1.0》（本项目同名文档）

### 1.4 测试边界与免责声明

本次测试在**只读、小样本、无破坏**的前提下执行，严格遵守以下边界：

1. 仅做探测与验证，**未执行**任何拒绝服务、口令爆破、文件上传利用、数据库写入等破坏性动作；
2. 速率限制测试仅连续发起 60 次静态资源请求，远低于影响服务的量级；
3. 目录遍历与敏感文件探测限定在公开路径与少量常见变体，未做大规模字典扫描；
4. XSS 载荷使用**无外发、无 Cookie 窃取**的置位型 Payload（仅写 `window.__xss`），不涉及数据外传；
5. 数据篡改测试在浏览器本地存储中进行，测试后已清除并恢复演示初始状态；
6. 测试仅在授权范围内对该演示地址执行，结论不外推至其他环境。

## 2　测试环境与方法

### 2.1 环境信息

| 项目 | 内容 |
| --- | --- |
| 被测地址 | http://demo.example.internal/ |
| 服务端 | nginx/1.20.1（响应头披露） |
| 应用形态 | 单页应用，静态托管，无业务后端 |
| 主资源 | /assets/index-Diw-Odg4.js，321,102 字节 |
| 主资源时间戳 | Last-Modified: Mon, 12 Oct 2026 05:36:57 GMT |
| 测试终端 | macOS 15.x，Chrome（Playwright 1.65 + CDP） |
| 测试时间 | 2026-11-26 15:50–16:20（GMT+8） |
| 网络位置 | 办公网，出口公网直连 |

### 2.2 工具与脚本

全部脚本位于项目 `security/` 目录，零第三方依赖（除 Playwright），可通过环境变量切换目标：

| 脚本 | 作用 | 输出 |
| --- | --- | --- |
| `baseline-check.mjs` | 首轮基线：响应头、HTTPS、方法、敏感路径 | `baseline.json` |
| `http-suite.mjs` | HTTP 层 19 项主动探测：CORS、遍历、绕过、Host 头、重定向、报错、限速 | `http-result.json` |
| `browser-suite.mjs` | 浏览器层 17 项：XSS、存储、点击劫持、混合内容、控制台泄露 | `browser-result.json` |
| `browser-round2.mjs` | 精确复核 7 项：XSS 误判纠正、数据篡改、导出、功能开关 | `browser-result2.json` |

```bash
node security/http-suite.mjs
node security/browser-suite.mjs
node security/browser-round2.mjs
```

### 2.3 测试方法

采用**三层递进**的验证策略，避免只靠单点证据下结论：

1. **协议层**：直接构造 HTTP 请求，观察状态码、响应头、响应体。对软 404 场景，用"响应体字节与首页逐字节比对"判定，而非仅看状态码。
2. **渲染层**：在真实浏览器中注入载荷，通过三个独立信号交叉判定——`window.__xss` 是否置位、DOM 中是否新增 `img[src=x]` / `svg[onload]` / `script` 节点、载荷是否以纯文本回显。三者同时为否才判定"未触发"。
3. **状态层**：修改本地存储后刷新页面，观察业务状态是否被接受，判定客户端数据的可信边界。

需要说明一处**方法修正**：第一轮 `browser-suite.mjs` 判定问答输入存在 XSS，依据是 `.qa-turn svg` 节点存在。第二轮用精确选择器复核发现，该 SVG 是答案气泡自带的引用图标，与载荷无关；三种载荷的 `window.__xss` 均为 0、未新增任何注入节点、且以纯文本回显。**第一轮结论为误报，已在报告中更正**，对应记录保留在 `browser-result.json` 中供追溯。

## 3　执行摘要

### 3.1 结果统计

| 指标 | 数量 | 占比 |
| --- | --- | --- |
| 用例总数 | 40 | 100% |
| 通过 | 20 | 50.0% |
| 不通过 | 15 | 37.5% |
| 待确认 | 4 | 10.0% |
| 不适用 | 1 | 2.5% |
| 通过率（不含不适用） | 20/39 | 51.3% |

按风险等级归并后共 **11 项发现**：高危 2 项、中危 4 项、低危 5 项。另有 2 项因演示环境限制无法判定（速率限制、导出权限），1 项为设计限制（存储层净化）。

### 3.2 风险分布

| 等级 | 数量 | 编号 | 共性 |
| --- | --- | --- | --- |
| 高 | 2 | H-01、H-02 | 传输与数据可信边界缺失，直接影响档案内容的机密性与完整性 |
| 中 | 4 | M-01～M-04 | 浏览器侧防护缺位，可被第三方页面利用或单点失守 |
| 低 | 5 | L-01～L-05 | 部署残留、配置项缺失，单独利用价值有限但会放大其他风险 |

**分布特征**：风险集中在**部署配置层**，不在业务代码层。输入处理相关的 8 条用例全部通过，说明前端渲染是安全的；而不通过项几乎都能通过 nginx 配置与少量前端改动解决。

### 3.3 关键结论

1. **代码层的输入处理是可靠的**。4 个注入点、3 类载荷、8 种遍历编码变体，全部未突破。React 的文本转义与 nginx 的路径规范化各自起了作用。
2. **部署层几乎没有安全配置**。11 项安全响应头全部缺失，无 TLS，无缓存策略，`.DS_Store` 随包上传。这说明部署时只做了"把文件夹丢上去"，没有经过上线检查。
3. **演示期的三项豁免必须显式记录**：无认证、无后端、明文传输。这三项在演示场景可接受，但一旦接入真实档案数据，H-01 会直接升级为"档案内容可被链路中间人读取"，属于不可接受风险。
4. **客户端状态不可信**。修改 localStorage 后，档案状态从"待重点复核"变为"已归档"、置信度从 82 变为 99、姓名被替换，刷新后界面照单全收。当前是演示数据所以无害，但这条路径在真实系统中就是"绕过复核直接归档"。
5. **"待开放"只是文案**。页面上把 8 个模块标注为"待开放"，但侧栏与深链均可正常进入并完整操作，访问控制未在代码层实现。

## 4　风险发现

### 4.1 高危

#### H-01　全站明文传输，未启用 TLS

| 项目 | 内容 |
| --- | --- |
| 编号 | H-01（对应用例 SEC-01～03） |
| 等级 | 高（演示环境：可接受；生产环境：不可接受） |
| 位置 | 全站，`http://demo.example.internal/` |
| 类型 | 传输安全 / OWASP A02 加密机制失效 |

**现象**：HTTPS 同端口连接失败，站点仅提供 HTTP。响应中无 `Strict-Transport-Security`，所有资源（HTML、321 KB 主包、JSON 状态）均以明文传输。

**证据**：

```
$ curl -sk -o /dev/null -w "%{http_code}" https://demo.example.internal/
connection failed

$ curl -s -D - -o /dev/null http://demo.example.internal/
HTTP/1.1 200 OK
Server: nginx/1.20.1
（无 Strict-Transport-Security）
```

**影响**：任何处于链路上的设备（办公网出口、公共 WiFi、运营商节点）都可读取完整档案页面内容与查询语句。由于演示系统展示的是真实业务形态的人员档案，明文传输会暴露"谁在查谁的档案"这类元数据。若后续接入真实档案，等同把人事档案放在广播信道上。

**修复建议**：

1. 申请证书（内网可用自签 CA 或企业 PKI），nginx 增加 443 server 块并强制跳转；
2. 仅启用 TLS 1.2/1.3，禁用 TLS 1.0/1.1 与 RC4、3DES 等弱套件；
3. 上线稳定后加 `Strict-Transport-Security: max-age=31536000; includeSubDomains`；
4. 证书到期监控与自动续期纳入运维流程。

**演示期处置**：在演示说明中明确标注"当前为 HTTP 演示环境，请勿上传或查询真实档案"，并把该限制写入演示脚本。

#### H-02　客户端业务状态可任意篡改，无完整性校验

| 项目 | 内容 |
| --- | --- |
| 编号 | H-02（对应用例 SEC-34） |
| 等级 | 高（真实系统）/ 中（演示环境） |
| 位置 | `localStorage['zhidang-demo-v2']`，档案记录状态与置信度 |
| 类型 | 数据完整性 / 业务逻辑绕过 |

**现象**：系统的档案状态、置信度、姓名等业务字段全部存储于浏览器 localStorage，无签名、无校验、无服务端比对。任意修改后刷新，界面直接采用篡改后的值。

**复现步骤**：

1. 打开演示系统，F12 → Application → Local Storage → `zhidang-demo-v2`；
2. 将 `records[0].status` 由 `待重点复核` 改为 `已归档`；
3. 将 `records[0].confidence` 由 `82` 改为 `99`；
4. 刷新页面，进入"电子档案"，该记录显示为已归档、置信度 99。

**证据**：

```
修改前：{"id":"DA-2026-0842","status":"待重点复核","confidence":82}
修改后：{"id":"DA-2026-0842","status":"已归档","confidence":99,"name":"被篡改的姓名"}
刷新后仍生效：true
界面呈现篡改值：true
```

**影响**：在真实系统中，这条路径等价于"跳过人工复核直接把档案置为已归档"，且置信度可伪造为任意值，审计链上的"谁在什么时间以什么依据修改"完全失效。由于该状态还会影响检索与统计，篡改会向下游扩散。

**修复建议**：

1. 业务状态必须由服务端持有，前端只做展示；任何状态变更走接口并由服务端校验角色与状态机；
2. 若演示阶段必须放前端，至少在写入前对关键字段做 HMAC 签名（密钥不入前端包），读取时校验，失败则回退演示初始数据；
3. 档案状态变更统一落审计日志（操作人、时间、前值、后值、依据、IP），日志独立存储且不可由前端写入；
4. 置信度等派生指标由服务端计算，禁止前端直接赋值。

### 4.2 中危

#### M-01　缺少 X-Frame-Options / frame-ancestors，可被第三方站点嵌套（点击劫持）

| 项目 | 内容 |
| --- | --- |
| 编号 | M-01（对应用例 SEC-05、SEC-10） |
| 等级 | 中 |
| 位置 | 全站响应头 |
| 类型 | 点击劫持 / OWASP A05 安全配置错误 |

**现象**：构造一个攻击者页面，用 `<iframe>` 嵌入目标站点，iframe 成功加载并完整渲染，无任何拦截。

**证据**：

```
嵌入后 frame 列表：["about:blank","http://demo.example.internal/"]
iframe 尺寸：{"x":8,"y":32,"width":1100,"height":760}
响应头 X-Frame-Options：（空）
```

现场截图（见附录 D 图 1）显示，攻击者页面标题下方完整呈现了目标系统的侧栏、导航与问答界面。虽然跨源策略阻止了脚本读取 iframe 内部文档，但**视觉嵌套本身已成立**——攻击者可用透明覆盖层把"确认归档""删除"等按钮对准诱导文案，实现点击劫持。

**影响**：可诱导已登录用户（真实系统场景）在不知情下执行复核通过、批量归档等操作。当前演示系统无登录态，危害有限，但配置缺失会在上线后原样带入。

**修复建议**：

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Content-Security-Policy "frame-ancestors 'self'" always;
```

`frame-ancestors` 优先于 XFO，两者同时配置可兼容老浏览器。

#### M-02　安全响应头整体缺失（CSP、XCTO、Referrer-Policy、Permissions-Policy、COOP/CORP）

| 项目 | 内容 |
| --- | --- |
| 编号 | M-02（对应用例 SEC-04、06、07、08） |
| 等级 | 中 |
| 位置 | 全站响应头 |
| 类型 | 安全配置错误 |

**现象**：首页响应中缺失 11 项安全相关头，无一项存在。

**证据**：

| 响应头 | 状态 | 缺失后果 |
| --- | --- | --- |
| Content-Security-Policy | 缺失 | 无 XSS 兜底防线；页面也无 meta CSP |
| X-Content-Type-Options | 缺失 | 浏览器可 MIME 嗅探，`.DS_Store` 已被识别为 octet-stream，但其他类型可能被误判 |
| Referrer-Policy | 缺失 | 跳转外部站点时泄露完整 URL（含查询参数、档案编号） |
| Permissions-Policy | 缺失 | 摄像头、麦克风、地理位置等能力未显式关闭 |
| Cross-Origin-Opener-Policy | 缺失 | 无法隔离 window 引用，配合 `window.open` 存在被反向控制风险 |
| Cross-Origin-Resource-Policy | 缺失 | 静态资源可被任意站点引用（盗链、资源探测） |

**影响**：这些头单独看都是"加固项"，但它们共同构成纵深防御。当前系统只依赖 React 的文本转义这一道防线（见 M-03），一旦某处改用 `innerHTML`，没有 CSP 兜底就会直接形成 XSS。

**修复建议**：

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
```

CSP 建议先以 `Content-Security-Policy-Report-Only` 上线一周，收集违规报告后再切强制模式，避免误伤。

#### M-03　存储层未做输入净化，仅依赖渲染层单点转义

| 项目 | 内容 |
| --- | --- |
| 编号 | M-03（对应用例 SEC-16） |
| 等级 | 中 |
| 位置 | 复核台"核验后内容"字段 → `localStorage` |
| 类型 | 存储型 XSS 前置条件 / 纵深防御缺失 |

**现象**：在复核台把修正值填为 `<img src=x onerror="window.__xss=7">` 并保存，该字符串**原样写入** localStorage，未做任何转义或过滤。

**证据**：

```
localStorage['zhidang-demo-v2'] 片段：
"name":"<img src=x onerror=\"window.__xss=7\">"

未净化标签统计：img[onerror] 1 处、svg[onload] 1 处、script 1 处
当前是否触发：否（React 以文本节点渲染）
```

**为什么仍算中危**：目前渲染层安全，所以不构成可利用的 XSS。但这是**单点防线**——只要后续任一位置改用 `dangerouslySetInnerHTML`、富文本渲染、PDF 导出拼 HTML、或把数据传给下游系统做模板拼接，载荷立即生效。档案类系统常见"导出 Word/PDF"功能，恰恰是最容易踩这个坑的地方。

**修复建议**：

1. 入口处统一净化：修正值、批次名、备注等文本字段保存前做 HTML 转义或白名单过滤（如 DOMPurify），拒绝含标签的输入并给出提示；
2. 出口处保持文本渲染，禁止 `innerHTML`；确需富文本时用白名单净化后再渲染；
3. 导出链路单独校验：生成 docx/pdf 时对字段做转义，不拼接 HTML；
4. 加 CSP（M-02）作为最后一道兜底。

#### M-04　访问控制仅存在于文案层，前端路由与模块可直达

| 项目 | 内容 |
| --- | --- |
| 编号 | M-04（对应用例 SEC-36、SEC-37） |
| 等级 | 中（真实系统）/ 低（演示环境） |
| 位置 | 侧栏导航、`/review`、`/settings` 等路径、问答页"待开放"标记 |
| 类型 | 失效的访问控制 / OWASP A01 |

**现象**：问答页把 8 个模块标注为"待开放"（`<span class="qa-entry-status is-pending">`），但：

1. 侧栏对应入口全部可点击并正常进入；
2. 直接访问 `/review`、`/settings`、`/analytics`、`/archives` 均可加载完整功能；
3. "待开放"只是状态文本，不是按钮，也无 `disabled` / `pointer-events:none` 等限制。

**证据**：

```
无需登录即可直达：/review, /settings, /analytics, /archives → 均 reachedApp: true
"待开放"元素结构：<span class="qa-entry-status is-pending"><b>档案接入</b><small>待开放</small></span>
元素类型：span（非交互控件），无 disabled / aria-disabled
```

**影响**：演示场景下这是刻意的"全部可看"，无实际危害。但它揭示了一个实现倾向——**用文案表达权限，而不是用代码**。若这个模式延续到真实系统，就等于"页面上写着你没权限，但实际上你能操作"。

**修复建议**：

1. 权限判断必须在服务端：每个接口校验角色与数据范围，前端隐藏只作为体验优化；
2. 路由守卫与接口鉴权同时存在，禁止只做前者；
3. "待开放"若确为功能未上线，应在代码层禁用入口（`disabled` + 不注册路由），而不是仅加文字标注；
4. 建立角色-功能矩阵，纳入回归用例。

### 4.3 低危

#### L-01　`.DS_Store` 随部署包上传，可公开读取

| 项目 | 内容 |
| --- | --- |
| 编号 | L-01（对应用例 SEC-22） |
| 等级 | 低 |
| 位置 | `/.DS_Store` |
| 类型 | 信息泄露 |

**现象**：26 条敏感路径探测中，仅 `/.DS_Store` 命中真实文件（其余均被软 404 拦截）。

**证据**：

```
GET /.DS_Store → 200, 8196 字节, Content-Type: application/octet-stream
文件头：00000001 42756431 ("Bud1"，macOS Finder 元数据格式)
内容：ShowStatusBar / ShowToolbar / WindowBounds / textSize 等视图设置
文件名条目：未解析出（该文件不含 Iloc 文件名块）
```

**影响**：本次泄露的是 Finder 窗口视图配置，未包含文件名清单，危害有限。但它证明**部署目录是把开发目录整个上传的**，这类操作失误通常伴随其他残留（`.env`、备份包、源码目录）。本次探测中这些均未命中，属侥幸而非防护到位。

**修复建议**：

1. 删除服务器上的 `.DS_Store`，并在 nginx 层统一拦截；
2. 建立发布清单，只上传 `dist/` 产物，禁止整目录同步；
3. 打包脚本加检查：构建产物中出现 `.DS_Store`、`.git`、`*.map`、`*.bak` 即失败。

```nginx
location ~ /\.(?!well-known) { deny all; return 404; }
location ~* \.(DS_Store|bak|swp|map)$ { deny all; return 404; }
```

#### L-02　任意路径返回 200 与首页外壳（软 404）

| 项目 | 内容 |
| --- | --- |
| 编号 | L-02（对应用例 SEC-26） |
| 等级 | 低 |
| 位置 | 全站未知路径 |
| 类型 | 安全配置错误 |

**现象**：请求随机路径 `/zz205pd0rq76-not-exist` 返回 `200` 与 603 字节首页，响应体与 `/` **逐字节一致**。

**证据**：

```
GET /zz205pd0rq76-not-exist → 200, 603B, Content-Type: text/html
与首页完全相同（字节级比对）：true
```

**影响**：这次它反而"保护"了 `.git`、`.env` 等路径不被直接读取，但这是副作用而非设计。真实问题是：

- 漏扫工具与监控会把整站判定为 200，无法识别失效链接；
- CDN/浏览器可能缓存错误内容；
- 日志被无效请求淹没，真实异常难以定位；
- 与被拦截的真实 403（如 `/assets/`）语义混淆。

**修复建议**：

```nginx
location / {
    try_files $uri $uri/ /index.html;
    # 仅前端路由回退，静态资源与点号路径不回退
}
location ~ ^/(assets|static)/ {
    try_files $uri =404;
}
```

对 `/api/` 等未来接口路径，必须返回真实 404，不得回退首页。

#### L-03　响应头暴露中间件版本

| 项目 | 内容 |
| --- | --- |
| 编号 | L-03（对应用例 SEC-09） |
| 等级 | 低 |
| 位置 | 所有响应 |
| 类型 | 信息泄露 |

**现象**：`Server: nginx/1.20.1`，精确到补丁版本。nginx 1.20.1 于 2021 年发布，已不在主线维护范围。

**影响**：为攻击者缩小了漏洞匹配范围。1.20.x 分支存在若干已公开的中低危问题，虽需配合其他条件才能利用，但没有理由主动告知版本。

**修复建议**：

```nginx
server_tokens off;
```

同时评估升级至 1.24+ 稳定分支，升级前在测试环境验证配置兼容性。

#### L-04　静态资源无缓存策略且未压缩

| 项目 | 内容 |
| --- | --- |
| 编号 | L-04（对应用例 SEC-31） |
| 等级 | 低 |
| 位置 | `/assets/*` |
| 类型 | 配置缺失（性能与安全交叉） |

**现象**：`Cache-Control` 完全缺失，仅靠 `ETag` 与 `Last-Modified` 做协商缓存；321 KB 主包未启用 gzip/br。

**证据**：

```
GET /assets/index-Diw-Odg4.js → 200, 321102 字节, 528ms
Cache-Control：（空）
Content-Encoding：（无）
ETag: "6acc71f9-4e64e"
Last-Modified: Mon, 12 Oct 2026 05:36:57 GMT
```

**影响**：每次访问都要回源校验，带宽浪费明显（性能报告实测出口约 0.45 MB/s，30 并发时主包 P50 达 21.7 秒）。安全侧的关联是：无缓存策略时，`Cache-Control: no-store` 也无法用于敏感页面，一旦接入真实档案，浏览器缓存与前进/后退可能残留敏感内容。

**修复建议**：

```nginx
location /assets/ {
    expires 1y;
    add_header Cache-Control "public, max-age=31536000, immutable";
    gzip on;
    gzip_types application/javascript text/css application/json image/svg+xml;
    gzip_min_length 1024;
}
location = /index.html {
    add_header Cache-Control "no-store";
}
```

#### L-05　导出功能无权限校验、无脱敏选项、无审计

| 项目 | 内容 |
| --- | --- |
| 编号 | L-05（对应用例 SEC-35） |
| 等级 | 低（演示）/ 高（真实系统） |
| 位置 | 电子档案页"导出"按钮 |
| 类型 | 数据外泄风险 |

**现象**：一键导出 CSV，无任何权限确认、无水印、无导出范围限制、无审计记录。

**证据**：

```
文件名：人员电子档案演示列表.csv
大小：859 字节，10 行
表头：档案编号,姓名,部门,类型,页数,置信度,状态
敏感字段扫描：身份证 0 项、手机号 0 项、银行卡 0 项
```

**说明**：当前导出字段不含身份证号、手机号、银行卡号，这一点做得对。但"姓名 + 部门 + 档案类型"在真实场景已构成个人信息，且导出行为完全不可追溯。

**修复建议**：

1. 导出前校验角色与数据范围，仅允许导出授权范围内记录；
2. 提供脱敏选项（姓名掩码、编号脱敏），默认脱敏；
3. 记录导出审计：操作人、时间、条数、字段清单、文件哈希；
4. 大批量导出（如 >100 条）需二次确认或审批；
5. 文件加显式水印（含操作人与时间），便于溯源。

### 4.4　待确认项

| 编号 | 事项 | 当前判断 | 需要确认的内容 |
| --- | --- | --- | --- |
| Q-01 | 速率限制 | 60 次连续请求无 429 | 是依赖带宽天然限流，还是 nginx 未配 `limit_req`。真实系统需明确阈值 |
| Q-02 | 存储层净化策略 | 未净化，靠渲染层兜底 | 产品是否接受"入口不净化、出口转义"，需与导出链路一并评估 |
| Q-03 | "待开放"的真实含义 | 仅文案，功能实际可用 | 是演示期刻意放开，还是权限未实现 |
| Q-04 | 超长请求头 | 8 KB 自定义头返回 200 | nginx 默认 `large_client_header_buffers` 已生效，无需额外处理，仅记录 |

## 5　有效防护验证

以下项目经实测确认有效，可作为基线保持：

| 用例 | 项目 | 验证方式 | 结果 |
| --- | --- | --- | --- |
| SEC-11 | 问答输入反射型 XSS | 3 种载荷（img/svg/script），三重信号交叉判定 | 未执行，纯文本回显 |
| SEC-12 | 搜索框反射型 XSS | img-onerror 载荷 | 未执行，无注入节点 |
| SEC-13 | 复核修正值存储型 XSS | 保存后刷新、切页、重新进入 | 未执行 |
| SEC-14 | 批次名称 XSS | img-onerror 载荷 | 未执行 |
| SEC-15 | URL 参数与哈希注入 | `?page=<script>`、`#/<img>`、URL 编码 svg | 未执行 |
| SEC-17 | 目录遍历 | 8 种编码变体（`..`、`%2e`、`%252f`、`..%5c`、`....//`） | 全部失败，未读到系统文件 |
| SEC-18 | 路径规范化绕过 | `//`、`/./`、大小写、`;.css`、`%00`、`//` | 仅触发软 404，未越权读取 |
| SEC-19 | Host 头注入 | `Host: evil.example` | 无重定向反射，响应与正常一致 |
| SEC-20 | 开放重定向 | `//evil.example`、`/%2f%2f`、`?url=` | 未跳转外部 |
| SEC-21 | 报错信息泄露 | `/%`、`/%zz`、`%00`、`..%c0%af..` | 无堆栈、无路径泄露 |
| SEC-23 | 目录列表 | `/assets/` | 403 |
| SEC-24 | source map 泄露 | `/assets/index-Diw-Odg4.js.map` | 未发布，回退首页 |
| SEC-25 | 管理入口暴露 | `/admin`、`/manager/html`、`/console`、`/druid` | 均无真实入口 |
| SEC-27 | CORS 配置 | 3 种 Origin（evil、null、本站） | 无 ACAO 反射，无 `*` |
| SEC-28 | 危险 HTTP 方法 | OPTIONS/TRACE/PUT/DELETE/PATCH/PROPFIND/MOVE/COPY | 全部 405 |
| SEC-33 | 本地存储 PII | 正则扫描身份证/手机号/银行卡/邮箱 | 0 命中 |
| SEC-38 | 第三方依赖 | 全量请求域名统计 | 0 个外部域名，全部本地资源 |
| SEC-39 | 硬编码密钥 | 主包正则扫描 apiKey/secret/token/password | 未发现 |
| SEC-40 | 页面明文 PII | DOM 文本正则扫描 | 0 命中 |

**值得肯定的一点**：前端工程化做得干净——无 source map 外泄、无第三方 CDN 依赖、无内联密钥、无 HTML 注释残留。这三项是很多商业项目上线时的常见疏漏。

## 6　用例执行记录

| 编号 | 类别 | 用例 | 结果 | 关键证据 |
| --- | --- | --- | --- | --- |
| SEC-01 | 传输 | 强制 HTTPS 访问 | 不通过 | 连接失败 |
| SEC-02 | 传输 | HSTS 响应头 | 不通过 | 缺失 |
| SEC-03 | 传输 | 资源是否明文加载 | 不通过 | 全站 HTTP |
| SEC-04 | 响应头 | Content-Security-Policy | 不通过 | 缺失，且无 meta CSP |
| SEC-05 | 响应头 | X-Frame-Options | 不通过 | 缺失 |
| SEC-06 | 响应头 | X-Content-Type-Options | 不通过 | 缺失 |
| SEC-07 | 响应头 | Referrer-Policy | 不通过 | 缺失 |
| SEC-08 | 响应头 | Permissions-Policy / COOP / CORP | 不通过 | 三项均缺失 |
| SEC-09 | 响应头 | 服务器版本隐藏 | 不通过 | `nginx/1.20.1` |
| SEC-10 | 点击劫持 | 第三方站点 iframe 嵌套 | 不通过 | 成功加载并渲染 |
| SEC-11 | 注入 | 问答输入反射型 XSS | 通过 | 3 载荷 × 3 信号均为否 |
| SEC-12 | 注入 | 搜索框反射型 XSS | 通过 | 未执行 |
| SEC-13 | 注入 | 复核修正值存储型 XSS | 通过 | 保存后刷新未执行 |
| SEC-14 | 注入 | 批次名称 XSS | 通过 | 未执行 |
| SEC-15 | 注入 | URL 参数/哈希注入 | 通过 | 3 种均未执行 |
| SEC-16 | 注入 | 存储层输入净化 | 待确认 | 原样存 HTML，未触发 |
| SEC-17 | 注入 | 目录遍历 | 通过 | 8 种变体 0 命中 |
| SEC-18 | 注入 | 路径规范化绕过 | 通过 | 仅软 404 |
| SEC-19 | 注入 | Host 头注入 | 通过 | 无反射 |
| SEC-20 | 注入 | 开放重定向 | 通过 | 未跳转 |
| SEC-21 | 注入 | 报错信息泄露 | 通过 | 无堆栈 |
| SEC-22 | 暴露面 | 敏感文件（26 条路径） | 不通过 | `/.DS_Store` 200/8196B |
| SEC-23 | 暴露面 | 目录列表 | 通过 | 403 |
| SEC-24 | 暴露面 | source map | 通过 | 未发布 |
| SEC-25 | 暴露面 | 管理入口 | 通过 | 无真实入口 |
| SEC-26 | 暴露面 | 软 404 | 不通过 | 任意路径 200 + 首页 |
| SEC-27 | 配置 | CORS | 通过 | 无 ACAO |
| SEC-28 | 配置 | 危险 HTTP 方法 | 通过 | 全 405 |
| SEC-29 | 配置 | 超长请求头 | 通过 | 8 KB 被接受（nginx 默认上限内） |
| SEC-30 | 配置 | 速率限制 | 待确认 | 60 次无 429 |
| SEC-31 | 配置 | 缓存策略 | 不通过 | Cache-Control 缺失 |
| SEC-32 | 会话 | Cookie 安全属性 | 不适用 | 无 Set-Cookie |
| SEC-33 | 数据 | 本地存储 PII | 通过 | 0 命中 |
| SEC-34 | 数据 | 客户端状态篡改 | 不通过 | 篡改后刷新生效 |
| SEC-35 | 数据 | 导出字段与脱敏 | 待确认 | 无 PII 但无权限/审计 |
| SEC-36 | 权限 | 前端路由未授权直达 | 不通过 | 4 条路由直达（演示豁免） |
| SEC-37 | 权限 | 功能开关是否可绕过 | 待确认 | 仅文案，非控件 |
| SEC-38 | 依赖 | 第三方资源 | 通过 | 0 个外部域名 |
| SEC-39 | 依赖 | 硬编码密钥 | 通过 | 未发现 |
| SEC-40 | 隐私 | 页面明文 PII | 通过 | 0 命中 |

## 7　整改建议

### 7.1　演示前（1 人日以内，纯配置）

| 优先级 | 动作 | 对应风险 | 工作量 |
| --- | --- | --- | --- |
| P0 | 删除 `/.DS_Store`，nginx 拦截点号文件 | L-01 | 10 分钟 |
| P0 | 加 XFO + `frame-ancestors` | M-01 | 10 分钟 |
| P0 | `server_tokens off` | L-03 | 5 分钟 |
| P1 | 补齐 XCTO / Referrer-Policy / Permissions-Policy | M-02 | 20 分钟 |
| P1 | 静态资源加长缓存 + gzip | L-04 | 20 分钟 |
| P1 | 前端路由改为真 404（仅前端路由回退） | L-02 | 1 小时 |
| P2 | CSP 以 report-only 上线观察 | M-02 | 半天（含调优） |

### 7.2　上线前（真实系统必做）

| 优先级 | 动作 | 对应风险 |
| --- | --- | --- |
| P0 | 启用 TLS 1.2+，强制跳转，后续加 HSTS | H-01 |
| P0 | 业务状态迁至服务端，前端只读展示 | H-02 |
| P0 | 接口层鉴权 + 数据范围校验 + 操作审计 | M-04、H-02 |
| P1 | 文本入口统一净化，导出链路转义 | M-03 |
| P1 | 导出加权限校验、脱敏选项、审计与水印 | L-05 |
| P1 | nginx 配 `limit_req`，明确阈值 | Q-01 |
| P2 | 建立上线安全检查清单，纳入发布门禁 | 全部 |

### 7.3　nginx 配置参考

将以下片段合并进 `server` 块，可作为演示环境的最小加固集：

```nginx
server_tokens off;

# 安全响应头
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'" always;

# 拦截点号文件与备份残留
location ~ /\.(?!well-known) { deny all; return 404; }
location ~* \.(DS_Store|bak|swp|map|log)$ { deny all; return 404; }

# 静态资源：长缓存 + 压缩
location /assets/ {
    expires 1y;
    add_header Cache-Control "public, max-age=31536000, immutable";
    gzip on;
    gzip_types application/javascript text/css application/json image/svg+xml;
    gzip_min_length 1024;
    try_files $uri =404;
}

# 首页不进缓存
location = /index.html {
    add_header Cache-Control "no-store" always;
    try_files $uri =404;
}

# 前端路由回退（仅无扩展名路径）
location / {
    try_files $uri $uri/ /index.html;
}
```

**验证方法**：配置生效后重跑 `node security/http-suite.mjs`，安全响应头相关用例应由不通过转为通过；`curl -I http://<host>:8080/.DS_Store` 应返回 404。

## 8　附录

### 附录 A　脚本与数据清单

| 文件 | 内容 |
| --- | --- |
| `security/http-suite.mjs` | HTTP 层探测脚本，19 项检查 |
| `security/browser-suite.mjs` | 浏览器层脚本，17 项检查 |
| `security/browser-round2.mjs` | 精确复核脚本，7 项检查 |
| `security/baseline-check.mjs` | 首轮基线脚本 |
| `security/baseline.json` | 首轮基线结果 |
| `security/http-result.json` | HTTP 层原始结果（含全部响应头、路径、方法） |
| `security/browser-result.json` | 浏览器层原始结果（第一轮，含 XSS 误报记录） |
| `security/browser-result2.json` | 精确复核结果（修正后） |
| `security/evidence-clickjacking.png` | 点击劫持证据截图 |
| `security/evidence-xss-qa.png` | XSS 复核证据截图 |

### 附录 B　复现与回归

```bash
cd ~/Documents/测试项目/知档演示系统_playwright

# 完整执行
node security/http-suite.mjs
node security/browser-suite.mjs
node security/browser-round2.mjs

# 换目标地址
BASE_URL=http://其他地址:端口/ SEC_HOST=其他IP SEC_PORT=端口 node security/http-suite.mjs
```

建议将三项脚本纳入发布门禁：安全响应头缺失、`.DS_Store` 可读、软 404 任一出现即阻断发布。

### 附录 C　结论口径说明

本报告的"通过率 51.3%"是按**全部 40 条用例**统计的，其中包含 15 条"不通过"。需要说明的是，这 15 条里有 6 条同属"响应头缺失"这一类，实际独立问题为 11 项。这个数字不代表系统"不安全"——在本报告的测试边界内，**未发现可利用的高危漏洞**（无 XSS、无注入、无越权读取、无敏感数据泄露）。

不通过项集中在部署配置，属"该做的没做"，而非"做错了"。对演示系统而言，经过 7.1 节的配置调整后，可达到"演示可用、风险可控"的状态；但 7.2 节的上线前事项不可省略，尤其是 H-01 与 H-02。

---

编制：测试组　｜　日期：2026-11-26　｜　版本：V1.0
