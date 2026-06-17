# gdb-tcploader

MySQL 网络包事务级性能分析工具。解析 tcpdump 抓包文件（pcap/pcapng），识别和统计 MySQL 数据库**完整事务**的端到端延迟（含多语句显式事务内每语句的请求耗时和空闲间隔），而非单个请求的耗时。支持离线 HTML 报告、SQLite 持久化、HTTP API/Web 仪表盘，以及**双端关联分析**（区分网络延迟和数据库处理延迟）。

## 功能

### 核心分析
- 解析 pcap/pcapng 抓包文件中的 MySQL 协议数据包（IPv4 和 IPv6）
- 识别**显式事务**（BEGIN...COMMIT/ROLLBACK）和 **autocommit 隐式事务**
- 支持 **prepared statements**（COM_STMT_PREPARE → COM_STMT_EXECUTE，含 stmtID 映射）
- 从 MySQL 握手包提取 `connection_id`，支持多抓包关联分析
- **自动检测 SSL/TLS 加密连接**，发现时明确报错，避免产生误导数据
- **MySQL 版本检测**：仅支持 MySQL 5.7+（识别握手包中的版本字符串），旧版本直接报错

### 流式协议解析
- 基于 TCP 流数据的 **MySQL 协议流式解析器**（`mysql.Parser`），自动处理 TCP 粘包和分片
- 独立维护客户端和服务端两个解析器，按方向分别 Feed 数据再提取完整 MySQL 包
- MySQL 5.7+ 兼容：COM_QUERY 跳过 2 字节 flags 字段

### 请求级耗时统计
- **请求延迟**（Request Latency）：客户端发送语句 → 服务端响应，精确到微秒级时间戳
- **空闲间隔**（Idle Gap）：上次服务端响应 → 下次客户端发送，区分**数据库慢**还是**应用端慢**
- **COMMIT 延迟**：包含客户端发送 COMMIT 到服务端响应的完整 round-trip
- 所有语句按顺序记录 timing，支持逐条展开查看

### SQL 模式分析
- 基于 pingcap/tidb/parser（TiDB SQL 解析器）的 **AST 分析**提取表名，支持 SELECT/INSERT/UPDATE/DELETE/JOIN/子查询等
- **AST 解析失败时自动回退**到基于关键字匹配的简易提取
- 事务**指纹**（Signature）：按操作类型+表名+顺序生成唯一签名（如 `orders:INSERT,users:SELECT`），按指纹分组统计，识别重复事务模式
- SQL 类型识别覆盖：SELECT、INSERT、UPDATE、DELETE、REPLACE、CREATE、ALTER、DROP、TRUNCATE、SHOW、DESCRIBE、BEGIN、COMMIT、ROLLBACK、SET、PING 等

### 客户端 IP 维度
- 自动记录每条事务的客户端来源 IP（从 TCP 四元组提取）
- 按客户端 IP 分组统计延迟、P50/P95/P99/Max、慢事务比例

### 数据持久化
- 导出到 SQLite 数据库（使用纯 Go 的 modernc.org/sqlite，无需 CGO）
- 支持多抓包文件导入同一数据库（自动去重 flow）
- 批量写入事务语句（含表名 JSON 序列化，InnoDB 事务级写入）
- HTTP API 服务支持分页查询和即席过滤
- 双端关联分析（app-server ↔ db-server）
- **级联删除**：删除 capture 时自动清理关联的 flow、transaction、statement、correlation、precomputed 数据

### HTML 报告
- 离线单文件报告，无需联网，无外部依赖
- 可配置慢事务阈值（前端可调，无需重新分析）
- 可展开查看每语句 timing 详情（发送时间、响应时间、请求延迟、空闲间隔）
- 分页展示（默认 200 条/页，可选 100/200/500/1000）
- 可选展示列（通过复选框切换）
- 包含：概览卡片、延迟分布柱状图、SQL 类型分解、事务模式分析、客户端 IP 统计

### Web 仪表盘
- **内嵌单页 SPA**（所有 HTML/CSS/JS 内嵌于 server.go 的 `webPageHTML` 常量中，零外部依赖）
- 暗色主题 UI，响应式布局，固定侧边栏导航
- 7 个页面：Overview、Transactions、Signatures、Clients、Captures、Upload、Compare
- 支持网页端上传 pcap 并自动分析

### 多抓包对比
- 并排对比两个 capture 的事务延迟统计
- 自动计算 Delta（Avg/P95/Max 差异），用颜色标识恶化/改善

## 安装

```bash
git clone <repo-url>
cd gdb-tcploader
go build -o gdb-tcploader .
```

依赖（Go 1.26.2+）：
- `github.com/google/gopacket` — pcap 文件解析
- `github.com/pingcap/tidb/parser` — SQL AST 分析
- `modernc.org/sqlite` — 纯 Go SQLite（无 CGO）

## 使用

### 模式 A：离线 HTML 报告

```bash
./gdb-tcploader -input capture.pcap [options]
```

### 模式 B：导出到 SQLite

```bash
./gdb-tcploader -input capture.pcap -db analysis.db -source app-server
```

### 模式 C：启动 HTTP API 服务

```bash
./gdb-tcploader -serve :8080 -db analysis.db
```

### 模式 D：双端关联分析

同时从应用服务器和数据库服务器两端抓包，对比两端事务耗时，定位是**网络慢**还是**数据库慢**。

```bash
# 1. 两端分别抓包（见下方抓包指南）

# 2. 导入两端数据
./gdb-tcploader -input app.pcap -db analysis.db -source app-server
./gdb-tcploader -input db.pcap  -db analysis.db -source db-server

# 3. 执行关联匹配
./gdb-tcploader -correlate -db analysis.db

# 4. 查看关联结果
./gdb-tcploader -serve :8080 -db analysis.db
curl localhost:8080/api/correlations?app=1&db=2
```

#### 双端抓包指南

| 端 | 服务器 | 抓包命令 | 视角 |
|----|--------|---------|------|
| 应用端 | 应用服务器 | `tcpdump -i eth0 port 3306 -w app.pcap -s 0` | 客户端视角（含网络延迟） |
| 数据库端 | 数据库服务器 | `tcpdump -i eth0 port 3306 -w db.pcap -s 0` | 服务端视角（纯数据库处理） |

**关键要求**：
- **时间同步**：两端服务器必须 NTP 同步
- **不截断**：必须加 `-s 0`，否则 SQL 文本被截断
- **同时抓包**：两端时间窗口需重叠
- **关闭 SSL**：MySQL 连接不能使用 TLS，否则抓到的数据是加密的（工具会自动检测 SSL 并报错退出）

#### 关联匹配算法

```
Level 1: 按 connection_id 匹配连接（从握手包提取，权重 0.4）
Level 2: 同一连接内按 flow_order（事务序号）匹配事务
Level 3: 计算 network_overhead = app_latency - db_latency
Level 4: match_score 评分（connection_id + signature + stmt_type + stmt_count + latency 合理性）
       • 相同 connection_id: +0.4
       • 相同 signature:    +0.3
       • 相同 primary_type: +0.15
       • 相同 stmt_count:   +0.1
       • app_latency ≥ db_latency: +0.05
```

#### 关联后能分析什么

```
app_latency = 10ms（应用端统计）
db_latency  =  6ms（数据库端统计）
─────────────────────────────
network_overhead = 4ms  ← 网络延迟占比 40%

结论：网络是瓶颈（不是数据库 SQL 慢）
```

### 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-input` | (必填) | 输入 pcap/pcapng 文件路径 |
| `-output` | `report.html` | 输出 HTML 报告文件路径 |
| `-db` | — | 导出到 SQLite 数据库文件 |
| `-source` | `""` | 抓包来源标签（`app-server`、`db-server` 或自定义） |
| `-serve` | — | 启动 HTTP API 服务，值为监听地址（如 `:8080`） |
| `-correlate` | — | 触发双端抓包关联分析 |
| `-slow` | `10` | 慢事务阈值（毫秒） |
| `-port` | `3306` | MySQL 服务器端口 |

### 示例

```bash
# 基础分析：生成离线 HTML 报告
./gdb-tcploader -input capture.pcap

# 自定义阈值和端口
./gdb-tcploader -input capture.pcap -slow 50 -output result.html -port 3307

# 导出到 SQLite（后续可叠加更多抓包）
./gdb-tcploader -input app_capture.pcap -db analysis.db -source app-server
./gdb-tcploader -input db_capture.pcap -db analysis.db -source db-server

# 启动 Web 服务查看数据（含 Web 仪表盘）
./gdb-tcploader -serve :8080 -db analysis.db

# 关联 app 端和 db 端事务
./gdb-tcploader -correlate -db analysis.db
```

## HTML 报告使用指南

打开 `report.html` 后：

1. **概览卡片**：总事务数、平均延迟、P50/P75/P90/P95/P99/P99.9/Max、慢事务数、QPS、显式/隐式事务数、Avg Req Latency、Avg Idle Gap
2. **延迟分布**：9 段柱状图（0-1ms / 1-2ms / 2-5ms / 5-10ms / 10-20ms / 20-50ms / 50-100ms / 100ms+）
3. **SQL 类型分解**：按 SELECT/INSERT/UPDATE/DELETE 分组的延迟统计（含 P50/P95/P99/Max、慢事务比例、显式事务比例）
4. **事务模式分析**：按指纹（表+操作+顺序）分组，识别重复事务模式
5. **客户端 IP 统计**：按来源 IP 分组的延迟和慢事务比例
6. **慢事务列表**：
   - 顶部输入框可自定义慢事务阈值（如 `5` 表示 >5ms）
   - 按 SQL 文本、SQL 类型、事务模式过滤
   - 点击 `+` 展开查看每语句 timing 详情（发送时间、响应时间、请求延迟、空闲间隔）
   - 分页展示，每页可选 100/200/500/1000 条
7. **全部事务列表**：
   - 可按延迟范围、SQL 类型、客户端 IP 过滤
   - 可选展示列（通过复选框切换）
   - 支持分页（默认限制前 2000 条）

## HTTP API 与 Web 仪表盘

### Web 仪表盘

启动 `-serve` 后，浏览器打开 `http://localhost:<port>/` 即可访问内嵌 Web 仪表盘。所有 HTML/CSS/JS 完全内嵌在二进制文件中，零外部依赖，暗色主题。

| 页面 | 功能 |
|------|------|
| **Overview** | 总事务数、平均延迟、P50/P95/P99/Max 统计卡片 + Top 20 签名表 |
| **Transactions** | 支持按抓包/延迟范围/SQL 类型/客户端 IP 过滤，分页展示；点击展开查看每语句 timing 详情 |
| **Signatures** | 按事务指纹分组的统计（计数、Avg/P50/P95/P99/Max、慢事务比例、显式事务比例）|
| **Clients** | 按客户端 IP 分组的延迟统计和慢事务比例 |
| **Captures** | 抓包记录管理，支持删除（级联删除关联的 flow、transaction、statement） |
| **Upload** | 网页上传 pcap 文件并自动分析，支持选择来源标签和端口 |
| **Compare** | 多抓包对比分析，选择两个 capture 并排展示 Avg/P95/P99/Max/Slow 差异 + Delta 差值 |

### REST API

启动服务后可通过 HTTP 接口查询数据：

| 接口 | 说明 | 示例 |
|------|------|------|
| `GET /api/captures` | 获取所有抓包记录 | `curl localhost:8080/api/captures` |
| `DELETE /api/captures?id=N` | 删除抓包记录（级联删除关联数据） | `curl -X DELETE localhost:8080/api/captures?id=1` |
| `GET /api/transactions` | 事务列表（分页+过滤） | `?limit=50&offset=0&min_ms=10&sql_type=INSERT` |
| `GET /api/transaction/{id}` | 单条事务详情（含每语句 timing） | `curl localhost:8080/api/transaction/42` |
| `GET /api/signatures` | 事务模式统计（SQL GROUP BY 聚合） | `?capture_id=1` |
| `GET /api/clients` | 客户端 IP 统计（SQL GROUP BY 聚合） | `?capture_id=1` |
| `GET /api/correlations?app=1&db=2` | 双端关联结果 | `curl localhost:8080/api/correlations?app=1&db=2` |
| `POST /api/upload` | 上传 pcap 文件并分析 | `curl -F "pcap=@file.pcap" -F "source=app-server" -F "port=3306" localhost:8080/api/upload` |
| `GET /api/compare?capture_id=1&capture_id=2` | 多抓包对比分析 | `curl localhost:8080/api/compare?capture_id=1&capture_id=2` |
| `GET /api/stats` | 汇总统计 | `?capture_id=1&min_ms=10` |
| `GET /health` | 健康检查 | `curl localhost:8080/health` |

### 查询参数

通用查询参数（适用于 `/api/transactions`、`/api/stats` 等）：

| 参数 | 说明 |
|------|------|
| `capture_id` | 按抓包记录过滤 |
| `min_ms` / `max_ms` | 延迟范围过滤 |
| `sql_type` | SQL 类型过滤（SELECT/INSERT/UPDATE/DELETE） |
| `client_ip` | 客户端 IP 模糊匹配（LIKE） |
| `signature` | 事务指纹模糊匹配（LIKE） |
| `mode` | 事务模式（explicit/autocommit） |
| `limit` / `offset` | 分页参数（默认 limit=200） |
| `sort_by` | 排序字段（latency_ms/start_time/id/signature/primary_type/client_ip，白名单防注入）|
| `sort_order` | 排序方向（asc/desc，默认 desc） |

## SQLite 数据库结构

| 表名 | 说明 |
|------|------|
| `capture` | 抓包元信息（来源标签、文件路径、分析时间、时间窗口、包数/流数） |
| `flow` | TCP 连接流（四元组 + connection_id，唯一约束 `(capture_id, client_ip, client_port, server_ip, server_port, connection_id)`）|
| `"transaction"` | 事务记录（延迟、模式、指纹、客户端 IP、flow 内序号、关联匹配状态） |
| `statement` | 单条 SQL 语句（SQL 文本、类型、发送/响应时间、请求延迟、空闲间隔、表名 JSON） |
| `txn_correlation` | 双端关联匹配结果（含 match_score + network_overhead） |
| `precomputed` | 预计算统计数据（key-value 存储） |

关键索引：
- `idx_txn_latency` — 按 capture 和延迟快速过滤慢事务
- `idx_txn_sig` — 按 capture 和签名分组聚合
- `idx_txn_conn` — 按 connection_id 快速关联
- `idx_flow_conn` — flow 表按 connection_id 查询
- `idx_corr_pair` — 关联查询优化

## tcpdump 抓包命令

### 基础抓包

```bash
# 捕获 MySQL 流量到文件
tcpdump -i eth0 port 3306 -w mysql.pcap -s 0

# 只捕获到特定服务器的流量
tcpdump -i eth0 host 10.0.1.50 and port 3306 -w mysql.pcap -s 0
```

### 按场景

```bash
# 全局 MySQL 流量分析 (所有连接)
tcpdump -i any port 3306 -w mysql_all.pcap -s 0

# 特定客户端到服务器的流量
tcpdump -i any src 192.168.1.100 and dst 10.0.1.50 and port 3306 -w mysql_client.pcap -s 0

# 排除本地回环
tcpdump -i eth0 port 3306 -n not host 127.0.0.1 -w mysql.pcap -s 0

# 定时抓包 (抓取 1 小时)
tcpdump -i any port 3306 -w mysql_1h.pcap -s 0 -G 3600 -W 1

# 按文件大小轮转 (防止磁盘打满)
tcpdump -i any port 3306 -w mysql.pcap -s 0 -C 1000 -W 5
```

### 参数说明

| 参数 | 说明 |
|------|------|
| `-i any` | 所有网卡，也可指定 `eth0`、`lo` |
| `-w file` | 输出到 pcap 文件 (不要用文本输出) |
| `-s 0` | 捕获完整包内容 (不截断) |
| `-n` | 不解析主机名 |
| `-G N -W 1` | 每 N 秒轮转一次 |
| `-C MB` | 按文件大小轮转 |

### 注意事项

- **关闭 SSL/TLS**：如果 MySQL 使用了 TLS 加密连接，抓到的数据无法解析。需要确保客户端连接时 `--ssl-mode=DISABLED` 或使用 `mysql_native_password` 认证方式。工具会自动检测 SSL 连接并报错退出
- **MySQL 版本**：仅支持 MySQL 5.7 及以上版本，旧版本工具会检测并报错
- **完整包捕获**：必须加 `-s 0` 参数，否则 SQL 文本可能被截断
- **双端抓包**：如果要关联应用端和数据库端的流量，需要在两端同时抓包，时间窗口需重叠，且两端需 NTP 时间同步

## 项目结构

```
gdb-tcploader/
├── main.go                          # CLI 入口（4种模式）
├── go.mod
└── internal/
    ├── pcap/
    │   └── reader.go                # pcap 读取 + TCP 包解析 + Flow 分组 + connection_id/SSL 提取
    ├── mysql/
    │   ├── protocol.go              # MySQL 协议常量（命令类型、包类型、能力标志）+ SQL 分类 + 版本解析
    │   ├── parser.go                # 流式 MySQL 协议解析器（握手包解析、客户端/服务端包解析）
    │   └── ast.go                   # 基于 pingcap/tidb/parser 的 SQL AST 分析 + fallback 提取
    ├── analyzer/
    │   ├── pipeline.go              # 完整分析管线（AnalyzePcap）+ PcapDBWriter 接口
    │   ├── writer.go                # PcapDBWriter 接口定义
    │   ├── tracker.go               # 事务跟踪器（显式/隐式事务、prepared statements、timing 记录、签名计算）
    │   ├── stats.go                 # 统计计算（分位数、直方图、SQL 类型/签名/客户端 分组统计）
    │   ├── report.go                # HTML 报告生成
    │   ├── report.tmpl              # 嵌入式 HTML 模板（离线报告）
    │   ├── analyzer_test.go         # 分析器测试
    │   └── stats_test.go            # 统计计算测试
    ├── store/
    │   ├── schema.go                # SQLite DDL（6 表 + 8 索引）
    │   └── store.go                 # SQLite 操作层（CRUD + 分页查询 + 批量写入 + 关联匹配）
    └── server/
        ├── server.go                # HTTP API 服务（11 个 API 端点 + 内嵌 Web 仪表盘 + 关联引擎）
        ├── upload.go                # pcap 文件上传处理（临时文件 + AnalyzePcap + 数据库写入）
        └── server_test.go           # 服务端测试
```

## 架构与处理流程

### 核心处理管线

```
pcap 文件 → 过滤 TCP 端口包 → 按(四元组)分组为 TCP Flow
  → MySQL 握手包解析（connection_id、版本、SSL 能力标志）
  → 校验：SSL？仅 MySQL 5.7+？
  → 按方向 Feed 到双解析器（clientParser + serverParser）
  → Tracker 事务追踪（显式 BEGIN...COMMIT / autocommit / prepared statements）
  → 每语句 timing 记录（SendTime → ResponseTime: 请求延迟 + 空闲间隔）
  → SQL AST 分析提取表名 → 生成事务指纹（table:OP 按序拼接）
  → 输出：HTML 报告 / SQLite 持久化 / HTTP API
```

### 事务追踪模型

```
显式事务：
  BEGIN ─→ stmt1 ─→ stmt2 ─→ ... ─→ COMMIT (or ROLLBACK)
  │         │         │               │
  +-- req1 -+         +-- req2 -+     +-- commit_latency -+
  +--- gap1 ---+      +--- gap2 ---+                      │
  ↓ 响应时间赋值：每语句的服务端响应到达后设置 ResponseTime，等待 COMMIT 的服务器响应后关闭事务

隐式事务（autocommit）：
  单语句 = 一个完整事务，服务端第一个响应到达即完成
```

### 双端关联模型

```                   
app-server 视角：         db-server 视角：
  conn_id=1                  conn_id=1
  ┌─────────────────┐       ┌─────────────────┐
  │ txn#1  2.1ms    │       │ txn#1  1.5ms    │
  │ txn#2  5.3ms    │  ─→   │ txn#2  3.2ms    │  network_overhead ≈ 2ms
  │ txn#3  8.7ms    │       │ txn#3  5.1ms    │
  └─────────────────┘       └─────────────────┘
       ↑ match_score 基于 connection_id + flow_order + signature + stmt_type + stmt_count 综合评分
```

## 单元测试

项目包含以下测试文件：
- `internal/analyzer/analyzer_test.go` — 分析器核心逻辑测试
- `internal/analyzer/stats_test.go` — 统计计算测试
- `internal/mysql/mysql_test.go` — MySQL 协议解析测试
- `internal/store/store_test.go` — SQLite 存储操作测试
- `internal/server/server_test.go` — HTTP API 服务测试

运行测试：

```bash
go test ./...
```