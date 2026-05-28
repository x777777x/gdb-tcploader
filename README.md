# gdb-tcploader

MySQL 网络包事务分析工具。通过分析 tcpdump 抓包文件（pcap），识别和统计 MySQL 数据库事务的处理延迟（完整事务，非单个请求）。

## 功能

- 解析 pcap/pcapng 抓包文件中的 MySQL 协议数据包
- 识别显式事务（BEGIN...COMMIT）和 autocommit 隐式事务
- 支持 prepared statements（COM_STMT_PREPARE → COM_STMT_EXECUTE）
- 输出 HTML 分析报告，包含百分位延迟分布、慢事务检测、按 SQL 类型分组统计

## 安装

```bash
git clone <repo-url>
cd gdb-tcploader
go build -o gdb-tcploader .
```

## 使用

```bash
./gdb-tcploader -input <capture.pcap> [options]
```

### 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-input` | (必填) | 输入 pcap/pcapng 文件路径 |
| `-output` | `report.html` | 输出 HTML 报告文件路径 |
| `-slow` | `10` | 慢事务阈值（毫秒） |
| `-port` | `3306` | MySQL 服务器端口 |

### 示例

```bash
# 分析 pcap 文件，生成报告
./gdb-tcploader -input capture.pcap -output result.html -slow 10

# 指定 MySQL 端口
./gdb-tcploader -input capture.pcap -port 3306

# 自定义慢事务阈值
./gdb-tcploader -input capture.pcap -slow 50 -output slow_report.html
```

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

## 项目结构

```
gdb-tcploader/
├── main.go                          # CLI 入口
├── go.mod
├── report.html                      # HTML 报告模板
└── internal/
    ├── pcap/reader.go               # pcap 读取 + Flow 分组
    ├── mysql/
    │   ├── protocol.go              # MySQL 协议常量 + SQL 分类
    │   └── parser.go               # MySQL 包解析
    └── analyzer/
        ├── stream.go               # TCP 流重组
        ├── tracker.go              # 事务跟踪
        ├── stats.go                # 统计计算
        ├── report.go               # HTML 报告生成
        └── report.tmpl             # 嵌入模板
```

## 处理流程

1. 读取 pcap → 过滤 TCP 3306 端口包
2. 按连接分组 → TCP 流重组
3. MySQL 协议解析 (3字节长度 + 1字节 seq_id)
4. 事务追踪 (显式 BEGIN...COMMIT + autocommit + prepared statements)
5. 统计计算 → HTML 报告输出
