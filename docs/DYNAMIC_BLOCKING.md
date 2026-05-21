# G3 动态阻断功能 (Dynamic Blocking)

## 功能概述

G3 动态阻断功能在现有异步审计的基础上，实现了基于特定模式（Pattern）的即时风控策略。当分析器检测到 HTTP 请求携带未授权的 SQL 注入、XSS、RCE 等攻击痕迹时，不仅记录审计日志，还会立即通过 HTTP API 向内核态的 eBPF 探针发送阻断信号，修改 eBPF Map，让内核层直接 XDP_DROP 掉该来源 IP 随后的所有 TCP 报文。

## 架构设计

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         用户态 (User Space)                              │
│                                                                         │
│  ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐   │
│  │  audit-analyzer │     │  Policy Engine  │     │  Block Client   │   │
│  │  (Go)           │────▶│  (Pattern       │────▶│  (HTTP API)     │   │
│  │                 │     │   Detection)    │     │                 │   │
│  └─────────────────┘     └─────────────────┘     └─────────────────┘   │
│           │                                                        │    │
│           ▼                                                        ▼    │
│  ┌─────────────────┐                                    ┌──────────────┐│
│  │  HTTP Parser    │                                    │  Alert Chan  ││
│  │  (HTTP/HTTPS)   │                                    └──────────────┘│
│  └─────────────────┘                                                     │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
                                     │
                                     │ HTTP API (端口 9091)
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                        内核态 (Kernel Space)                             │
│                                                                         │
│  ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐   │
│  │  XDP Program    │────▶│  Blocked IPs    │────▶│  TC Hook        │   │
│  │  (xdp_block)    │     │  Map (LRU Hash)│     │  (tc_ingress)    │   │
│  └─────────────────┘     └─────────────────┘     └─────────────────┘   │
│           │                                                        │    │
│           ▼                                                        ▼    │
│  XDP_DROP (快速丢弃)                                         Ring Buffer│
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

## 核心组件

### 1. eBPF 内核态阻断程序

**文件**: [tc_probe.c](file:///Users/kl/Documents/trae_projects/G3/kernel-ebpf-probe/bpf/tc_probe.c)

#### 新增数据结构

```c
struct block_entry {
    __u64 blocked_at;      // 阻断时间 (ns)
    __u64 expire_at;       // 过期时间 (ns, 0 表示永不过期)
    __u32 block_reason;    // 阻断原因代码
    __u32 blocked_packets; // 已阻断包数
};

struct block_command {
    __u32 ip_addr;
    __u32 action;          // 0=阻断, 1=解除
    __u32 duration_ms;
    __u32 reason;
};
```

#### 新增 BPF Maps

| Map 名称 | 类型 | 用途 |
|----------|------|------|
| `blocked_ips` | LRU_HASH | 存储被阻断的 IP 列表，最多 65536 条 |
| `block_commands` | QUEUE | 阻断命令队列（预留） |

#### 新增 Program

- **xdp_block**: XDP 程序，在网卡驱动层直接丢弃被阻断 IP 的报文（最快路径）
- **tc_ingress** (增强): TC 程序中增加阻断检查，返回 TC_ACT_SHOT
- **tcp_sendmsg** (增强): Kprobe 中增加阻断检查，内核发送路径也阻断

### 2. eBPF 探针管理 API

**文件**: [server.go](file:///Users/kl/Documents/trae_projects/G3/kernel-ebpf-probe/pkg/api/server.go)

提供 HTTP API 接口，默认监听 `127.0.0.1:9091`：

| 方法 | 路径 | 用途 |
|------|------|------|
| POST | `/api/v1/block/ip` | 阻断指定 IP |
| POST | `/api/v1/unblock/ip` | 解除指定 IP 阻断 |
| GET | `/api/v1/blocked` | 获取所有被阻断 IP |
| POST | `/api/v1/block/enable` | 启用/禁用阻断功能 |
| GET | `/api/v1/stats` | 获取 eBPF 统计 |
| POST | `/api/v1/config` | 动态更新运行时配置 |

### 3. 模式检测引擎

**文件**: [pattern_detector.go](file:///Users/kl/Documents/trae_projects/G3/audit-analyzer/internal/detector/pattern_detector.go)

支持 4 种攻击模式检测：

| 检测类型 | 触发规则 | 默认置信度 |
|----------|----------|------------|
| SQL Injection | UNION SELECT、OR 1=1、注释符、存储过程等 | 0.6-0.8 |
| XSS | `<script>`、`javascript:`、事件处理器等 | 0.7-0.9 |
| RCE | `system()`、`exec()`、管道符、反引号等 | 0.7-0.9 |
| Path Traversal | `../`、`/etc/passwd`、`/proc/` 等 | 0.8-0.9 |

### 4. 风控策略引擎

**文件**: [policy_engine.go](file:///Users/kl/Documents/trae_projects/G3/audit-analyzer/internal/engine/policy_engine.go)

支持 3 种动作策略：

| 动作类型 | 描述 |
|----------|------|
| `block` | 阻断该 IP 并发送告警 |
| `alert` | 仅发送告警，不阻断 |
| `log_only` | 仅记录日志 |

默认策略配置：

| 攻击类型 | 默认动作 | 阻断时长 | 最小置信度 |
|----------|----------|----------|------------|
| SQL Injection | block | 24 小时 | 0.7 |
| XSS | block | 12 小时 | 0.8 |
| RCE | block | 72 小时 | 0.85 |
| Path Traversal | alert | - | 0.7 |

### 5. 审计分析器

**文件**: [analyzer.go](file:///Users/kl/Documents/trae_projects/G3/audit-analyzer/internal/analyzer/analyzer.go)

整合 HTTP 解析、安全检测和阻断功能的核心组件：

- 解析 HTTP 请求/响应
- 调用模式检测引擎
- 匹配风控策略
- 执行阻断动作

### 6. 阻断客户端

**文件**: [client.go](file:///Users/kl/Documents/trae_projects/G3/audit-analyzer/internal/block/client.go)

通过 HTTP API 与 eBPF 探针通信，实现阻断功能：

- `BlockIP(ctx, ip, reason, duration)` - 阻断 IP
- `UnblockIP(ctx, ip)` - 解除阻断
- `GetBlockedIPs(ctx)` - 获取阻断列表
- `EnableBlocking(ctx, enabled)` - 开关阻断功能

## 配置说明

### kernel-ebpf-probe 配置

```yaml
# probe.yaml
interface: eth0
target_ports:
  - 80
  - 443
blocking_enabled: false  # 默认为关闭
api_addr: 127.0.0.1:9091 # 管理 API 地址
```

### audit-analyzer 配置

```yaml
# analyzer.yaml
blocking:
  enabled: false                    # 默认为关闭
  probe_api_url: http://localhost:9091  # eBPF 探针 API 地址
  default_block_duration: 24h       # 默认阻断时长
```

## 启用步骤

### 1. 启动 eBPF 探针（开启阻断功能）

```bash
cd kernel-ebpf-probe
sudo ./g3-probe --blocking-enabled true
```

或修改配置文件：
```yaml
blocking_enabled: true
```

### 2. 启动 audit-analyzer（开启阻断功能）

```bash
cd audit-analyzer
./g3-analyzer --blocking-enabled true
```

或修改配置文件：
```yaml
blocking:
  enabled: true
```

### 3. 验证功能

```bash
# 查看阻断状态
curl http://localhost:9090/api/v1/blocked-ips

# 手动阻断 IP
curl -X POST http://localhost:9090/api/v1/blocked-ips \
  -H "Content-Type: application/json" \
  -d '{"ip": "192.168.1.100", "reason": "test", "duration": "1h"}'

# 手动解除阻断
curl -X DELETE http://localhost:9090/api/v1/blocked-ips/192.168.1.100

# 查看策略配置
curl http://localhost:9090/api/v1/policies

# 修改策略
curl -X POST http://localhost:9090/api/v1/policies \
  -H "Content-Type: application/json" \
  -d '{
    "type": "sql_injection",
    "enabled": true,
    "action": {
      "action": "block",
      "duration": "24h",
      "min_confidence": 0.7
    }
  }'
```

## 工作流程

### SQL 注入检测与阻断流程

```
1. 客户端发送 SQL 注入请求:
   GET /api/users?id=1' OR '1'='1 HTTP/1.1

2. eBPF 探针捕获报文，通过 Ring Buffer 发送到用户态

3. audit-analyzer 读取 Ring Buffer，解析 HTTP 请求

4. 模式检测引擎匹配 SQL 注入规则，返回检测结果:
   {
     "Detected": true,
     "Type": "sql_injection",
     "MatchedPattern": "or 1 = 1",
     "Confidence": 0.85
   }

5. 策略引擎匹配 SQL 注入策略，执行 block 动作

6. 阻断客户端调用 eBPF 探针 API:
   POST /api/v1/block/ip
   {
     "ip": "192.168.1.100",
     "reason": 1,
     "duration": "24h"
   }

7. eBPF 探针更新 blocked_ips Map

8. 后续来自 192.168.1.100 的报文在 XDP 层直接被丢弃

9. 审计日志记录到 Kafka/Elasticsearch
```

## 性能考量

### 阻断性能

- **XDP 路径**: 内核驱动层直接丢弃，延迟 < 1us，性能开销可忽略
- **TC 路径**: 内核协议栈之前丢弃，延迟 < 5us
- **LRU Map 查询**: O(1) 哈希查找，性能极高

### 检测性能

- 正则表达式预编译，仅编译一次
- 复合检测器按优先级匹配，第一个匹配即返回
- 置信度阈值过滤，低置信度不触发阻断
- 检测过程在工作池中并行执行

### 内存开销

- blocked_ips Map: 每条记录 ~32 字节，65536 条约 2MB
- 模式检测器: 编译后的正则表达式，内存开销 < 1MB
- 告警通道: 缓冲区 1000 条，满时丢弃新告警

## 安全边界

### 防止滥用

1. **阻断上限**: LRU Map 最多 65536 条，自动淘汰最旧条目
2. **阻断时长**: 默认最长 72 小时，可配置
3. **白名单机制**: 预留 CIDR 白名单功能（待实现）
4. **手动解除**: 可随时通过 API 解除阻断

### 故障恢复

1. **服务重启**: eBPF Map 内容在重启后清空
2. **开关控制**: 可随时通过 API 禁用阻断功能
3. **进程崩溃**: audit-analyzer 崩溃不影响内核阻断功能
4. **探针卸载**: 卸载 eBPF 程序后所有阻断自动失效

## 监控指标

### eBPF 探针统计

```
BPF probe stats:
  total_events=100000,
  dropped=0,
  sampled=0,
  filtered=0,
  truncated=50,
  blocked=250,        # 新增: 已阻断包数
  drop_rate_pct=0.00
```

### audit-analyzer 统计

```
Processed packets:
  count=100000,
  threats_detected=3,  # 检测到的威胁数
  blocked=1            # 实际阻断数
```

### API 监控

- `GET /api/v1/blocked` - 当前阻断列表及阻断包数
- `GET /api/v1/stats` - 详细统计数据
- 日志中每条阻断都有 WARN 级别记录

## 测试方法

### 功能测试

```bash
# 1. 启动服务
cd kernel-ebpf-probe && sudo ./g3-probe --blocking-enabled true
cd audit-analyzer && ./g3-analyzer --blocking-enabled true

# 2. 发送 SQL 注入测试请求
curl "http://target-server/api/users?id=1' OR '1'='1"

# 3. 检查阻断日志
tail -f audit-analyzer.log | grep "Security threat detected"

# 4. 验证阻断生效（从被阻断 IP 发送请求）
curl http://target-server/
# 预期: 连接超时或被重置

# 5. 查看阻断列表
curl http://localhost:9091/api/v1/blocked

# 6. 解除阻断
curl -X POST http://localhost:9091/api/v1/unblock/ip \
  -H "Content-Type: application/json" \
  -d '{"ip": "192.168.1.100"}'
```

### 性能测试

```bash
# 使用 wrk 发送正常流量
wrk -t12 -c400 -d30s http://target-server/

# 混合注入攻击流量
for i in {1..1000}; do
  curl "http://target-server/api?id=1' OR '1'='1" &
done
wait

# 观察:
# - 正常请求延迟是否稳定
# - 攻击请求是否被阻断
# - CPU/内存使用率是否正常
```

## 扩展规划

- [ ] IP 白名单支持（CIDR 格式）
- [ ] 阻断通知（Webhook、邮件、钉钉等）
- [ ] 基于行为的阻断（多次失败登录等）
- [ ] IPv6 支持
- [ ] 阻断规则版本管理
- [ ] 阻断效果统计报表
- [ ] 与 WAF 规则联动
- [ ] 机器学习模型辅助检测

## 注意事项

1. **生产环境谨慎启用**: 建议先在测试环境验证，避免误阻断影响业务
2. **监控告警**: 配置阻断告警，及时发现异常阻断
3. **白名单配置**: 关键业务 IP 建议加入白名单（待实现）
4. **日志审计**: 所有阻断操作都会记录日志，定期审计
5. **容量规划**: 高并发场景下注意监控 Map 使用量
