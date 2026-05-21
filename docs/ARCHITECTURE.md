# 架构设计文档

## 1. 设计理念

G3 系统采用"无侵入、零拷贝、高性能"的设计理念：

- **无侵入**：基于 eBPF 内核技术，在不修改业务代码、不重启服务的前提下实现流量采集
- **零拷贝**：使用 eBPF Ring Buffer 实现内核态到用户态的高效数据传输
- **高性能**：各组件解耦，支持水平扩展，单节点可处理 10,000+ 事件/秒

## 2. 系统架构

### 2.1 整体架构

```
┌─────────────────────────────────────────────────────────────┐
│                     数据平面 (Data Plane)                   │
│                                                             │
│  ┌─────────────┐    ┌─────────────┐    ┌────────────────┐   │
│  │  业务服务A  │    │  业务服务B  │    │  业务服务C      │   │
│  └──────┬──────┘    └──────┬──────┘    └───────┬────────┘   │
│         │                   │                    │            │
│         └───────────────────┼────────────────────┘            │
│                             │                                 │
│                    ┌────────▼─────────┐                       │
│                    │  内核网络栈      │                       │
│                    │  (TCP/IP Stack)  │                       │
│                    └────────┬─────────┘                       │
│                             │                                 │
│         TC Hook ────────────┤                                 │
│                             │                                 │
│                   ┌─────────▼──────────┐                      │
│                   │ eBPF TC Program    │                      │
│                   │ kernel-ebpf-probe  │                      │
│                   └─────────┬──────────┘                      │
│                             │                                 │
│                   ┌─────────▼──────────┐                      │
│                   │  BPF Ring Buffer   │                      │
│                   │  (零拷贝通道)       │                      │
│                   └─────────┬──────────┘                      │
└─────────────────────────────┼─────────────────────────────────┘
                              │
┌─────────────────────────────┼─────────────────────────────────┐
│                     控制平面 (Control Plane)                  │
│                             │                                 │
│                   ┌─────────▼──────────┐                      │
│                   │  audit-analyzer    │                      │
│                   │  - 协议解析         │                      │
│                   │  - 敏感检测         │                      │
│                   └─────────┬──────────┘                      │
│                             │                                 │
│                        ┌────▼────┐                            │
│                        │  Kafka  │                            │
│                        └────┬────┘                            │
│                             │                                 │
│                   ┌─────────▼──────────┐                      │
│                   │  storage-engine    │                      │
│                   │  - 时序存储         │                      │
│                   │  - 查询API          │                      │
│                   └────────────────────┘                      │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 数据流

```
1. 业务服务产生网络流量
2. 内核网络栈处理数据包
3. TC Hook 点触发 eBPF 程序
4. eBPF 程序过滤并采集数据包
5. 通过 Ring Buffer 零拷贝发送到用户态
6. audit-analyzer 读取并解析数据包
7. 检测敏感操作并生成审计日志
8. 审计日志写入 Kafka 队列
9. storage-engine 消费 Kafka 并写入 Elasticsearch
10. 用户通过 API 查询审计日志
```

## 3. 核心组件设计

### 3.1 kernel-ebpf-probe

#### 3.1.1 功能模块

| 模块 | 功能 | 技术实现 |
|------|------|----------|
| TC 挂载 | 在网卡入口挂载 eBPF 程序 | libbpf + BPF TCX |
| Kprobe 追踪 | 追踪 tcp_sendmsg 系统调用 | BPF kprobe |
| 流量过滤 | 按端口、CIDR 过滤目标流量 | BPF Maps (Array + LPM Trie) |
| 数据输出 | 零拷贝输出到用户态 | BPF Ring Buffer |

#### 3.1.2 eBPF Map 设计

```c
// 目标端口映射 (Array)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u16);
    __type(value, __u32);
} target_ports SEC(".maps");

// 目标 CIDR 映射 (LPM Trie)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, __u32[4]);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} target_cidrs SEC(".maps");

// 事件 Ring Buffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");
```

#### 3.1.3 数据结构

```c
struct event {
    __u64 timestamp;      // 时间戳 (ns)
    __u32 pid;            // 进程 ID
    __u32 uid;            // 用户 ID
    __u8 comm[16];        // 进程名
    __u8 ip_version;      // IP 版本 (4/6)
    __u8 protocol;        // 传输协议 (TCP=6, UDP=17)
    __u32 saddr;          // 源 IP
    __u32 daddr;          // 目的 IP
    __u16 sport;          // 源端口
    __u16 dport;          // 目的端口
    __u32 payload_len;    // 载荷长度
    __u8 payload[4096];   // 载荷数据
};
```

### 3.2 audit-analyzer

#### 3.2.1 管道架构

```
Ring Buffer Reader
       │
       ▼
  HTTP Parser ──► 敏感词检测
       │
       ▼
  TLS Parser  ──► 加密套件分析
       │
       ▼
Sensitive Detector
       │
       ▼
  Event Exporter ──► Kafka
                  └─► Storage API
```

#### 3.2.2 协议解析设计

**HTTP 解析**：
- 识别 HTTP 请求/响应特征
- 解析请求行、状态行、Header
- 支持 gzip/deflate 解压
- 最大 Body 大小限制

**TLS 解析**：
- 识别 TLS Record Layer
- 解析 ClientHello 提取 SNI
- 识别加密套件
- 标记加密流量

#### 3.2.3 敏感检测规则

| 规则类型 | 检测内容 | 风险等级 |
|----------|----------|----------|
| 敏感数据 | 密码、Token、密钥 | High |
| PII 数据 | 身份证、手机号、邮箱 | Medium |
| 敏感操作 | 删除、批量修改 | High |
| 权限操作 | 管理员接口调用 | High |
| 异常响应 | 5xx 错误 | Medium |

### 3.3 storage-engine

#### 3.3.1 存储架构

```
┌─────────────────────────────────────────┐
│          storage-engine                 │
│                                         │
│  ┌──────────────┐   ┌──────────────┐    │
│  │  REST API    │   │  Kafka Cons  │    │
│  └──────┬───────┘   └──────┬───────┘    │
│         │                   │            │
│         └─────────┬─────────┘            │
│                   │                      │
│         ┌─────────▼─────────┐            │
│         │   Audit Service   │            │
│         └─────────┬─────────┘            │
│                   │                      │
│      ┌────────────▼────────────┐         │
│      │ Spring Data Elasticsearch│        │
│      └────────────┬────────────┘         │
│                   │                      │
│      ┌────────────▼────────────┐         │
│      │    Elasticsearch 集群    │         │
│      │  - 时序索引              │         │
│      │  - 全文检索              │         │
│      │  - 聚合分析              │         │
│      └──────────────────────────┘         │
└─────────────────────────────────────────┘
```

#### 3.3.2 Elasticsearch 索引设计

**索引模板**：
```json
{
  "index_patterns": ["g3-audit-logs-*"],
  "settings": {
    "number_of_shards": 6,
    "number_of_replicas": 1,
    "refresh_interval": "5s"
  },
  "mappings": {
    "properties": {
      "timestamp": { "type": "date" },
      "srcIp": { "type": "ip" },
      "dstIp": { "type": "ip" },
      "eventType": { "type": "keyword" },
      "riskLevel": { "type": "keyword" },
      "rawPayload": { "type": "text" }
    }
  }
}
```

**索引生命周期**：
- Hot：最近 7 天数据，读写优化
- Warm：7-30 天数据，存储优化
- Cold：30-90 天数据，归档存储
- Delete：90 天后自动删除

## 4. 关键技术点

### 4.1 eBPF 零拷贝技术

传统的流量采集方式（如 libpcap）需要将数据包从内核复制到用户态，带来较大的性能开销。G3 使用 BPF Ring Buffer 实现零拷贝：

1. eBPF 程序直接写入 Ring Buffer（内核内存）
2. 用户态程序通过 mmap 映射同一块内存
3. 无需系统调用即可读取数据

### 4.2 无侵入式采集

- 无需修改业务代码
- 无需重启服务
- 支持动态加载/卸载 eBPF 程序
- 对业务性能影响 < 5%

### 4.3 高性能架构

- 各组件独立部署，支持水平扩展
- Kafka 实现流量削峰
- Elasticsearch 分布式存储
- 批量写入减少 IO 开销

## 5. 扩展性设计

### 5.1 协议扩展

可插拔的协议解析器架构，支持新增协议：

```go
type ProtocolParser interface {
    Parse(payload []byte) (*ProtocolData, error)
    Match(payload []byte) bool
}
```

### 5.2 存储扩展

支持多种存储后端：

- Elasticsearch（默认）
- ClickHouse（备选）
- PostgreSQL（备选）

### 5.3 告警扩展

支持集成多种告警通道：

- Webhook
- 邮件
- 钉钉/企业微信
- PagerDuty
