# G3 - 无侵入式微服务流量审计系统

## 项目概述

G3 是一个基于 eBPF 的无侵入式微服务流量审计系统，能够在内核层拦截微服务集群的网络流量，进行协议解析和敏感操作检测，并提供可溯源的审计日志存储与查询功能。

## 系统架构

### 核心组件

```
┌───────────────────────────────────────────────────────────────────┐
│                         G3 审计系统                                │
│                                                                   │
│  ┌─────────────────┐    ┌─────────────────┐    ┌────────────────┐ │
│  │ kernel-ebpf-    │    │ audit-analyzer  │    │ storage-engine │ │
│  │ probe           │───▶│ (Go)            │───▶│ (Java Spring)  │ │
│  │ (C/Go Cgo)      │    │  - 协议解析      │    │  - 时序存储    │ │
│  │  - TC挂载       │    │  - HTTP/TLS      │    │  - 索引查询    │ │
│  │  - Ring Buffer  │    │  - 敏感检测      │    │  - 溯源API     │ │
│  └─────────────────┘    └─────────────────┘    └────────────────┘ │
│                                                                   │
│  数据流向:                                                         │
│  网卡流量 → eBPF内核态 → Ring Buffer → 用户态解析 → 存储引擎        │
└───────────────────────────────────────────────────────────────────┘
```

## 组件说明

### 1. kernel-ebpf-probe（C语言/Cgo）

**功能**：
- 在 Linux 内核层挂载 TC（Traffic Control）程序拦截网卡流量
- 通过 kprobe 追踪 `tcp_sendmsg` 系统调用
- 使用 eBPF Maps 实现零拷贝数据传输
- 支持按端口和 CIDR 过滤目标流量

**技术栈**：
- eBPF (libbpf)
- Cilium ebpf Go 库
- Go 1.21+

**关键文件**：
- [tc_probe.c](kernel-ebpf-probe/bpf/tc_probe.c) - eBPF 内核程序
- [probe.go](kernel-ebpf-probe/pkg/ebpf/probe.go) - Go 用户态加载器

### 2. audit-analyzer（Go 语言）

**功能**：
- 从 Ring Buffer 读取 eBPF 采集的原始报文
- HTTP 协议解析（请求/响应头、Body 解码）
- TLS 握手解析（ClientHello SNI 提取、加密套件识别）
- 敏感操作检测（敏感数据、权限操作、异常行为）
- 支持 Kafka 和 HTTP 两种方式导出审计日志

**技术栈**：
- Go 1.21+
- Gin Web 框架
- Segment Kafka 客户端
- Zap 日志库

**关键文件**：
- [http.go](audit-analyzer/internal/parser/http.go) - HTTP 协议解析
- [tls.go](audit-analyzer/internal/parser/tls.go) - TLS 协议解析
- [sensitive.go](audit-analyzer/internal/detector/sensitive.go) - 敏感操作检测

### 3. storage-engine（Java Spring Boot）

**功能**：
- 接收解析后的审计日志
- 基于 Elasticsearch 实现时间序列存储与索引
- 提供安全的溯源查询 API（按时间、IP、端口、风险等级等）
- 支持聚合统计和数据可视化
- Kafka 消费者高可用接入

**技术栈**：
- Java 17
- Spring Boot 3.2
- Spring Data Elasticsearch
- Spring Kafka
- Lombok

**关键文件**：
- [AuditLogService.java](storage-engine/src/main/java/com/g3/storage/service/AuditLogService.java) - 核心业务逻辑
- [AuditLogController.java](storage-engine/src/main/java/com/g3/storage/controller/AuditLogController.java) - REST API

## 快速开始

### 环境要求

- Linux Kernel 5.15+ (支持 BPF CO-RE)
- Docker 24.0+
- Docker Compose 2.0+
- Go 1.21+ (本地开发)
- Java 17+ (本地开发)
- Clang/LLVM 15+ (编译 eBPF 程序)

### 快速部署

```bash
# 克隆项目
git clone <repository-url>
cd G3

# 一键部署所有服务
make deploy

# 或使用 Docker Compose
docker-compose up -d
```

### 本地开发

```bash
# 构建所有组件
make build

# 单独构建
make build-probe      # 构建 eBPF 探针
make build-analyzer   # 构建分析器
make build-storage    # 构建存储引擎

# 清理构建产物
make clean
```

## API 文档

### 存储引擎 API

#### 写入审计日志

```http
POST /api/v1/audit
Content-Type: application/json

{
  "timestamp": "2024-01-01T00:00:00.000Z",
  "eventType": "http_request",
  "srcIp": "10.0.0.1",
  "dstIp": "10.0.0.2",
  "srcPort": 54321,
  "dstPort": 8080,
  "protocol": "tcp",
  "http": {
    "method": "POST",
    "url": "/api/v1/users",
    "headers": {
      "Authorization": "Bearer ***"
    }
  },
  "sensitive": {
    "riskLevel": "high",
    "operationType": "privileged_operation"
  }
}
```

#### 批量写入

```http
POST /api/v1/audit/batch
Content-Type: application/json

[
  { ... },
  { ... }
]
```

#### 查询审计日志

```http
POST /api/v1/audit/search
Content-Type: application/json

{
  "startTime": "2024-01-01T00:00:00.000Z",
  "endTime": "2024-01-02T00:00:00.000Z",
  "srcIp": "10.0.0.1",
  "riskLevel": "high",
  "page": 0,
  "size": 20,
  "sortBy": "timestamp",
  "sortDirection": "desc"
}
```

#### 聚合统计

```http
POST /api/v1/audit/aggregate
Content-Type: application/json

{
  "startTime": "2024-01-01T00:00:00.000Z",
  "endTime": "2024-01-02T00:00:00.000Z",
  "field": "eventType",
  "interval": "hour"
}
```

#### 健康检查

```http
GET /api/v1/health
```

## 配置说明

### kernel-ebpf-probe 配置

```yaml
interface: eth0
target_ports:
  - 80
  - 443
  - 8080
target_cidrs:
  - 10.0.0.0/8
  - 172.16.0.0/12
log_level: info
```

### audit-analyzer 配置

```yaml
input:
  type: ringbuf
  ring_buffer: /sys/fs/bpf/g3_events

output:
  storage_url: http://localhost:8080
  kafka_brokers: localhost:9092
  kafka_topic: g3-audit-logs
```

### storage-engine 配置

```yaml
spring:
  elasticsearch:
    uris: http://localhost:9200
  kafka:
    bootstrap-servers: localhost:9092
```

## 安全特性

1. **无侵入式采集**：基于 eBPF 内核技术，无需修改业务代码或重启服务
2. **零拷贝传输**：eBPF Ring Buffer 实现内核态到用户态的零拷贝数据传输
3. **敏感数据脱敏**：检测到敏感数据（密码、Token 等）自动脱敏
4. **细粒度过滤**：支持按端口、CIDR、协议等多维度过滤目标流量
5. **操作审计**：记录所有敏感操作（删除、修改、权限变更等）
6. **不可篡改**：日志写入后支持完整性校验（可选扩展）

## 性能指标

- 单节点吞吐量：10,000+ 事件/秒
- 端到端延迟：< 100ms
- CPU 开销：< 5%（正常负载下）
- 内存开销：~ 256MB

## 故障排查

### eBPF 程序加载失败

```bash
# 检查内核版本
uname -r

# 检查 BPF 支持
cat /boot/config-$(uname -r) | grep BPF

# 查看内核日志
dmesg | grep bpf
```

### Ring Buffer 数据丢失

```bash
# 调整 Ring Buffer 大小
echo "ring_buffer_size: 33554432" >> probe.yaml

# 检查系统限制
ulimit -l
```

## 许可证

GPL-3.0 License

## 联系方式

项目维护者：G3 Team
