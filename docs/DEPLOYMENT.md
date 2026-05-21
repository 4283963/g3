# G3 部署指南

## 部署架构

### 单机部署

适用于开发测试环境：

```
┌─────────────────────────────────────────┐
│              宿主机                     │
│  ┌──────────┐  ┌──────────┐  ┌───────┐ │
│  │  Probe   │  │ Analyzer │  │Storage│ │
│  └──────────┘  └──────────┘  └───────┘ │
│       │             │            │      │
│       └─────────────┼────────────┘      │
│                     │                   │
│              ┌────────────┐             │
│              │ Docker     │             │
│              │ Compose    │             │
│              └────────────┘             │
└─────────────────────────────────────────┘
```

### 集群部署

适用于生产环境：

```
                    ┌───────────────┐
                    │  管理节点      │
                    │  API Gateway  │
                    └───────┬───────┘
                            │
          ┌─────────────────┼─────────────────┐
          │                 │                 │
┌─────────▼──────┐ ┌────────▼───────┐ ┌──────▼─────────┐
│  工作节点1     │ │  工作节点2     │ │  工作节点3     │
│  Probe         │ │  Probe         │ │  Probe         │
│  Analyzer      │ │  Analyzer      │ │  Analyzer      │
└─────────┬──────┘ └────────┬───────┘ └──────┬─────────┘
          │                 │                 │
          └─────────────────┼─────────────────┘
                            │
                    ┌───────▼───────┐
                    │   Kafka 集群   │
                    └───────┬───────┘
                            │
                    ┌───────▼───────┐
                    │ Storage 集群  │
                    │ Elasticsearch │
                    └───────────────┘
```

## 系统要求

### 最低配置

| 组件 | CPU | 内存 | 磁盘 |
|------|-----|------|------|
| kernel-ebpf-probe | 2核 | 512MB | 1GB |
| audit-analyzer | 4核 | 2GB | 10GB |
| storage-engine | 4核 | 4GB | 100GB |
| Elasticsearch | 8核 | 16GB | 500GB SSD |
| Kafka | 4核 | 8GB | 200GB SSD |

### 内核要求

- Linux Kernel >= 5.15
- 启用 BPF 支持：
  - CONFIG_BPF=y
  - CONFIG_BPF_SYSCALL=y
  - CONFIG_BPF_JIT=y
  - CONFIG_HAVE_EBPF_JIT=y
  - CONFIG_BPF_EVENTS=y
  - CONFIG_DEBUG_INFO_BTF=y

## 部署步骤

### 1. 环境准备

```bash
# 更新系统
sudo apt update && sudo apt upgrade -y

# 安装依赖
sudo apt install -y \
    build-essential \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-$(uname -r) \
    docker.io \
    docker-compose-plugin

# 验证内核 BPF 支持
sudo bpftool version

# 启动 Docker
sudo systemctl enable --now docker
```

### 2. 克隆项目

```bash
git clone <repository-url>
cd G3
```

### 3. 配置参数

```bash
# 复制配置模板
cp kernel-ebpf-probe/probe.yaml kernel-ebpf-probe/probe.local.yaml
cp audit-analyzer/analyzer.yaml audit-analyzer/analyzer.local.yaml

# 修改配置
vim kernel-ebpf-probe/probe.local.yaml
vim audit-analyzer/analyzer.local.yaml
```

### 4. 启动服务

```bash
# 一键启动
docker-compose up -d

# 查看服务状态
docker-compose ps

# 查看日志
docker-compose logs -f storage-engine
docker-compose logs -f audit-analyzer
```

### 5. 验证部署

```bash
# 健康检查
curl http://localhost:8080/api/v1/health
curl http://localhost:9090/health

# 写入测试数据
curl -X POST http://localhost:8080/api/v1/audit \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "'$(date -u +%Y-%m-%dT%H:%M:%S.000Z)'",
    "eventType": "test",
    "srcIp": "10.0.0.1",
    "dstIp": "10.0.0.2",
    "srcPort": 12345,
    "dstPort": 80,
    "protocol": "tcp"
  }'

# 查询测试数据
curl -X POST http://localhost:8080/api/v1/audit/search \
  -H "Content-Type: application/json" \
  -d '{"eventType": "test", "size": 10}'
```

## Kubernetes 部署（生产环境）

### Prerequisites

- Kubernetes 1.24+
- Helm 3.0+
- 已安装 Elasticsearch Operator
- 已安装 Strimzi Kafka Operator

### 安装步骤

```bash
# 添加 Helm 仓库
helm repo add g3 https://charts.g3.io
helm repo update

# 安装 storage-engine
helm install g3-storage g3/storage-engine \
  --namespace g3-system \
  --create-namespace \
  --set elasticsearch.hosts=elasticsearch-master:9200 \
  --set kafka.brokers=kafka-bootstrap:9092

# 安装 audit-analyzer
helm install g3-analyzer g3/audit-analyzer \
  --namespace g3-system \
  --set storage.url=http://g3-storage:8080

# 安装 kernel-ebpf-probe (DaemonSet)
helm install g3-probe g3/kernel-ebpf-probe \
  --namespace g3-system
```

## 运维指南

### 日志查看

```bash
# 查看所有服务日志
docker-compose logs -f

# 查看特定组件日志
docker-compose logs -f storage-engine
docker-compose logs -f audit-analyzer
```

### 性能调优

```bash
# 增加 Ring Buffer 大小
echo "ring_buffer_size: 67108864" >> kernel-ebpf-probe/probe.yaml

# 增加批量大小
echo "batch_size: 500" >> audit-analyzer/analyzer.yaml

# Elasticsearch 调优
curl -XPUT http://localhost:9200/g3-audit-logs/_settings \
  -H "Content-Type: application/json" \
  -d '{"index.refresh_interval": "30s"}'
```

### 数据清理

```bash
# 清理 30 天前的数据
curl -X DELETE "http://localhost:8080/api/v1/audit/purge?before=$(date -u -d '-30 days' +%Y-%m-%dT%H:%M:%SZ)"
```

### 升级

```bash
# 拉取最新镜像
docker-compose pull

# 滚动升级
docker-compose up -d --no-deps storage-engine
docker-compose up -d --no-deps audit-analyzer
docker-compose up -d --no-deps kernel-ebpf-probe
```

## 常见问题

### Q: eBPF 程序无法加载

**A**: 检查内核版本和 BTF 支持：
```bash
uname -r
ls /sys/kernel/btf/vmlinux
```

### Q: 审计日志丢失

**A**: 检查 Ring Buffer 和 Kafka 配置：
```bash
# 查看 Ring Buffer 统计
bpftool map list

# 检查 Kafka 消费者延迟
kafka-consumer-groups.sh --bootstrap-server localhost:9092 --describe --group storage-engine
```

### Q: Elasticsearch 写入缓慢

**A**: 优化 Elasticsearch 配置：
- 增加 refresh_interval
- 使用 SSD 存储
- 增加分片数
