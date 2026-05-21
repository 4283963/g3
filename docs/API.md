# API 参考文档

## 基础信息

- Base URL: `http://<host>:8080/api/v1`
- Content-Type: `application/json`

## 认证

当前版本默认开放所有 API，生产环境建议配置：
- API Key 认证
- OAuth2.0
- IP 白名单

## 审计日志 API

### 1. 写入单条审计日志

**POST /api/v1/audit**

请求体：
```json
{
  "id": "uuid-string",
  "timestamp": "2024-01-01T00:00:00.000Z",
  "eventType": "http_request",
  "srcIp": "10.0.0.1",
  "dstIp": "10.0.0.2",
  "srcPort": 54321,
  "dstPort": 8080,
  "serviceName": "user-service",
  "protocol": "tcp",
  "http": {
    "method": "POST",
    "url": "/api/v1/users",
    "proto": "HTTP/1.1",
    "headers": {
      "User-Agent": "curl/7.0",
      "Authorization": "Bearer ***"
    },
    "body": "{\"name\":\"test\"}",
    "contentLength": 15
  },
  "processInfo": {
    "pid": 1234,
    "uid": 1000,
    "comm": "nginx"
  }
}
```

响应：`200 OK`
```json
{
  "id": "uuid-string",
  "timestamp": "2024-01-01T00:00:00.000Z",
  ...
}
```

---

### 2. 批量写入审计日志

**POST /api/v1/audit/batch**

请求体：
```json
[
  { ... 审计日志对象1 ... },
  { ... 审计日志对象2 ... }
]
```

响应：`200 OK`
```json
[
  { ... 保存后的对象1 ... },
  { ... 保存后的对象2 ... }
]
```

---

### 3. 根据 ID 查询

**GET /api/v1/audit/{id}**

路径参数：
- `id` (string, required): 审计日志 ID

响应：`200 OK`
```json
{
  "id": "uuid-string",
  "timestamp": "2024-01-01T00:00:00.000Z",
  ...
}
```

---

### 4. 搜索审计日志

**POST /api/v1/audit/search**

请求体：
```json
{
  "startTime": "2024-01-01T00:00:00.000Z",
  "endTime": "2024-01-02T00:00:00.000Z",
  "srcIp": "10.0.0.1",
  "dstIp": "10.0.0.2",
  "protocol": "tcp",
  "eventType": "http_request",
  "riskLevel": "high",
  "operationType": "privileged_operation",
  "searchQuery": "password",
  "page": 0,
  "size": 20,
  "sortBy": "timestamp",
  "sortDirection": "desc"
}
```

请求字段说明：

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| startTime | string | 否 | 开始时间 (ISO 8601) |
| endTime | string | 否 | 结束时间 (ISO 8601) |
| srcIp | string | 否 | 源 IP 地址 |
| dstIp | string | 否 | 目的 IP 地址 |
| protocol | string | 否 | 协议类型 (tcp/udp) |
| eventType | string | 否 | 事件类型 |
| riskLevel | string | 否 | 风险等级 (low/medium/high/critical) |
| operationType | string | 否 | 操作类型 |
| searchQuery | string | 否 | 全文搜索关键词 |
| page | int | 否 | 页码，默认 0 |
| size | int | 否 | 每页大小，默认 20 |
| sortBy | string | 否 | 排序字段，默认 timestamp |
| sortDirection | string | 否 | 排序方向 (asc/desc)，默认 desc |

响应：`200 OK`
```json
{
  "content": [
    { ... 审计日志对象 ... }
  ],
  "page": 0,
  "size": 20,
  "totalElements": 100,
  "totalPages": 5,
  "hasNext": true
}
```

---

### 5. 聚合统计

**POST /api/v1/audit/aggregate**

请求体：
```json
{
  "startTime": "2024-01-01T00:00:00.000Z",
  "endTime": "2024-01-02T00:00:00.000Z",
  "field": "eventType",
  "interval": "hour",
  "filters": {
    "riskLevel": "high"
  }
}
```

请求字段说明：

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| startTime | string | 是 | 开始时间 |
| endTime | string | 是 | 结束时间 |
| field | string | 是 | 聚合字段 |
| interval | string | 否 | 时间间隔 (minute/hour/day)，仅对 timestamp 字段有效 |
| filters | object | 否 | 过滤条件 |

响应：`200 OK`
```json
{
  "buckets": [
    {
      "key": "http_request",
      "count": 1500
    },
    {
      "key": "sensitive_operation",
      "count": 50
    }
  ]
}
```

---

### 6. 获取统计概览

**GET /api/v1/audit/stats**

查询参数：
- `startTime` (string, 可选): 开始时间，默认 24 小时前
- `endTime` (string, 可选): 结束时间，默认当前时间

响应：`200 OK`
```json
{
  "buckets": [
    { "key": "http_request", "count": 10000 },
    { "key": "sensitive_operation", "count": 150 },
    { "key": "tls", "count": 5000 }
  ]
}
```

---

### 7. 数据清理

**DELETE /api/v1/audit/purge**

查询参数：
- `before` (string, required): 删除此时间之前的所有数据

响应：`200 OK`
```json
{
  "message": "Purge initiated",
  "before": "2024-01-01T00:00:00.000Z"
}
```

---

## 健康检查 API

### 健康检查

**GET /api/v1/health**

响应：`200 OK`
```json
{
  "status": "ok",
  "service": "g3-storage-engine"
}
```

---

## 数据模型

### AuditLog 对象

| 字段 | 类型 | 说明 |
|------|------|------|
| id | string | 唯一标识 |
| timestamp | string | 时间戳 (ISO 8601) |
| eventType | string | 事件类型 |
| srcIp | string | 源 IP |
| dstIp | string | 目的 IP |
| srcPort | int | 源端口 |
| dstPort | int | 目的端口 |
| serviceName | string | 服务名称 |
| protocol | string | 协议 |
| http | object | HTTP 详情 |
| tls | object | TLS 详情 |
| sensitive | object | 敏感操作详情 |
| rawPayload | string | 原始载荷 |
| processInfo | object | 进程信息 |

### HTTPRequest 对象

| 字段 | 类型 | 说明 |
|------|------|------|
| method | string | HTTP 方法 |
| url | string | 请求 URL |
| proto | string | 协议版本 |
| headers | object | 请求头 |
| body | string | 请求体 |
| contentLength | long | 内容长度 |

### SensitiveOperation 对象

| 字段 | 类型 | 说明 |
|------|------|------|
| timestamp | string | 时间戳 |
| operationType | string | 操作类型 |
| riskLevel | string | 风险等级 |
| description | string | 描述 |
| sensitiveData | object | 检测到的敏感数据 |
| userAgent | string | 用户代理 |
| authToken | string | 认证 Token (脱敏) |

---

## 错误响应

所有 API 错误响应格式：

```json
{
  "timestamp": "2024-01-01T00:00:00.000Z",
  "status": 400,
  "error": "Bad Request",
  "message": "Invalid parameter: startTime",
  "path": "/api/v1/audit/search"
}
```

常见 HTTP 状态码：

| 状态码 | 说明 |
|--------|------|
| 200 | 成功 |
| 201 | 创建成功 |
| 400 | 请求参数错误 |
| 404 | 资源不存在 |
| 500 | 服务器内部错误 |
