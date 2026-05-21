package com.g3.storage.service;

import co.elastic.clients.elasticsearch.ElasticsearchClient;
import co.elastic.clients.elasticsearch._types.FieldValue;
import co.elastic.clients.elasticsearch._types.SortOrder;
import co.elastic.clients.elasticsearch._types.aggregations.Aggregation;
import co.elastic.clients.elasticsearch.core.SearchRequest;
import co.elastic.clients.elasticsearch.core.SearchResponse;
import co.elastic.clients.elasticsearch.core.search.Hit;
import com.g3.storage.config.RateLimitConfig;
import com.g3.storage.dto.AggregationRequest;
import com.g3.storage.dto.AuditLogSearchRequest;
import com.g3.storage.dto.PageResponse;
import com.g3.storage.model.AuditLog;
import com.g3.storage.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicLong;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuditLogService {

    private final AuditLogRepository repository;
    private final ElasticsearchClient elasticsearchClient;
    private final RateLimitConfig.CircuitBreaker circuitBreaker;

    @Value("${g3.storage.kafka.topic:g3-audit-logs}")
    private String kafkaTopic;

    @Value("${g3.storage.elasticsearch.batch-size:100}")
    private int elasticsearchBatchSize;

    @Value("${g3.storage.elasticsearch.max-concurrent-writes:20}")
    private int maxConcurrentWrites;

    @Value("${g3.storage.max-batch-size:5000}")
    private int maxBatchSize;

    @Value("${g3.storage.memory-protection.enabled:true}")
    private boolean memoryProtectionEnabled;

    @Value("${g3.storage.memory-protection.max-heap-percent:80}")
    private int maxHeapPercent;

    private final Semaphore writeSemaphore = new Semaphore(20);
    private final AtomicLong totalWritten = new AtomicLong(0);
    private final AtomicLong totalFailed = new AtomicLong(0);

    @Async
    @KafkaListener(
        topics = "${g3.storage.kafka.topic:g3-audit-logs}",
        groupId = "storage-engine",
        concurrency = "${g3.storage.kafka.concurrency:10}"
    )
    public void consumeFromKafka(AuditLog auditLog) {
        try {
            if (auditLog.getTimestamp() == null) {
                auditLog.setTimestamp(Instant.now());
            }
            save(auditLog);
            log.debug("Saved audit log from Kafka: {}", auditLog.getId());
        } catch (Exception e) {
            log.error("Failed to save audit log from Kafka", e);
        }
    }

    public AuditLog save(AuditLog auditLog) {
        checkMemoryProtection();
        if (auditLog.getTimestamp() == null) {
            auditLog.setTimestamp(Instant.now());
        }
        AuditLog saved = repository.save(auditLog);
        totalWritten.incrementAndGet();
        circuitBreaker.recordSuccess();
        return saved;
    }

    public List<AuditLog> saveAll(List<AuditLog> auditLogs) {
        if (auditLogs == null || auditLogs.isEmpty()) {
            return new ArrayList<>();
        }

        checkMemoryProtection();

        if (auditLogs.size() > maxBatchSize) {
            log.warn("Batch size {} exceeds max {}, truncating", auditLogs.size(), maxBatchSize);
            auditLogs = auditLogs.subList(0, maxBatchSize);
        }

        auditLogs.forEach(log -> {
            if (log.getTimestamp() == null) {
                log.setTimestamp(Instant.now());
            }
        });

        List<AuditLog> allSaved = new ArrayList<>();

        for (int i = 0; i < auditLogs.size(); i += elasticsearchBatchSize) {
            int end = Math.min(i + elasticsearchBatchSize, auditLogs.size());
            List<AuditLog> batch = auditLogs.subList(i, end);

            try {
                writeSemaphore.acquire();
                try {
                    List<AuditLog> saved = repository.saveAll(batch);
                    allSaved.addAll(saved);
                    totalWritten.addAndGet(batch.size());
                    circuitBreaker.recordSuccess();
                    log.debug("Saved batch of {} audit logs", batch.size());
                } finally {
                    writeSemaphore.release();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                totalFailed.addAndGet(batch.size());
                circuitBreaker.recordFailure();
                throw new RuntimeException("Interrupted while waiting for write semaphore", e);
            } catch (Exception e) {
                totalFailed.addAndGet(batch.size());
                circuitBreaker.recordFailure();
                log.error("Failed to save batch of {} audit logs", batch.size(), e);
                throw e;
            }
        }

        return allSaved;
    }

    private void checkMemoryProtection() {
        if (!memoryProtectionEnabled) {
            return;
        }

        Runtime runtime = Runtime.getRuntime();
        long usedMemory = runtime.totalMemory() - runtime.freeMemory();
        long maxMemory = runtime.maxMemory();
        double usedPercent = (double) usedMemory / maxMemory * 100;

        if (usedPercent > maxHeapPercent) {
            log.warn("Memory usage {}% exceeds threshold {}%, triggering GC",
                String.format("%.1f", usedPercent), maxHeapPercent);
            System.gc();

            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            usedMemory = runtime.totalMemory() - runtime.freeMemory();
            usedPercent = (double) usedMemory / maxMemory * 100;

            if (usedPercent > maxHeapPercent) {
                String error = String.format(
                    "Memory protection: heap usage %.1f%% still above threshold after GC", usedPercent);
                log.error(error);
                throw new RuntimeException(error);
            }
        }
    }

    public AuditLog findById(String id) {
        return repository.findById(id).orElse(null);
    }

    public PageResponse<AuditLog> search(AuditLogSearchRequest request) {
        var boolQuery = co.elastic.clients.elasticsearch._types.query_dsl.QueryBuilders.bool();

        if (request.getStartTime() != null && request.getEndTime() != null) {
            boolQuery.must(q -> q.range(r -> r
                .field("timestamp")
                .gte(FieldValue.of(request.getStartTime().toString()))
                .lte(FieldValue.of(request.getEndTime().toString()))
            ));
        }

        if (request.getSrcIp() != null) {
            boolQuery.must(q -> q.term(t -> t.field("srcIp").value(request.getSrcIp())));
        }

        if (request.getDstIp() != null) {
            boolQuery.must(q -> q.term(t -> t.field("dstIp").value(request.getDstIp())));
        }

        if (request.getProtocol() != null) {
            boolQuery.must(q -> q.term(t -> t.field("protocol").value(request.getProtocol())));
        }

        if (request.getEventType() != null) {
            boolQuery.must(q -> q.term(t -> t.field("eventType").value(request.getEventType())));
        }

        if (request.getRiskLevel() != null) {
            boolQuery.must(q -> q.term(t -> t.field("sensitive.riskLevel").value(request.getRiskLevel())));
        }

        if (request.getOperationType() != null) {
            boolQuery.must(q -> q.term(t -> t.field("sensitive.operationType").value(request.getOperationType())));
        }

        if (request.getSearchQuery() != null && !request.getSearchQuery().isEmpty()) {
            boolQuery.must(q -> q.multiMatch(m -> m
                .fields("rawPayload", "http.body", "sensitive.description")
                .query(request.getSearchQuery())
            ));
        }

        try {
            SortOrder sortOrder = "asc".equalsIgnoreCase(request.getSortDirection()) ? SortOrder.Asc : SortOrder.Desc;

            SearchRequest searchRequest = SearchRequest.of(s -> s
                .query(q -> q.bool(boolQuery.build()))
                .from(request.getPage() * request.getSize())
                .size(request.getSize())
                .sort(so -> so.field(f -> f.field(request.getSortBy()).order(sortOrder)))
            );

            SearchResponse<AuditLog> response = elasticsearchClient.search(searchRequest, AuditLog.class);

            List<AuditLog> content = new ArrayList<>();
            for (Hit<AuditLog> hit : response.hits().hits()) {
                if (hit.source() != null) {
                    content.add(hit.source());
                }
            }

            long total = response.hits().total() != null ? response.hits().total().value() : 0;
            int totalPages = (int) Math.ceil((double) total / request.getSize());

            return new PageResponse<>(
                content,
                request.getPage(),
                request.getSize(),
                total,
                totalPages,
                request.getPage() < totalPages - 1
            );

        } catch (IOException e) {
            log.error("Failed to search audit logs", e);
            throw new RuntimeException("Search failed", e);
        }
    }

    public Map<String, Object> aggregate(AggregationRequest request) {
        Map<String, Object> result = new HashMap<>();

        try {
            var boolQuery = co.elastic.clients.elasticsearch._types.query_dsl.QueryBuilders.bool();

            if (request.getStartTime() != null && request.getEndTime() != null) {
                boolQuery.must(q -> q.range(r -> r
                    .field("timestamp")
                    .gte(FieldValue.of(request.getStartTime().toString()))
                    .lte(FieldValue.of(request.getEndTime().toString()))
                ));
            }

            if (request.getFilters() != null) {
                request.getFilters().forEach((key, value) -> {
                    boolQuery.must(q -> q.term(t -> t.field(key).value(value)));
                });
            }

            Map<String, Aggregation> aggregations = new HashMap<>();

            if ("timestamp".equals(request.getField())) {
                long intervalMs = parseInterval(request.getInterval());
                aggregations.put("time_histogram", Aggregation.of(a -> a
                    .histogram(h -> h
                        .field("timestamp")
                        .interval((double) intervalMs)
                        .format("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
                    )
                ));
            } else {
                aggregations.put("terms", Aggregation.of(a -> a
                    .terms(t -> t
                        .field(request.getField() + ".keyword")
                        .size(100)
                    )
                ));
            }

            SearchRequest searchRequest = SearchRequest.of(s -> s
                .query(q -> q.bool(boolQuery.build()))
                .size(0)
                .aggregations(aggregations)
            );

            SearchResponse<AuditLog> response = elasticsearchClient.search(searchRequest, AuditLog.class);

            if (response.aggregations().containsKey("time_histogram")) {
                List<Map<String, Object>> buckets = new ArrayList<>();
                response.aggregations().get("time_histogram").histogram().buckets().array().forEach(b -> {
                    Map<String, Object> bucket = new HashMap<>();
                    bucket.put("key", b.key());
                    bucket.put("count", b.docCount());
                    buckets.add(bucket);
                });
                result.put("buckets", buckets);
            } else if (response.aggregations().containsKey("terms")) {
                List<Map<String, Object>> buckets = new ArrayList<>();
                response.aggregations().get("terms").sterms().buckets().array().forEach(b -> {
                    Map<String, Object> bucket = new HashMap<>();
                    bucket.put("key", b.key());
                    bucket.put("count", b.docCount());
                    buckets.add(bucket);
                });
                result.put("buckets", buckets);
            }

        } catch (IOException e) {
            log.error("Failed to aggregate audit logs", e);
            throw new RuntimeException("Aggregation failed", e);
        }

        return result;
    }

    private long parseInterval(String interval) {
        if (interval == null) {
            return ChronoUnit.MINUTES.getDuration().toMillis();
        }
        return switch (interval.toLowerCase()) {
            case "minute" -> ChronoUnit.MINUTES.getDuration().toMillis();
            case "hour" -> ChronoUnit.HOURS.getDuration().toMillis();
            case "day" -> ChronoUnit.DAYS.getDuration().toMillis();
            default -> ChronoUnit.MINUTES.getDuration().toMillis();
        };
    }

    public void deleteByTimestampBefore(Instant before) {
        List<AuditLog> logs = repository.findByTimestampBetween(Instant.EPOCH, before);
        repository.deleteAll(logs);
        log.info("Deleted {} audit logs before {}", logs.size(), before);
    }

    public Map<String, Object> getStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalWritten", totalWritten.get());
        stats.put("totalFailed", totalFailed.get());
        stats.put("concurrentWrites", maxConcurrentWrites - writeSemaphore.availablePermits());
        stats.put("circuitBreakerState", circuitBreaker.getState().name());

        Runtime runtime = Runtime.getRuntime();
        long usedMemory = runtime.totalMemory() - runtime.freeMemory();
        long maxMemory = runtime.maxMemory();
        stats.put("heapUsedMB", usedMemory / 1024 / 1024);
        stats.put("heapMaxMB", maxMemory / 1024 / 1024);
        stats.put("heapUsedPercent", String.format("%.1f%%", (double) usedMemory / maxMemory * 100));

        return stats;
    }
}
