package com.g3.storage.repository;

import com.g3.storage.model.AuditLog;
import org.springframework.data.elasticsearch.repository.ElasticsearchRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface AuditLogRepository extends ElasticsearchRepository<AuditLog, String> {
    List<AuditLog> findByTimestampBetween(Instant startTime, Instant endTime);
    List<AuditLog> findBySrcIpAndTimestampBetween(String srcIp, Instant startTime, Instant endTime);
    List<AuditLog> findByDstIpAndTimestampBetween(String dstIp, Instant startTime, Instant endTime);
    List<AuditLog> findByEventType(String eventType);
    List<AuditLog> findBySensitiveRiskLevel(String riskLevel);
}
