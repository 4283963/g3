package com.g3.storage.controller;

import com.g3.storage.dto.AggregationRequest;
import com.g3.storage.dto.AuditLogSearchRequest;
import com.g3.storage.dto.PageResponse;
import com.g3.storage.model.AuditLog;
import com.g3.storage.service.AuditLogService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Slf4j
@RestController
@RequestMapping("/api/v1/audit")
@RequiredArgsConstructor
public class AuditLogController {

    private final AuditLogService service;

    @PostMapping
    public ResponseEntity<AuditLog> create(@RequestBody AuditLog auditLog) {
        log.info("Creating audit log: {}", auditLog.getId());
        AuditLog saved = service.save(auditLog);
        return ResponseEntity.ok(saved);
    }

    @PostMapping("/batch")
    public ResponseEntity<List<AuditLog>> createBatch(@RequestBody List<AuditLog> auditLogs) {
        log.info("Creating batch of {} audit logs", auditLogs.size());
        List<AuditLog> saved = service.saveAll(auditLogs);
        return ResponseEntity.ok(saved);
    }

    @GetMapping("/{id}")
    public ResponseEntity<AuditLog> getById(@PathVariable String id) {
        AuditLog log = service.findById(id);
        if (log == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(log);
    }

    @PostMapping("/search")
    public ResponseEntity<PageResponse<AuditLog>> search(@RequestBody @Valid AuditLogSearchRequest request) {
        log.debug("Searching audit logs with request: {}", request);
        PageResponse<AuditLog> result = service.search(request);
        return ResponseEntity.ok(result);
    }

    @PostMapping("/aggregate")
    public ResponseEntity<Map<String, Object>> aggregate(@RequestBody AggregationRequest request) {
        log.debug("Aggregating audit logs with request: {}", request);
        Map<String, Object> result = service.aggregate(request);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant endTime) {

        if (startTime == null) {
            startTime = Instant.now().minus(24, java.time.temporal.ChronoUnit.HOURS);
        }
        if (endTime == null) {
            endTime = Instant.now();
        }

        AggregationRequest request = new AggregationRequest();
        request.setStartTime(startTime);
        request.setEndTime(endTime);
        request.setField("eventType");

        Map<String, Object> result = service.aggregate(request);
        return ResponseEntity.ok(result);
    }

    @DeleteMapping("/purge")
    public ResponseEntity<Map<String, String>> purge(
            @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant before) {
        log.info("Purging audit logs before: {}", before);
        service.deleteByTimestampBefore(before);
        return ResponseEntity.ok(Map.of("message", "Purge initiated", "before", before.toString()));
    }
}
