package com.g3.storage.dto;

import lombok.Data;
import java.time.Instant;
import java.util.Map;

@Data
public class AggregationRequest {
    private Instant startTime;
    private Instant endTime;
    private String field;
    private String interval;
    private Map<String, String> filters;
}
