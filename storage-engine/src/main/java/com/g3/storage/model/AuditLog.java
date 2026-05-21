package com.g3.storage.model;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Data;
import org.springframework.data.annotation.Id;
import org.springframework.data.elasticsearch.annotations.DateFormat;
import org.springframework.data.elasticsearch.annotations.Document;
import org.springframework.data.elasticsearch.annotations.Field;
import org.springframework.data.elasticsearch.annotations.FieldType;

import java.time.Instant;
import java.util.Map;

@Data
@Document(indexName = "g3-audit-logs-#{@indexNameProvider.getIndexName()}")
@JsonInclude(JsonInclude.Include.NON_NULL)
public class AuditLog {

    @Id
    private String id;

    @Field(type = FieldType.Date, format = DateFormat.basic_date_time)
    @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", timezone = "UTC")
    private Instant timestamp;

    @Field(type = FieldType.Keyword)
    private String eventType;

    @Field(type = FieldType.Ip)
    private String srcIp;

    @Field(type = FieldType.Ip)
    private String dstIp;

    @Field(type = FieldType.Integer)
    private Integer srcPort;

    @Field(type = FieldType.Integer)
    private Integer dstPort;

    @Field(type = FieldType.Keyword)
    private String serviceName;

    @Field(type = FieldType.Keyword)
    private String protocol;

    @Field(type = FieldType.Object)
    private HTTPRequest http;

    @Field(type = FieldType.Object)
    private TLSPacket tls;

    @Field(type = FieldType.Object)
    private SensitiveOperation sensitive;

    @Field(type = FieldType.Text)
    private String rawPayload;

    @Field(type = FieldType.Object)
    private ProcessInfo processInfo;

    @Data
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class HTTPRequest {
        @Field(type = FieldType.Keyword)
        private String method;

        @Field(type = FieldType.Keyword)
        private String url;

        @Field(type = FieldType.Keyword)
        private String proto;

        @Field(type = FieldType.Object)
        private Map<String, String> headers;

        @Field(type = FieldType.Text)
        private String body;

        @Field(type = FieldType.Long)
        private Long contentLength;
    }

    @Data
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class TLSPacket {
        @Field(type = FieldType.Integer)
        private Integer contentType;

        @Field(type = FieldType.Integer)
        private Integer version;

        @Field(type = FieldType.Integer)
        private Integer length;

        @Field(type = FieldType.Integer)
        private Integer handshakeType;

        @Field(type = FieldType.Keyword)
        private String serverName;

        @Field(type = FieldType.Boolean)
        private Boolean encrypted;

        @Field(type = FieldType.Keyword)
        private String cipherSuite;
    }

    @Data
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class SensitiveOperation {
        @Field(type = FieldType.Date, format = DateFormat.basic_date_time)
        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", timezone = "UTC")
        private Instant timestamp;

        @Field(type = FieldType.Keyword)
        private String operationType;

        @Field(type = FieldType.Keyword)
        private String riskLevel;

        @Field(type = FieldType.Text)
        private String description;

        @Field(type = FieldType.Object)
        private Map<String, Object> sensitiveData;

        @Field(type = FieldType.Keyword)
        private String userAgent;

        @Field(type = FieldType.Keyword)
        private String authToken;
    }

    @Data
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static class ProcessInfo {
        @Field(type = FieldType.Integer)
        private Integer pid;

        @Field(type = FieldType.Integer)
        private Integer uid;

        @Field(type = FieldType.Keyword)
        private String comm;
    }
}
