package com.g3.storage.config;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Bucket4j;
import io.github.bucket4j.Refill;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

@Slf4j
@Configuration
public class RateLimitConfig {

    @Value("${g3.storage.ratelimit.requests-per-second:1000}")
    private int requestsPerSecond;

    @Value("${g3.storage.ratelimit.burst-size:5000}")
    private int burstSize;

    @Value("${g3.storage.ratelimit.max-concurrent-requests:50}")
    private int maxConcurrentRequests;

    @Bean
    public Bucket rateLimitBucket() {
        Bandwidth limit = Bandwidth.classic(burstSize, Refill.greedy(requestsPerSecond, Duration.ofSeconds(1));
        return Bucket4j.builder().addLimit(limit).build();
    }

    @Bean
    public ConcurrentHashMap<String, AtomicLong> requestCounters() {
        return new ConcurrentHashMap<>();
    }

    @Bean
    public AtomicInteger concurrentRequests() {
        return new AtomicInteger(0);
    }

    @Bean
    public CircuitBreaker circuitBreaker() {
        return new CircuitBreaker(
            maxConcurrentRequests,
            Duration.ofSeconds(30),
            5,
            Duration.ofSeconds(10)
        );
    }

    public static class CircuitBreaker {
        private final int maxConcurrent;
        private final Duration openDuration;
        private final int failureThreshold;
        private final Duration halfOpenDuration;

        private volatile State state = State.CLOSED;
        private final AtomicInteger failureCount = new AtomicInteger(0);
        private volatile long openedAt = 0;

        public CircuitBreaker(int maxConcurrent, Duration openDuration, int failureThreshold, Duration halfOpenDuration) {
            this.maxConcurrent = maxConcurrent;
            this.openDuration = openDuration;
            this.failureThreshold = failureThreshold;
            this.halfOpenDuration = halfOpenDuration;
        }

        public enum State {
            CLOSED, OPEN, HALF_OPEN
        }

        public synchronized boolean allowRequest() {
            if (state == State.OPEN) {
                if (System.currentTimeMillis() - openedAt > openDuration.toMillis()) {
                    state = State.HALF_OPEN;
                    log.info("Circuit breaker transitioning to HALF_OPEN");
                } else {
                    return false;
                }
            }
            return true;
        }

        public synchronized void recordSuccess() {
            if (state == State.HALF_OPEN) {
                failureCount.set(0);
                state = State.CLOSED;
                log.info("Circuit breaker closed");
            }
        }

        public synchronized void recordFailure() {
            int count = failureCount.incrementAndGet();
            if (count >= failureThreshold) {
                state = State.OPEN;
                openedAt = System.currentTimeMillis();
                log.warn("Circuit breaker opened after {} failures", failureThreshold);
            }
        }

        public State getState() {
            return state;
        }
    }
}
