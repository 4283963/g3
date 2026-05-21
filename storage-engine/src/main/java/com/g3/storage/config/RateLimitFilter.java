package com.g3.storage.config;

import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

@Slf4j
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
@RequiredArgsConstructor
public class RateLimitFilter implements Filter {

    private final Bucket rateLimitBucket;
    private final AtomicInteger concurrentRequests;
    private final RateLimitConfig.CircuitBreaker circuitBreaker;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        if (!circuitBreaker.allowRequest()) {
            httpResponse.setStatus(503);
            httpResponse.setContentType("application/json");
            httpResponse.getWriter().write("{\"error\":\"Service unavailable\",\"message\":\"Circuit breaker open\"}");
            return;
        }

        int concurrent = concurrentRequests.incrementAndGet();
        try {
            ConsumptionProbe probe = rateLimitBucket.tryConsumeAndReturnRemaining(1);
            if (!probe.isConsumed()) {
                long waitSeconds = probe.getNanosToWaitForRefill() / 1_000_000_000;
                httpResponse.setStatus(429);
                httpResponse.setHeader("X-RateLimit-Retry-After", String.valueOf(waitSeconds));
                httpResponse.setContentType("application/json");
                httpResponse.getWriter().write(String.format(
                    "{\"error\":\"Too many requests\",\"message\":\"Rate limit exceeded, retry after %d seconds\",\"concurrent\":%d}",
                    waitSeconds, concurrent
                ));
                log.warn("Rate limit exceeded, concurrent requests: {}", concurrent);
                return;
            }

            httpResponse.setHeader("X-RateLimit-Remaining", String.valueOf(probe.getRemainingTokens()));

            chain.doFilter(request, response);

        } finally {
            concurrentRequests.decrementAndGet();
        }
    }
}
