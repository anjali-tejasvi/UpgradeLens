package dev.upgradelens.config;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * Configures {@link RestClient} instances and the bounded executor used by {@code OsvClient}.
 */
@Configuration
@EnableConfigurationProperties(OsvProperties.class)
public class OsvConfig {

    @Bean
    public RestClient osvQueryBatchRestClient(OsvProperties properties) {
        return buildClient(properties.baseUrl(), properties.connectTimeout(), properties.queryBatchTimeout());
    }

    @Bean
    public RestClient osvVulnDetailRestClient(OsvProperties properties) {
        return buildClient(properties.baseUrl(), properties.connectTimeout(), properties.vulnDetailTimeout());
    }

    @Bean(destroyMethod = "shutdown")
    public ExecutorService osvExecutorService(OsvProperties properties) {
        AtomicInteger threadIndex = new AtomicInteger(1);
        return Executors.newFixedThreadPool(properties.maxConcurrency(), runnable -> {
            Thread thread = new Thread(runnable, "osv-detail-" + threadIndex.getAndIncrement());
            thread.setDaemon(true);
            return thread;
        });
    }

    private static RestClient buildClient(String baseUrl, Duration connectTimeout, Duration readTimeout) {
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(readTimeout);

        return RestClient.builder()
                .baseUrl(baseUrl)
                .requestFactory(requestFactory)
                .build();
    }
}
