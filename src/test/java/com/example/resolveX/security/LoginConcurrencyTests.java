package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.support.TestAccessTokens;

/**
 * Login must never hold a database connection while waiting for another one (for example, to write
 * its audit event), or a burst of concurrent logins exhausts the pool and stalls the whole API.
 * A tiny pool makes that failure quick and deterministic.
 */
@SpringBootTest(properties = {
        "spring.datasource.hikari.maximum-pool-size=2",
        "spring.datasource.hikari.connection-timeout=2000"
})
@AutoConfigureMockMvc
@Testcontainers
class LoginConcurrencyTests {

    private static final int FAILED_LOGINS = 8;
    private static final int VALID_LOGINS = 4;

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    /**
     * A burst of password-guessing attempts mixed with genuine sign-ins, more than the pool size.
     * Every request must get its normal answer: 401 for wrong credentials and 200 for valid ones.
     * Pool exhaustion would instead surface as 500 after the connection timeout.
     */
    @Test
    void burstOfLoginsLargerThanThePoolGetsNormalAnswers() throws Exception {
        User agent = new TestAccessTokens(userRepository, passwordEncoder, jwtService).user(UserRole.AGENT);
        String validBody = "{\"email\":\"%s\",\"password\":\"test-password-agent\"}".formatted(agent.getEmail());

        ExecutorService executor = Executors.newFixedThreadPool(FAILED_LOGINS + VALID_LOGINS);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Integer>> failed = new ArrayList<>();
            List<Future<Integer>> valid = new ArrayList<>();
            for (int i = 0; i < FAILED_LOGINS; i++) {
                failed.add(login(executor, start,
                        "{\"email\":\"burst-%d@example.com\",\"password\":\"wrong-password\"}".formatted(i)));
            }
            for (int i = 0; i < VALID_LOGINS; i++) {
                valid.add(login(executor, start, validBody));
            }
            start.countDown();

            for (Future<Integer> result : failed) {
                assertEquals(401, result.get(30, TimeUnit.SECONDS), "wrong credentials must be rejected normally");
            }
            for (Future<Integer> result : valid) {
                assertEquals(200, result.get(30, TimeUnit.SECONDS), "genuine users must still sign in during the burst");
            }
        } finally {
            executor.shutdownNow();
        }
    }

    private Future<Integer> login(ExecutorService executor, CountDownLatch start, String body) {
        return executor.submit(() -> {
            start.await();
            return mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(body))
                    .andReturn().getResponse().getStatus();
        });
    }
}
