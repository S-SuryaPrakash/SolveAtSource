package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.support.TestAccessTokens;

/** End-to-end sign-in throttling, with small limits so tests stay fast. */
@SpringBootTest(properties = {
        "app.login-rate-limit.ip-max-attempts=6",
        "app.login-rate-limit.account-max-failures=3"
})
@AutoConfigureMockMvc
@Testcontainers
class LoginRateLimitTests {

    private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger(1);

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

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void accountIsThrottledAfterRepeatedFailuresFromAnyAddressEvenWithTheRightPassword() throws Exception {
        Account user = account("throttled");

        // Failures spread over three addresses still count against the one account.
        for (int i = 0; i < 3; i++) {
            login(user.email(), "wrong-password", newAddress()).andExpect(status().isUnauthorized());
        }

        login(user.email(), user.password(), newAddress())
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, Matchers.matchesPattern("\\d+")))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath("$.detail").value("Too many sign-in attempts. Try again later."));
    }

    @Test
    void retryAfterReflectsTheAccountWindow() throws Exception {
        String email = unknownEmail();
        String address = newAddress();
        for (int i = 0; i < 3; i++) {
            login(email, "wrong-password", address).andExpect(status().isUnauthorized());
        }

        String retryAfter = login(email, "wrong-password", address)
                .andExpect(status().isTooManyRequests())
                .andReturn().getResponse().getHeader(HttpHeaders.RETRY_AFTER);

        long seconds = Long.parseLong(retryAfter);
        if (seconds < 1 || seconds > 15 * 60) {
            throw new AssertionError("Retry-After should be within the 15-minute account window: " + seconds);
        }
    }

    @Test
    void unknownEmailsAreThrottledExactlyLikeRealAccounts() throws Exception {
        String email = unknownEmail();
        for (int i = 0; i < 3; i++) {
            login(email, "wrong-password", newAddress()).andExpect(status().isUnauthorized());
        }

        // Same response as for a real account, so throttling cannot be used to discover accounts.
        login(email, "wrong-password", newAddress()).andExpect(status().isTooManyRequests());
    }

    @Test
    void successfulSignInClearsEarlierFailures() throws Exception {
        Account user = account("recovers");
        String address = newAddress();
        login(user.email(), "wrong-password", address).andExpect(status().isUnauthorized());
        login(user.email(), "wrong-password", address).andExpect(status().isUnauthorized());
        login(user.email(), user.password(), address).andExpect(status().isOk());

        login(user.email(), "wrong-password", address).andExpect(status().isUnauthorized());
        login(user.email(), "wrong-password", address).andExpect(status().isUnauthorized());
        login(user.email(), user.password(), address).andExpect(status().isOk());
    }

    @Test
    void clientAddressIsThrottledAcrossAccountsWithoutAffectingOtherAddresses() throws Exception {
        String address = newAddress();
        for (int i = 0; i < 6; i++) {
            login(unknownEmail(), "wrong-password", address).andExpect(status().isUnauthorized());
        }

        login(unknownEmail(), "wrong-password", address).andExpect(status().isTooManyRequests());
        // A genuine user elsewhere is unaffected.
        Account user = account("elsewhere");
        login(user.email(), user.password(), newAddress()).andExpect(status().isOk());
    }

    @Test
    void throttledFloodWritesOneAuditEventInsteadOfOnePerRequest() throws Exception {
        String email = unknownEmail();
        for (int i = 0; i < 3; i++) {
            login(email, "wrong-password", newAddress()).andExpect(status().isUnauthorized());
        }
        for (int i = 0; i < 5; i++) {
            login(email, "wrong-password", newAddress()).andExpect(status().isTooManyRequests());
        }

        assertEquals(3, auditCount("LOGIN_FAILED", email));
        assertEquals(1, auditCount("LOGIN_THROTTLED", email));
        assertEquals("ACCOUNT", jdbcTemplate.queryForObject(
                "SELECT details ->> 'limit' FROM audit_events WHERE action = 'LOGIN_THROTTLED' AND details ->> 'attemptedEmail' = ?",
                String.class, email));
    }

    private ResultActions login(String email, String password, String clientAddress) throws Exception {
        return mockMvc.perform(post("/auth/login")
                .with(request -> {
                    request.setRemoteAddr(clientAddress);
                    return request;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, password)));
    }

    private record Account(String email, String password) {
    }

    /** A fresh AGENT account; TestAccessTokens sets its password to "test-password-" plus its name. */
    private Account account(String name) {
        String uniqueName = name + "-" + UUID.randomUUID();
        User user = new TestAccessTokens(userRepository, passwordEncoder, jwtService).user(UserRole.AGENT, uniqueName);
        return new Account(user.getEmail(), "test-password-" + uniqueName);
    }

    private int auditCount(String action, String email) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM audit_events WHERE action = ? AND details ->> 'attemptedEmail' = ?",
                Integer.class, action, email);
        return count == null ? 0 : count;
    }

    private static String unknownEmail() {
        return "nobody-" + UUID.randomUUID() + "@example.com";
    }

    private static String newAddress() {
        int n = NEXT_ADDRESS.getAndIncrement();
        return "10.0." + (n / 250) + "." + (n % 250 + 1);
    }
}
