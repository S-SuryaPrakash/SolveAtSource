package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * The production setting: forwarded headers are honoured only from the proxy. A client that reaches the
 * application directly (here, from loopback, which is not the configured proxy) cannot choose the address
 * recorded in the audit log or used for sign-in throttling.
 *
 * <p>Runs a real Tomcat server: forwarded-header handling happens in Tomcat, which MockMvc bypasses.</p>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=native",
        "server.tomcat.remoteip.internal-proxies=10\\.99\\.99\\.99"
})
@Testcontainers
class UntrustedForwardedHeaderTests {

    private static final String FORWARDED = "203.0.113.7";

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void spoofedForwardedForFromAnUntrustedPeerIsIgnored() throws Exception {
        String email = "forwarded-" + UUID.randomUUID() + "@example.com";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-For", FORWARDED)
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"email\":\"" + email + "\",\"password\":\"wrong-password\"}"))
                .build();

        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());
        String recorded = jdbcTemplate.queryForObject(
                "SELECT client_ip FROM audit_events WHERE action = 'LOGIN_FAILED' AND details ->> 'attemptedEmail' = ?",
                String.class, email);
        assertNotEquals(FORWARDED, recorded, "a spoofed header must not become the client address");
        assertTrue(recorded.equals("127.0.0.1") || recorded.contains(":"), "expected the loopback peer, got " + recorded);
    }
}
