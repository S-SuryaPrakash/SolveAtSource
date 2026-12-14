package com.example.resolveX.audit;

import static com.example.resolveX.support.IncidentVersions.currentVersion;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.repository.IncidentRepository;
import com.example.resolveX.support.TestAccessTokens;
import com.jayway.jsonpath.JsonPath;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

/** End-to-end checks that refused requests leave a capped trace in the audit log. */
@SpringBootTest(properties = "app.rejected-request-audit.per-source-max=3")
@AutoConfigureMockMvc
@Testcontainers
class RejectedRequestAuditTests {

    private static final int PER_SOURCE_MAX = 3;
    /** Each test uses its own client address, so per-address caps do not interfere across tests. */
    private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger(1);

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    private static final String INCIDENT_JSON = """
            {"title":"Probe test","description":"original","status":"New","priority":"P3 - Medium","category":"AUDIT"}
            """;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Value("${app.jwt.secret}")
    private String jwtSecret;

    @Value("${app.jwt.issuer}")
    private String jwtIssuer;

    private TestAccessTokens tokens;
    private String clientAddress;

    @BeforeEach
    void setUp() {
        tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
        clientAddress = "10.77.0." + NEXT_ADDRESS.getAndIncrement();
    }

    @Test
    void agentEditingAnotherAgentsIncidentIsRecordedWithTheActor() throws Exception {
        long id = createIncident(tokens.bearer(tokens.user(UserRole.AGENT, "probe-owner")));
        User prober = tokens.user(UserRole.AGENT, "prober");

        perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(prober))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden());

        List<Map<String, Object>> rows = rows("ACCESS_DENIED");
        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        assertEquals(prober.getId(), ((Number) row.get("actor_user_id")).longValue());
        assertEquals(prober.getEmail(), row.get("actor_email"));
        assertEquals("REQUEST", row.get("entity_type"));
        assertEquals("PUT", JsonPath.read(row.get("details").toString(), "$.method"));
        assertEquals("/incidents/" + id, JsonPath.read(row.get("details").toString(), "$.path"));
    }

    @Test
    void routeRuleRefusalIsRecorded() throws Exception {
        User viewer = tokens.user(UserRole.VIEWER);

        perform(get("/audit-events").header(HttpHeaders.AUTHORIZATION, tokens.bearer(viewer)))
                .andExpect(status().isForbidden());

        List<Map<String, Object>> rows = rows("ACCESS_DENIED");
        assertEquals(1, rows.size());
        assertEquals(viewer.getId(), ((Number) rows.get(0).get("actor_user_id")).longValue());
    }

    @Test
    void rejectedTokensAreRecordedWithReasonButWithoutTheToken() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        SecretKey ourKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
        String forged = token(agent, Jwts.SIG.HS256.key().build(), jwtIssuer, Instant.now().plusSeconds(600));
        String expired = token(agent, ourKey, jwtIssuer, Instant.now().minusSeconds(60));
        String foreign = token(agent, ourKey, "some-other-environment", Instant.now().plusSeconds(600));

        for (String token : List.of(forged, expired, foreign)) {
            perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                    .andExpect(status().isUnauthorized());
        }

        List<Map<String, Object>> rows = rows("TOKEN_REJECTED");
        assertEquals(List.of("BAD_SIGNATURE", "EXPIRED", "WRONG_ISSUER"),
                rows.stream().map(row -> JsonPath.read(row.get("details").toString(), "$.reason")).toList());
        for (Map<String, Object> row : rows) {
            assertNull(row.get("actor_user_id"));
            String details = row.get("details").toString();
            for (String token : List.of(forged, expired, foreign)) {
                assertFalse(details.contains(token.substring(token.lastIndexOf('.') + 1)));
            }
        }
        // Only the expired token's signature was verified, so only its subject is recorded.
        assertEquals(agent.getId(), ((Number) JsonPath.read(rows.get(1).get("details").toString(),
                "$.subjectUserId")).longValue());
    }

    @Test
    void tokenForDisabledAccountIsRecorded() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        String bearer = tokens.bearer(agent);
        agent.setEnabled(false);
        userRepository.save(agent);

        perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, bearer)).andExpect(status().isUnauthorized());

        List<Map<String, Object>> rows = rows("TOKEN_REJECTED");
        assertEquals(1, rows.size());
        assertEquals("ACCOUNT_UNAVAILABLE", JsonPath.read(rows.get(0).get("details").toString(), "$.reason"));
    }

    @Test
    void requestsWithoutCredentialsAreNotRecorded() throws Exception {
        perform(get("/incidents")).andExpect(status().isUnauthorized());
        perform(get("/audit-events")).andExpect(status().isUnauthorized());

        assertEquals(0, rows("TOKEN_REJECTED").size());
        assertEquals(0, rows("ACCESS_DENIED").size());
    }

    @Test
    void staleTokenIsIgnoredOnPublicRoutesButStillRejectedOnProtectedOnes() throws Exception {
        User agent = tokens.user(UserRole.AGENT, "stale-token");
        SecretKey ourKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
        String expired = "Bearer " + token(agent, ourKey, jwtIssuer, Instant.now().minusSeconds(60));
        String forged = "Bearer " + token(agent, Jwts.SIG.HS256.key().build(), jwtIssuer, Instant.now().plusSeconds(600));

        for (String stale : List.of(expired, forged)) {
            // A client still sending its old token can sign in again and read the API docs.
            perform(post("/auth/login").header(HttpHeaders.AUTHORIZATION, stale)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"email\":\"%s\",\"password\":\"test-password-stale-token\"}".formatted(agent.getEmail())))
                    .andExpect(status().isOk());
            perform(get("/v3/api-docs").header(HttpHeaders.AUTHORIZATION, stale)).andExpect(status().isOk());
        }
        assertEquals(0, rows("TOKEN_REJECTED").size(), "a token ignored on a public route is not a rejection");

        perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, expired)).andExpect(status().isUnauthorized());
        assertEquals(1, rows("TOKEN_REJECTED").size());
    }

    @Test
    void floodOfRejectedTokensIsRefusedButOnlyRecordedUpToTheCap() throws Exception {
        for (int i = 0; i < PER_SOURCE_MAX * 4; i++) {
            perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, "Bearer not-a-token-" + i))
                    .andExpect(status().isUnauthorized());
        }

        assertEquals(PER_SOURCE_MAX, rows("TOKEN_REJECTED").size());
    }

    private ResultActions perform(MockHttpServletRequestBuilder request)
            throws Exception {
        return mockMvc.perform(request.with(servletRequest -> {
            servletRequest.setRemoteAddr(clientAddress);
            return servletRequest;
        }));
    }

    private List<Map<String, Object>> rows(String action) {
        return jdbcTemplate.queryForList("""
                SELECT actor_user_id, actor_email, entity_type, details::text AS details
                FROM audit_events WHERE action = ? AND client_ip = ? ORDER BY id
                """, action, clientAddress);
    }

    private long createIncident(String bearer) throws Exception {
        String body = perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    private static String token(User user, SecretKey key, String issuer, Instant expiresAt) {
        return Jwts.builder()
                .subject(String.valueOf(user.getId()))
                .issuer(issuer)
                .claim(JwtService.EMAIL_CLAIM, user.getEmail())
                .claim(JwtService.ROLE_CLAIM, user.getRole().name())
                .issuedAt(Date.from(expiresAt.minusSeconds(900)))
                .expiration(Date.from(expiresAt))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }
}
