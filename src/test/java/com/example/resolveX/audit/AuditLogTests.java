package com.example.resolveX.audit;

import static com.example.resolveX.support.IncidentVersions.currentVersion;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.dao.DataAccessException;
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
import com.example.resolveX.security.JwtService;
import com.example.resolveX.repository.IncidentRepository;
import com.example.resolveX.support.TestAccessTokens;

import com.jayway.jsonpath.JsonPath;

/** End-to-end checks that changes and sign-in attempts are recorded in the audit log. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class AuditLogTests {

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    private static final String INCIDENT_JSON = """
            {"title":"Audit test","description":"original","status":"New","priority":"P3 - Medium","category":"AUDIT"}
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

    private TestAccessTokens tokens;
    private String admin;

    @BeforeEach
    void setUp() {
        tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
        admin = tokens.bearer(UserRole.ADMIN);
    }

    // --- Incidents ---

    @Test
    void incidentCreationRecordsActorAndInitialState() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        long id = createIncident(tokens.bearer(agent));

        incidentHistory(id)
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_CREATED"))
                .andExpect(jsonPath("$.items[0].entityType").value("INCIDENT"))
                .andExpect(jsonPath("$.items[0].actorUserId").value(agent.getId()))
                .andExpect(jsonPath("$.items[0].actorEmail").value(agent.getEmail()))
                .andExpect(jsonPath("$.items[0].occurredAt").exists())
                .andExpect(jsonPath("$.items[0].clientIp").exists())
                .andExpect(jsonPath("$.items[0].details.title.redacted").value(true))
                .andExpect(jsonPath("$.items[0].details.title.length").value("Audit test".length()))
                .andExpect(jsonPath("$.items[0].details.status").value("New"))
                .andExpect(jsonPath("$.items[0].details.assignedToUserId").value(agent.getId()));
    }

    @Test
    void incidentUpdateRecordsOnlyChangedFields() throws Exception {
        long id = createIncident(admin);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content(INCIDENT_JSON.replace("\"New\"", "\"Work In Progress\"")))
                .andExpect(status().isOk());

        incidentHistory(id)
                .andExpect(jsonPath("$.totalItems").value(2))
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_UPDATED"))
                .andExpect(jsonPath("$.items[0].changes.status.from").value("New"))
                .andExpect(jsonPath("$.items[0].changes.status.to").value("Work In Progress"))
                .andExpect(jsonPath("$.items[0].changes.title").doesNotExist())
                .andExpect(jsonPath("$.items[0].changes.description").doesNotExist());
    }

    @Test
    void cancellationIsRecordedAsStatusChange() throws Exception {
        User manager = tokens.user(UserRole.INCIDENT_MANAGER);
        long id = createIncident(admin);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(manager))
                .contentType(MediaType.APPLICATION_JSON)
                .content(INCIDENT_JSON.replace("\"New\"", "\"Cancelled\"")))
                .andExpect(status().isOk());

        incidentHistory(id)
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_UPDATED"))
                .andExpect(jsonPath("$.items[0].actorUserId").value(manager.getId()))
                .andExpect(jsonPath("$.items[0].changes.status.from").value("New"))
                .andExpect(jsonPath("$.items[0].changes.status.to").value("Cancelled"));
    }

    @Test
    void updateThatChangesNothingIsNotRecorded() throws Exception {
        long id = createIncident(admin);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk());

        incidentHistory(id).andExpect(jsonPath("$.totalItems").value(1));
    }

    @Test
    void freeTextChangeIsRecordedWithoutItsContent() throws Exception {
        long id = createIncident(admin);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON.replace("original", "rewritten text")))
                .andExpect(status().isOk());

        incidentHistory(id)
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_UPDATED"))
                .andExpect(jsonPath("$.items[0].changes.description.from.redacted").value(true))
                .andExpect(jsonPath("$.items[0].changes.description.from.length").value("original".length()))
                .andExpect(jsonPath("$.items[0].changes.description.to.length").value("rewritten text".length()))
                .andExpect(jsonPath("$.items[0].changes.title").doesNotExist());
    }

    /** A purge must be able to remove a secret: the audit log must never have stored it. */
    @Test
    void secretPastedIntoIncidentNeverReachesTheAuditLog() throws Exception {
        String secret = "db-password-" + UUID.randomUUID();
        String body = mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content(INCIDENT_JSON.replace("Audit test", "Leaked " + secret).replace("original", "password is " + secret)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();
        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk());
        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNoContent());

        String history = incidentHistory(id)
                .andExpect(jsonPath("$.totalItems").value(3))
                .andReturn().getResponse().getContentAsString();
        Integer rawMatches = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM audit_events WHERE changes::text LIKE ? OR details::text LIKE ?",
                Integer.class, "%" + secret + "%", "%" + secret + "%");

        if (history.contains(secret) || rawMatches == null || rawMatches != 0) {
            throw new AssertionError("Secret leaked into the audit log: " + history);
        }
    }

    @Test
    void rejectedChangeLeavesNoAuditEntry() throws Exception {
        long id = createIncident(tokens.bearer(tokens.user(UserRole.AGENT, "audit-owner")));

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON.replace("original", "hijacked")))
                .andExpect(status().isForbidden());

        incidentHistory(id)
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_CREATED"));
    }

    @Test
    void assignmentRecordsPreviousAndNewAssignee() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        User manager = tokens.user(UserRole.INCIDENT_MANAGER);
        long id = createIncident(admin);

        mockMvc.perform(put("/incidents/" + id + "/assignee").header(HttpHeaders.AUTHORIZATION, tokens.bearer(manager))
                .contentType(MediaType.APPLICATION_JSON).content("{\"assigneeId\":" + agent.getId() + "}"))
                .andExpect(status().isOk());

        incidentHistory(id)
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_ASSIGNED"))
                .andExpect(jsonPath("$.items[0].actorUserId").value(manager.getId()))
                .andExpect(jsonPath("$.items[0].changes.assignedToUserId.from").isEmpty())
                .andExpect(jsonPath("$.items[0].changes.assignedToUserId.to").value(agent.getId()));
    }

    @Test
    void deletedIncidentKeepsItsHistoryAndFinalState() throws Exception {
        long id = createIncident(admin);

        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNotFound());

        incidentHistory(id)
                .andExpect(jsonPath("$.totalItems").value(2))
                .andExpect(jsonPath("$.items[0].action").value("INCIDENT_DELETED"))
                .andExpect(jsonPath("$.items[0].actorUserId").value(tokens.user(UserRole.ADMIN).getId()))
                .andExpect(jsonPath("$.items[0].details.title.length").value("Audit test".length()))
                .andExpect(jsonPath("$.items[0].details.description.redacted").value(true))
                .andExpect(jsonPath("$.items[0].details.status").value("New"))
                .andExpect(jsonPath("$.items[1].action").value("INCIDENT_CREATED"));
    }

    // --- Users ---

    @Test
    void userCreationAndRoleChangeAreRecordedWithoutPasswordData() throws Exception {
        String email = "audited-" + UUID.randomUUID() + "@example.com";
        String body = mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"name":"Audited user","email":"%s","password":"a-sufficiently-long-password","role":"AGENT"}
                        """.formatted(email)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        long userId = ((Number) JsonPath.read(body, "$.id")).longValue();

        mockMvc.perform(put("/users/" + userId).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Audited user\",\"role\":\"INCIDENT_MANAGER\",\"enabled\":true}"))
                .andExpect(status().isOk());

        String history = history("entityType=USER&entityId=" + userId)
                .andExpect(jsonPath("$.totalItems").value(2))
                .andExpect(jsonPath("$.items[0].action").value("USER_UPDATED"))
                .andExpect(jsonPath("$.items[0].changes.role.from").value("AGENT"))
                .andExpect(jsonPath("$.items[0].changes.role.to").value("INCIDENT_MANAGER"))
                .andExpect(jsonPath("$.items[0].changes.name").doesNotExist())
                .andExpect(jsonPath("$.items[1].action").value("USER_CREATED"))
                .andExpect(jsonPath("$.items[1].details.email").value(email))
                .andReturn().getResponse().getContentAsString();
        if (history.contains("password") || history.contains("$2a$")) {
            throw new AssertionError("Audit log must not contain password data: " + history);
        }
    }

    // --- Sign-in ---

    @Test
    void successfulAndFailedLoginsAreRecorded() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        login(agent.getEmail(), "test-password-agent").andExpect(status().isOk());
        login(agent.getEmail(), "wrong-password").andExpect(status().isUnauthorized());

        history("entityType=USER&entityId=" + agent.getId())
                .andExpect(jsonPath("$.items[0].action").value("LOGIN_FAILED"))
                .andExpect(jsonPath("$.items[0].actorUserId").isEmpty())
                .andExpect(jsonPath("$.items[0].details.reason").value("INVALID_PASSWORD"))
                .andExpect(jsonPath("$.items[1].action").value("LOGIN_SUCCEEDED"))
                .andExpect(jsonPath("$.items[1].actorUserId").value(agent.getId()));
    }

    @Test
    void failedLoginForUnknownEmailIsRecordedWithoutRevealingItToTheCaller() throws Exception {
        String email = "nobody-" + UUID.randomUUID() + "@example.com";

        login(email, "whatever-password").andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Invalid email or password"));

        history("action=LOGIN_FAILED&size=100")
                .andExpect(jsonPath("$.items[*].details.attemptedEmail").value(hasItem(email)))
                .andExpect(jsonPath("$.items[*].details.reason").value(hasItem("UNKNOWN_EMAIL")));
    }

    // --- Access and integrity ---

    @Test
    void onlyAdminsCanReadTheAuditLog() throws Exception {
        mockMvc.perform(get("/audit-events")).andExpect(status().isUnauthorized());
        for (UserRole role : new UserRole[] {UserRole.INCIDENT_MANAGER, UserRole.AGENT, UserRole.VIEWER}) {
            mockMvc.perform(get("/audit-events").header(HttpHeaders.AUTHORIZATION, tokens.bearer(role)))
                    .andExpect(status().isForbidden());
        }
        mockMvc.perform(get("/audit-events").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isOk());
    }

    @Test
    void auditLogHasNoWriteEndpoints() throws Exception {
        mockMvc.perform(delete("/audit-events").header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/audit-events").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void databaseRejectsEditingOrRemovingAuditEvents() throws Exception {
        createIncident(admin);

        assertThrows(DataAccessException.class,
                () -> jdbcTemplate.update("UPDATE audit_events SET actor_email = 'tampered@example.com'"));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update("DELETE FROM audit_events"));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.execute("TRUNCATE audit_events"));
    }

    @Test
    void invalidSearchParametersAreRejected() throws Exception {
        history("size=101").andExpect(status().isBadRequest());
        history("action=NOT_AN_ACTION").andExpect(status().isBadRequest());
        history("from=2026-12-31T00:00:00Z&to=2026-01-01T00:00:00Z").andExpect(status().isBadRequest());
    }

    private long createIncident(String bearer) throws Exception {
        String body = mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    private ResultActions incidentHistory(long incidentId) throws Exception {
        return history("entityType=INCIDENT&entityId=" + incidentId).andExpect(status().isOk());
    }

    private ResultActions history(String query) throws Exception {
        return mockMvc.perform(get("/audit-events?" + query).header(HttpHeaders.AUTHORIZATION, admin));
    }

    private ResultActions login(String email, String password) throws Exception {
        return mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, password)));
    }
}
