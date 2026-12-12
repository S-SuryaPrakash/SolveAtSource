package com.example.resolveX.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.hamcrest.Matchers.not;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.support.TestAccessTokens;

import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class UserManagementTests {

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    private static final String PASSWORD = "a-sufficiently-long-password";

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

    private TestAccessTokens tokens;
    private String admin;

    @BeforeEach
    void setUp() {
        tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
        admin = tokens.bearer(UserRole.ADMIN);
    }

    // --- Access ---

    @Test
    void onlyAdminsCanManageUsers() throws Exception {
        mockMvc.perform(get("/users")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER)))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER))
                .contentType(MediaType.APPLICATION_JSON).content(createJson(uniqueEmail(), PASSWORD, "AGENT")))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.VIEWER)))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(createJson(uniqueEmail(), PASSWORD, "ADMIN")))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].passwordHash").doesNotExist());
    }

    // --- Assignable-user directory ---

    @Test
    void supervisorsCanListAssignableUsersOnly() throws Exception {
        User manager = tokens.user(UserRole.INCIDENT_MANAGER);
        User agent = tokens.user(UserRole.AGENT);
        User viewer = tokens.user(UserRole.VIEWER);
        User disabledAgent = tokens.user(UserRole.AGENT, "disabled-assignee");
        disabledAgent.setEnabled(false);
        userRepository.save(disabledAgent);

        for (String bearer : new String[] {admin, tokens.bearer(manager)}) {
            mockMvc.perform(get("/users/assignable").header(HttpHeaders.AUTHORIZATION, bearer))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[*].id").value(hasItem(tokens.user(UserRole.ADMIN).getId().intValue())))
                    .andExpect(jsonPath("$[*].id").value(hasItem(manager.getId().intValue())))
                    .andExpect(jsonPath("$[*].id").value(hasItem(agent.getId().intValue())))
                    .andExpect(jsonPath("$[*].id").value(not(hasItem(viewer.getId().intValue()))))
                    .andExpect(jsonPath("$[*].id").value(not(hasItem(disabledAgent.getId().intValue()))))
                    .andExpect(jsonPath("$[0].name").exists())
                    .andExpect(jsonPath("$[0].role").exists())
                    .andExpect(jsonPath("$[0].email").doesNotExist());
        }
    }

    @Test
    void assignableUserDirectoryIsLimitedToSupervisors() throws Exception {
        mockMvc.perform(get("/users/assignable")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/assignable").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users/assignable").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.VIEWER)))
                .andExpect(status().isForbidden());
        // The exception covers only the directory; other user routes stay ADMIN-only.
        long agentId = tokens.user(UserRole.AGENT).getId();
        mockMvc.perform(get("/users/" + agentId).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER)))
                .andExpect(status().isForbidden());
    }

    // --- Create ---

    @Test
    void adminCreatesUserWhoCanThenSignIn() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(email.toUpperCase(), PASSWORD, "AGENT")))
                .andExpect(status().isCreated())
                .andExpect(header().string(HttpHeaders.LOCATION, org.hamcrest.Matchers.matchesPattern(".*/users/\\d+$")))
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.role").value("AGENT"))
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user.role").value("AGENT"));
    }

    @Test
    void adminCanCreateIncidentManager() throws Exception {
        // Exercises the V6 database role constraint as well as the enum.
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(uniqueEmail(), PASSWORD, "INCIDENT_MANAGER")))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("INCIDENT_MANAGER"));
    }

    @Test
    void duplicateEmailIsRejectedRegardlessOfCase() throws Exception {
        String email = uniqueEmail();
        createUser(email, "VIEWER");

        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(email.toUpperCase(), PASSWORD, "VIEWER")))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("Email is already in use"));
    }

    @Test
    void passwordMustMeetLengthPolicy() throws Exception {
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(uniqueEmail(), "too-short", "VIEWER")))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(uniqueEmail(), "p".repeat(73), "VIEWER")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]").value("password: Password must be at most 72 bytes"));
    }

    // --- Read ---

    @Test
    void missingUserReturnsNotFound() throws Exception {
        mockMvc.perform(get("/users/999999").header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.detail").value("User not found with ID: 999999"));
    }

    // --- Update ---

    @Test
    void disablingUserRevokesTheirExistingToken() throws Exception {
        long id = createUser(uniqueEmail(), "AGENT");
        String agentToken = "Bearer " + jwtService.generateAccessToken(userRepository.findById(id).orElseThrow());
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, agentToken)).andExpect(status().isOk());

        mockMvc.perform(put("/users/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Disabled agent", "AGENT", false)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, agentToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void roleChangeAppliesToExistingToken() throws Exception {
        long id = createUser(uniqueEmail(), "VIEWER");
        String token = "Bearer " + jwtService.generateAccessToken(userRepository.findById(id).orElseThrow());
        String incident = """
                {"title":"Promoted user incident","description":"d","status":"New","priority":"P3 - Medium","category":"USERS"}
                """;
        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, token)
                .contentType(MediaType.APPLICATION_JSON).content(incident))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/users/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Promoted", "AGENT", true)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Promoted"))
                .andExpect(jsonPath("$.role").value("AGENT"));

        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, token)
                .contentType(MediaType.APPLICATION_JSON).content(incident))
                .andExpect(status().isCreated());
    }

    @Test
    void historicalImportAccountCannotBeModified() throws Exception {
        long id = userRepository.findByEmail(User.HISTORICAL_IMPORT_EMAIL).orElseThrow().getId();

        mockMvc.perform(put("/users/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Hijacked", "ADMIN", true)))
                .andExpect(status().isConflict());
    }

    @Test
    void lastEnabledAdminCannotBeDisabledOrDemoted() throws Exception {
        User testAdmin = tokens.user(UserRole.ADMIN);
        disableAdminsOtherThan(testAdmin);

        mockMvc.perform(put("/users/" + testAdmin.getId()).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Admin", "ADMIN", false)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("At least one enabled ADMIN account must remain"));
        mockMvc.perform(put("/users/" + testAdmin.getId()).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Admin", "AGENT", true)))
                .andExpect(status().isConflict());
    }

    @Test
    void adminCanBeDemotedWhileAnotherEnabledAdminRemains() throws Exception {
        long secondAdmin = createUser(uniqueEmail(), "ADMIN");

        mockMvc.perform(put("/users/" + secondAdmin).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(updateJson("Former admin", "VIEWER", true)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("VIEWER"));
    }

    @Test
    void updateRequiresAllFields() throws Exception {
        long id = createUser(uniqueEmail(), "VIEWER");

        mockMvc.perform(put("/users/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"No role\"}"))
                .andExpect(status().isBadRequest());
    }

    // --- Helpers ---

    // --- Open incidents of users who can no longer hold them ---

    @Test
    void disablingAUserReturnsTheirOpenIncidentsToTheQueue() throws Exception {
        User agent = tokens.user(UserRole.AGENT, "leaver");
        long newIncident = createIncidentAs(agent, "New");
        long inProgress = createIncidentAs(agent, "Work In Progress");
        long closed = createIncidentAs(agent, "Closed");

        updateUser(agent.getId(), updateJson("Leaver", "AGENT", false)).andExpect(status().isOk());

        assertNull(assigneeOf(newIncident));
        assertNull(assigneeOf(inProgress));
        assertEquals(agent.getId(), assigneeOf(closed), "closed incidents keep who handled them");
        assertEquals(List.of("ASSIGNEE_DISABLED", "ASSIGNEE_DISABLED"), releaseReasons(agent.getId()));
        assertEquals(tokens.user(UserRole.ADMIN).getId(), jdbcTemplate.queryForObject(
                "SELECT actor_user_id FROM audit_events WHERE action = 'INCIDENT_ASSIGNED' AND entity_id = ?",
                Long.class, newIncident), "the release is attributed to the admin who disabled the user");
    }

    @Test
    void movingAUserToViewerReleasesTheirOpenIncidentsButPromotionDoesNot() throws Exception {
        User promoted = tokens.user(UserRole.AGENT, "promoted-agent");
        long kept = createIncidentAs(promoted, "New");
        updateUser(promoted.getId(), updateJson("Promoted", "INCIDENT_MANAGER", true)).andExpect(status().isOk());
        assertEquals(promoted.getId(), assigneeOf(kept));

        User demoted = tokens.user(UserRole.AGENT, "demoted-agent");
        long released = createIncidentAs(demoted, "Solution Proposed");
        updateUser(demoted.getId(), updateJson("Demoted", "VIEWER", true)).andExpect(status().isOk());
        assertNull(assigneeOf(released));
        assertEquals(List.of("ASSIGNEE_ROLE_CANNOT_HOLD_INCIDENTS"), releaseReasons(demoted.getId()));
    }

    @Test
    void renamingAUserLeavesTheirIncidentsAlone() throws Exception {
        User agent = tokens.user(UserRole.AGENT, "renamed-agent");
        long incident = createIncidentAs(agent, "New");

        updateUser(agent.getId(), updateJson("New name", "AGENT", true)).andExpect(status().isOk());

        assertEquals(agent.getId(), assigneeOf(incident));
        assertEquals(List.of(), releaseReasons(agent.getId()));
    }

    private long createIncidentAs(User agent, String status) throws Exception {
        String json = "{\"title\":\"Assigned work\",\"description\":\"test\",\"status\":\"" + status
                + "\",\"priority\":\"P3 - Medium\",\"category\":\"USERS\"}";
        String body = mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, tokens.bearer(agent))
                .contentType(MediaType.APPLICATION_JSON).content(json))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    private ResultActions updateUser(long id, String json) throws Exception {
        return mockMvc.perform(put("/users/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(json));
    }

    private Long assigneeOf(long incidentId) {
        return jdbcTemplate.queryForObject("SELECT assigned_to_user_id FROM incidents WHERE id = ?", Long.class,
                incidentId);
    }

    /** Reasons recorded when incidents assigned to the user were released, oldest first. */
    private List<String> releaseReasons(long userId) {
        return jdbcTemplate.queryForList("SELECT details ->> 'reason' FROM audit_events"
                + " WHERE action = 'INCIDENT_ASSIGNED' AND details ->> 'reason' IS NOT NULL"
                + " AND (changes -> 'assignedToUserId' ->> 'from')::bigint = ? ORDER BY id", String.class, userId);
    }

    private long createUser(String email, String role) throws Exception {
        String body = mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(createJson(email, PASSWORD, role)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    private void disableAdminsOtherThan(User keep) {
        userRepository.findAll().stream()
                .filter(user -> user.getRole() == UserRole.ADMIN && user.isEnabled() && !user.getId().equals(keep.getId()))
                .forEach(user -> {
                    user.setEnabled(false);
                    userRepository.save(user);
                });
    }

    private static String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    private static String createJson(String email, String password, String role) {
        return """
                {"name":"Test user","email":"%s","password":"%s","role":"%s"}
                """.formatted(email, password, role);
    }

    private static String updateJson(String name, String role, boolean enabled) {
        return """
                {"name":"%s","role":"%s","enabled":%s}
                """.formatted(name, role, enabled);
    }
}
