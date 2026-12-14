package com.example.resolveX.security;

import static com.example.resolveX.support.IncidentVersions.currentVersion;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.entity.IncidentStatus;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.IncidentRepository;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.support.TestAccessTokens;

import com.jayway.jsonpath.JsonPath;

/** Verifies route-level authorization against the README permission matrix. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class SecurityAuthorizationTests {

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    private static final String INCIDENT_JSON = """
            {"title":"Authorization test","description":"test","status":"New","priority":"P3 - Medium","category":"AUTHZ"}
            """;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    private TestAccessTokens tokens;

    @BeforeEach
    void setUp() {
        tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
    }

    // --- Public routes ---

    @Test
    void healthAndApiDocumentationArePublic() throws Exception {
        mockMvc.perform(get("/health")).andExpect(status().isOk());
        mockMvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
    }

    @Test
    void apiDocumentationDeclaresBearerAuthenticationForProtectedOperationsOnly() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.bearerFormat").value("JWT"))
                // Applied globally, so protected operations inherit it...
                .andExpect(jsonPath("$.security[0].bearerAuth").exists())
                .andExpect(jsonPath("$.paths['/incidents'].get.security").doesNotExist())
                // ...and public operations opt out with an empty requirement list.
                .andExpect(jsonPath("$.paths['/auth/login'].post.security").isEmpty())
                .andExpect(jsonPath("$.paths['/health'].get.security").isEmpty());
    }

    @Test
    void loginIsPublic() throws Exception {
        mockMvc.perform(post("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"nobody@example.com\",\"password\":\"not-a-real-password\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Invalid email or password"));
    }

    // --- Anonymous callers ---

    @Test
    void anonymousCallerCannotReadOrChangeIncidents() throws Exception {
        mockMvc.perform(get("/incidents")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/incident/1")).andExpect(status().isUnauthorized());
        mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(put("/incidents/1").contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(delete("/incidents/1")).andExpect(status().isUnauthorized());
    }

    @Test
    void unauthorizedResponseIsProblemJson() throws Exception {
        mockMvc.perform(get("/incidents"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void unlistedRouteIsDenied() throws Exception {
        mockMvc.perform(get("/not-a-route")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/not-a-route").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.ADMIN)))
                .andExpect(status().isForbidden());
    }

    // --- VIEWER ---

    @Test
    void viewerCanReadIncidents() throws Exception {
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.VIEWER)))
                .andExpect(status().isOk());
    }

    @Test
    void viewerCannotCreateUpdateOrDeleteIncidents() throws Exception {
        String viewer = tokens.bearer(UserRole.VIEWER);
        long id = createIncidentAs(UserRole.ADMIN);

        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, viewer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(403));
        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, viewer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, viewer))
                .andExpect(status().isForbidden());
    }

    // --- AGENT ---

    @Test
    void agentCanCreateAndUpdateIncidents() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void createdIncidentIsAttributedToTheAuthenticatedCaller() throws Exception {
        long agentId = tokens.user(UserRole.AGENT).getId();
        long adminId = tokens.user(UserRole.ADMIN).getId();

        long agentIncident = createIncidentAs(UserRole.AGENT);
        long adminIncident = createIncidentAs(UserRole.ADMIN);

        assertEquals(agentId, createdByUserId(agentIncident));
        assertEquals(adminId, createdByUserId(adminIncident));
    }

    @Test
    void agentCannotDeleteIncidents() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);

        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT)))
                .andExpect(status().isForbidden());
    }

    // --- INCIDENT_MANAGER ---

    @Test
    void incidentManagerCanCreateIncidentsThatStartUnassigned() throws Exception {
        long id = createIncidentAs(UserRole.INCIDENT_MANAGER);

        assertEquals(tokens.user(UserRole.INCIDENT_MANAGER).getId(), createdByUserId(id));
        assertEquals(null, assignedToUserId(id));
    }

    @Test
    void incidentManagerCanUpdateAnotherAgentsIncidentWithoutTakingItOver() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        long id = createIncidentAs(tokens.bearer(agent));

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(agent.getId()));
    }

    @Test
    void incidentManagerCanReassignAndUnassignIncidents() throws Exception {
        User manager = tokens.user(UserRole.INCIDENT_MANAGER);
        User otherAgent = tokens.user(UserRole.AGENT, "other-agent");
        long id = createIncidentAs(UserRole.AGENT);

        assign(id, otherAgent.getId(), tokens.bearer(manager))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(otherAgent.getId()));
        assign(id, manager.getId(), tokens.bearer(manager))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(manager.getId()));
        assign(id, null, tokens.bearer(manager))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo").isEmpty());
    }

    @Test
    void assignmentRequestWithoutAssigneeFieldIsRejectedNotTreatedAsUnassign() throws Exception {
        User manager = tokens.user(UserRole.INCIDENT_MANAGER);
        User agent = tokens.user(UserRole.AGENT);
        long id = createIncidentAs(UserRole.ADMIN);
        assign(id, agent.getId(), tokens.bearer(manager)).andExpect(status().isOk());

        for (String body : new String[] {"{}", "{\"assignee\":" + agent.getId() + "}", "{\"assigneeId\":\"abc\"}"}) {
            mockMvc.perform(put("/incidents/" + id + "/assignee").header(HttpHeaders.AUTHORIZATION, tokens.bearer(manager))
                    .contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.detail").value("assigneeId is missing or has an invalid value"));
        }

        assertEquals(agent.getId(), incidentRepository.findById(id).orElseThrow().getAssignedTo().getId());
    }

    @Test
    void incidentManagerCannotDeleteIncidents() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);

        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER)))
                .andExpect(status().isForbidden());
    }

    // --- Cancellation ---

    private static final String CANCELLED_JSON = INCIDENT_JSON.replace("\"New\"", "\"Cancelled\"");

    @Test
    void supervisorsCanCancelAndReopenIncidents() throws Exception {
        for (UserRole supervisor : new UserRole[] {UserRole.ADMIN, UserRole.INCIDENT_MANAGER}) {
            long id = createIncidentAs(UserRole.AGENT);
            String bearer = tokens.bearer(supervisor);

            mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, bearer)
                    .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Cancelled"));
            mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, bearer)
                    .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("New"));
        }
    }

    @Test
    void agentCannotCancelEvenTheirOwnIncident() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                .andExpect(status().isForbidden());
        assertEquals(IncidentStatus.NEW, statusOf(id));
    }

    @Test
    void agentCannotChangeOrClaimCancelledIncident() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        long own = createIncidentAs(tokens.bearer(agent));
        long unassigned = createIncidentAs(UserRole.ADMIN);
        for (long id : new long[] {own, unassigned}) {
            mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER))
                    .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                    .andExpect(status().isOk());
        }

        // Reopening, editing, claiming, or releasing a cancelled incident are all supervisor decisions.
        mockMvc.perform(put("/incidents/" + own).with(currentVersion(incidentRepository, own)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(agent))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/incidents/" + unassigned).with(currentVersion(incidentRepository, unassigned)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(agent))
                .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                .andExpect(status().isForbidden());
        assign(unassigned, agent.getId(), tokens.bearer(agent)).andExpect(status().isForbidden());
        assign(own, null, tokens.bearer(agent)).andExpect(status().isForbidden());

        assertEquals(IncidentStatus.CANCELLED, statusOf(own));
        assertEquals(null, assignedToUserId(unassigned));
    }

    @Test
    void incidentCannotBeCreatedAsCancelled() throws Exception {
        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.ADMIN))
                .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("A new incident cannot be created as Cancelled"));
    }

    @Test
    void cancelledIncidentsCanBeFiltered() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);
        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.INCIDENT_MANAGER))
                .contentType(MediaType.APPLICATION_JSON).content(CANCELLED_JSON))
                .andExpect(status().isOk());

        mockMvc.perform(get("/incidents").param("status", "Cancelled").param("size", "50")
                .header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.VIEWER)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[?(@.id == " + id + ")].status").value("Cancelled"));
    }

    // --- ADMIN ---

    @Test
    void adminCanDeleteIncidents() throws Exception {
        long id = createIncidentAs(UserRole.ADMIN);

        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.ADMIN)))
                .andExpect(status().isNoContent());
    }

    // --- Assignment and object-level authorization ---

    @Test
    void incidentResponseExposesCreatorAndAssignee() throws Exception {
        User agent = tokens.user(UserRole.AGENT);

        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, tokens.bearer(agent))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.createdBy.id").value(agent.getId()))
                .andExpect(jsonPath("$.createdBy.name").value(agent.getName()))
                .andExpect(jsonPath("$.createdBy.email").doesNotExist())
                .andExpect(jsonPath("$.assignedTo.id").value(agent.getId()));
    }

    @Test
    void incidentCreatedByAdminStartsUnassigned() throws Exception {
        long id = createIncidentAs(UserRole.ADMIN);

        mockMvc.perform(get("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.VIEWER)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo").isEmpty());
    }

    @Test
    void agentCannotUpdateIncidentAssignedToAnotherAgent() throws Exception {
        User otherAgent = tokens.user(UserRole.AGENT, "other-agent");
        long id = createIncidentAs(tokens.bearer(otherAgent));

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        assertEquals(otherAgent.getId(), assignedToUserId(id));
    }

    @Test
    void agentUpdatingUnassignedIncidentClaimsIt() throws Exception {
        long id = createIncidentAs(UserRole.ADMIN);

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(tokens.user(UserRole.AGENT).getId()));
    }

    @Test
    void adminCanUpdateAnyIncidentWithoutTakingItOver() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        long id = createIncidentAs(tokens.bearer(agent));

        mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.ADMIN))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(agent.getId()));
    }

    @Test
    void agentCanClaimUnassignedIncidentAndReleaseIt() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        long id = createIncidentAs(UserRole.ADMIN);

        assign(id, agent.getId(), tokens.bearer(agent))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(agent.getId()));
        assign(id, null, tokens.bearer(agent))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo").isEmpty());
    }

    @Test
    void agentCannotTakeOrHandOffOtherAssignments() throws Exception {
        User agent = tokens.user(UserRole.AGENT);
        User otherAgent = tokens.user(UserRole.AGENT, "other-agent");
        long othersIncident = createIncidentAs(tokens.bearer(otherAgent));
        long ownIncident = createIncidentAs(tokens.bearer(agent));
        long unassigned = createIncidentAs(UserRole.ADMIN);

        // Taking or unassigning someone else's incident.
        assign(othersIncident, agent.getId(), tokens.bearer(agent)).andExpect(status().isForbidden());
        assign(othersIncident, null, tokens.bearer(agent)).andExpect(status().isForbidden());
        // Handing their own incident, or an unassigned one, to another user is a supervisor's call.
        assign(ownIncident, otherAgent.getId(), tokens.bearer(agent)).andExpect(status().isForbidden());
        assign(unassigned, otherAgent.getId(), tokens.bearer(agent)).andExpect(status().isForbidden());

        assertEquals(otherAgent.getId(), assignedToUserId(othersIncident));
        assertEquals(agent.getId(), assignedToUserId(ownIncident));
        assertEquals(null, assignedToUserId(unassigned));
    }

    @Test
    void adminCanReassignIncidentToAnotherAgent() throws Exception {
        User otherAgent = tokens.user(UserRole.AGENT, "other-agent");
        long id = createIncidentAs(UserRole.AGENT);

        assign(id, otherAgent.getId(), tokens.bearer(UserRole.ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignedTo.id").value(otherAgent.getId()));
    }

    @Test
    void incidentsCanOnlyBeAssignedToEnabledAdminsOrAgents() throws Exception {
        User disabledAgent = tokens.user(UserRole.AGENT, "disabled-agent");
        disabledAgent.setEnabled(false);
        userRepository.save(disabledAgent);
        long id = createIncidentAs(UserRole.ADMIN);
        String admin = tokens.bearer(UserRole.ADMIN);

        assign(id, tokens.user(UserRole.VIEWER).getId(), admin)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("Assignee must be an enabled ADMIN, INCIDENT_MANAGER, or AGENT account"));
        assign(id, disabledAgent.getId(), admin).andExpect(status().isBadRequest());
        assign(id, Long.MAX_VALUE, admin).andExpect(status().isBadRequest());
        assign(id, tokens.user(UserRole.ADMIN).getId(), admin).andExpect(status().isOk());
    }

    @Test
    void viewerCannotAssignIncidents() throws Exception {
        long id = createIncidentAs(UserRole.ADMIN);
        User viewer = tokens.user(UserRole.VIEWER);

        assign(id, viewer.getId(), tokens.bearer(viewer)).andExpect(status().isForbidden());
    }

    private ResultActions assign(long incidentId, Long assigneeId, String bearer)
            throws Exception {
        return mockMvc.perform(put("/incidents/" + incidentId + "/assignee").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content("{\"assigneeId\":" + assigneeId + "}"));
    }

    private IncidentStatus statusOf(long incidentId) {
        return incidentRepository.findById(incidentId).orElseThrow().getStatus();
    }

    private Long assignedToUserId(long incidentId) {
        User assignee = incidentRepository.findById(incidentId).orElseThrow().getAssignedTo();
        return assignee == null ? null : assignee.getId();
    }

    private long createdByUserId(long incidentId) {
        // createdBy is a lazy proxy; reading its identifier does not require an open session.
        return incidentRepository.findById(incidentId).orElseThrow().getCreatedBy().getId();
    }

    private long createIncidentAs(UserRole role) throws Exception {
        return createIncidentAs(tokens.bearer(role));
    }

    private long createIncidentAs(String bearer) throws Exception {
        String body = mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }
}
