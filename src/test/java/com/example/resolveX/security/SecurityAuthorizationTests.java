package com.example.resolveX.security;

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
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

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
        mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, viewer)
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, viewer))
                .andExpect(status().isForbidden());
    }

    // --- AGENT ---

    @Test
    void agentCanCreateAndUpdateIncidents() throws Exception {
        long id = createIncidentAs(UserRole.AGENT);

        mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.AGENT))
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

    // --- ADMIN ---

    @Test
    void adminCanDeleteIncidents() throws Exception {
        long id = createIncidentAs(UserRole.ADMIN);

        mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, tokens.bearer(UserRole.ADMIN)))
                .andExpect(status().isNoContent());
    }

    private long createdByUserId(long incidentId) {
        // createdBy is a lazy proxy; reading its identifier does not require an open session.
        return incidentRepository.findById(incidentId).orElseThrow().getCreatedBy().getId();
    }

    private long createIncidentAs(UserRole role) throws Exception {
        String body = mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, tokens.bearer(role))
                .contentType(MediaType.APPLICATION_JSON).content(INCIDENT_JSON))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }
}
