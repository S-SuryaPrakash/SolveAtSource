package com.example.resolveX.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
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
import com.example.resolveX.security.JwtService;
import com.example.resolveX.security.PasswordScreen;
import com.example.resolveX.support.TestAccessTokens;

import com.jayway.jsonpath.JsonPath;

/**
 * Changing your own password and an administrator's reset. The per-address sign-in limit is raised
 * because every request here comes from the same test address; the per-account limit (5 failures)
 * is the one under test.
 */
@SpringBootTest(properties = "app.login-rate-limit.ip-max-attempts=1000")
@AutoConfigureMockMvc
@Testcontainers
class PasswordManagementTests {

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    private static final String NEW_PASSWORD = "a-brand-new-long-password";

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

    @BeforeEach
    void setUp() {
        tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
    }

    // --- Changing your own password ---

    @Test
    void changingYourPasswordEndsEveryOtherSessionAndKeepsYouSignedIn() throws Exception {
        String name = uniqueName();
        User user = tokens.user(UserRole.AGENT, name);
        String oldPassword = passwordOf(name);
        String thisSession = signIn(user.getEmail(), oldPassword);
        String otherSession = tokens.bearer(user);

        String body = changeOwnPassword(thisSession, oldPassword, NEW_PASSWORD)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.user.id").value(user.getId()))
                .andReturn().getResponse().getContentAsString();
        String newSession = "Bearer " + JsonPath.read(body, "$.accessToken");

        // Both earlier tokens are dead, including the one that made the change; the new one works.
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, thisSession)).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, otherSession)).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, newSession)).andExpect(status().isOk());

        signInAttempt(user.getEmail(), oldPassword).andExpect(status().isUnauthorized());
        signInAttempt(user.getEmail(), NEW_PASSWORD).andExpect(status().isOk());

        assertEquals(1, auditCount("PASSWORD_CHANGED", user.getId(), user.getId()));
        assertEquals(2, jdbcTemplate.queryForObject("""
                SELECT count(*) FROM audit_events
                WHERE action = 'TOKEN_REJECTED' AND details ->> 'reason' = 'SESSION_ENDED'
                  AND (details ->> 'subjectUserId')::bigint = ?
                """, Integer.class, user.getId()), "the two ended sessions are recorded as such");
        assertEquals(0, jdbcTemplate.queryForObject("""
                SELECT count(*) FROM audit_events
                WHERE coalesce(changes::text, '') LIKE ? OR coalesce(details::text, '') LIKE ?
                """, Integer.class, "%" + NEW_PASSWORD + "%", "%" + NEW_PASSWORD + "%"), "passwords never reach the audit log");
    }

    @Test
    void wrongCurrentPasswordsAreAuditedAndShareTheSignInLockout() throws Exception {
        String name = uniqueName();
        User user = tokens.user(UserRole.AGENT, name);
        String session = tokens.bearer(user);

        for (int attempt = 0; attempt < 5; attempt++) {
            changeOwnPassword(session, "not-the-current-password", NEW_PASSWORD)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.detail").value("Current password is incorrect"));
        }
        assertEquals(5, auditCount("PASSWORD_CHANGE_FAILED", user.getId(), user.getId()));
        // The session itself is not ended by wrong guesses...
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, session)).andExpect(status().isOk());

        // ...but the account is now locked for both password changes and sign-in, even with the right password.
        changeOwnPassword(session, passwordOf(name), NEW_PASSWORD)
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));
        signInAttempt(user.getEmail(), passwordOf(name)).andExpect(status().isTooManyRequests());
    }

    @Test
    void newPasswordMustFollowThePasswordRules() throws Exception {
        String name = uniqueName();
        User user = tokens.user(UserRole.AGENT, name);
        String session = tokens.bearer(user);
        String current = passwordOf(name);

        changeOwnPassword(session, current, "too-short")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]").value("newPassword: New password must be at least 15 characters"));
        changeOwnPassword(session, current, "x".repeat(73))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]").value("newPassword: New password must be at most 72 bytes"));
        changeOwnPassword(session, current, current)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("New password must be different from the current password"));
        mockMvc.perform(put("/users/me/password").header(HttpHeaders.AUTHORIZATION, session)
                .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]").value("currentPassword: Current password is required"));

        // Nothing changed: the old password and the session still work.
        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, session)).andExpect(status().isOk());
        signInAttempt(user.getEmail(), current).andExpect(status().isOk());
    }

    @Test
    void everySignedInRoleCanChangeTheirOwnPassword() throws Exception {
        for (UserRole role : UserRole.values()) {
            String name = uniqueName();
            User user = tokens.user(role, name);
            changeOwnPassword(tokens.bearer(user), passwordOf(name), NEW_PASSWORD).andExpect(status().isOk());
        }
        mockMvc.perform(put("/users/me/password").contentType(MediaType.APPLICATION_JSON)
                .content(changeJson("anything-at-all-here", NEW_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    // --- Administrator reset ---

    @Test
    void adminResetEndsTheUsersSessionsAndLiftsTheirLockout() throws Exception {
        String name = uniqueName();
        User agent = tokens.user(UserRole.AGENT, name);
        String agentSession = tokens.bearer(agent);
        for (int attempt = 0; attempt < 5; attempt++) {
            signInAttempt(agent.getEmail(), "not-the-password-at-all").andExpect(status().isUnauthorized());
        }
        signInAttempt(agent.getEmail(), passwordOf(name)).andExpect(status().isTooManyRequests());

        resetPassword(tokens.bearer(UserRole.INCIDENT_MANAGER), agent.getId(), NEW_PASSWORD).andExpect(status().isForbidden());
        resetPassword(tokens.bearer(UserRole.AGENT), agent.getId(), NEW_PASSWORD).andExpect(status().isForbidden());

        User admin = tokens.user(UserRole.ADMIN);
        resetPassword(tokens.bearer(admin), agent.getId(), NEW_PASSWORD).andExpect(status().isNoContent());

        mockMvc.perform(get("/incidents").header(HttpHeaders.AUTHORIZATION, agentSession)).andExpect(status().isUnauthorized());
        signInAttempt(agent.getEmail(), passwordOf(name)).andExpect(status().isUnauthorized());
        signInAttempt(agent.getEmail(), NEW_PASSWORD).andExpect(status().isOk());
        assertEquals(1, auditCount("PASSWORD_RESET", agent.getId(), admin.getId()));
    }

    @Test
    void resetIsRefusedForYourOwnAccountTheReservedAccountAndBadPasswords() throws Exception {
        String admin = tokens.bearer(UserRole.ADMIN);
        long reservedId = userRepository.findByEmail(User.HISTORICAL_IMPORT_EMAIL).orElseThrow().getId();
        long agentId = tokens.user(UserRole.AGENT, uniqueName()).getId();

        resetPassword(admin, tokens.user(UserRole.ADMIN).getId(), NEW_PASSWORD)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("Use PUT /users/me/password to change your own password"));
        resetPassword(admin, reservedId, NEW_PASSWORD)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("The Historical Import account is reserved and cannot be modified"));
        resetPassword(admin, 999_999L, NEW_PASSWORD).andExpect(status().isNotFound());
        resetPassword(admin, agentId, "too-short")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]").value("newPassword: New password must be at least 15 characters"));
    }

    // --- Guessable passwords ---

    @Test
    void guessablePasswordsAreRefusedWhereverAPasswordIsSet() throws Exception {
        String name = uniqueName();
        User user = tokens.user(UserRole.AGENT, name);
        String admin = tokens.bearer(UserRole.ADMIN);

        changeOwnPassword(tokens.bearer(user), passwordOf(name), "iloveyouforever")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(PasswordScreen.BREACHED));
        resetPassword(admin, user.getId(), "password12345678")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(PasswordScreen.PREDICTABLE));
        String email = "casey.morgan." + name + "@test.resolvex.local";
        mockMvc.perform(post("/users").header(HttpHeaders.AUTHORIZATION, admin).contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Casey\",\"email\":\"" + email + "\",\"password\":\"casey.morgan." + name
                        + "-2026\",\"role\":\"AGENT\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(PasswordScreen.CONTAINS_CONTEXT));

        // Nothing was changed or created.
        signInAttempt(user.getEmail(), passwordOf(name)).andExpect(status().isOk());
        assertEquals(false, userRepository.findByEmail(email).isPresent());
    }

    // --- Helpers ---

    private static String uniqueName() {
        return "pw-" + UUID.randomUUID().toString().substring(0, 8);
    }

    /** The password TestAccessTokens gives each test account. */
    private static String passwordOf(String name) {
        return "test-password-" + name;
    }

    private ResultActions changeOwnPassword(String bearer, String currentPassword, String newPassword) throws Exception {
        return mockMvc.perform(put("/users/me/password").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content(changeJson(currentPassword, newPassword)));
    }

    private ResultActions resetPassword(String bearer, long userId, String newPassword) throws Exception {
        return mockMvc.perform(put("/users/" + userId + "/password").header(HttpHeaders.AUTHORIZATION, bearer)
                .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"" + newPassword + "\"}"));
    }

    private static String changeJson(String currentPassword, String newPassword) {
        return "{\"currentPassword\":\"" + currentPassword + "\",\"newPassword\":\"" + newPassword + "\"}";
    }

    private ResultActions signInAttempt(String email, String password) throws Exception {
        return mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"));
    }

    private String signIn(String email, String password) throws Exception {
        String body = signInAttempt(email, password).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return "Bearer " + JsonPath.read(body, "$.accessToken");
    }

    private int auditCount(String action, long entityId, long actorUserId) {
        return jdbcTemplate.queryForObject(
                "SELECT count(*) FROM audit_events WHERE action = ? AND entity_id = ? AND actor_user_id = ?",
                Integer.class, action, entityId, actorUserId);
    }
}
