package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.support.TestAccessTokens;

/**
 * Runs the real role-setup script (docker/postgres/init) and the application the way Docker Compose
 * does: Flyway as the schema owner, the application as the restricted account. Verifies that the
 * application works normally but cannot tamper with the audit log or the schema.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class DatabaseRolesTests {

    private static final String OWNER = "resolvex_migrator";
    private static final String OWNER_PASSWORD = "migrator-test-password";
    private static final String APP = "resolvex_app";
    private static final String APP_PASSWORD = "app-test-password";

    // The with* calls return this same container, which @Testcontainers stops after the class runs.
    // The compiler can't see that, so it reports the new container as never closed.
    @SuppressWarnings("resource")
    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine")
            .withEnv("DB_MIGRATION_USER", OWNER)
            .withEnv("DB_MIGRATION_PASSWORD", OWNER_PASSWORD)
            .withEnv("DB_APP_USER", APP)
            .withEnv("DB_APP_PASSWORD", APP_PASSWORD)
            .withCopyFileToContainer(
                    MountableFile.forHostPath("docker/postgres/init/10-create-app-roles.sh"),
                    "/docker-entrypoint-initdb.d/10-create-app-roles.sh");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", () -> APP);
        registry.add("spring.datasource.password", () -> APP_PASSWORD);
        registry.add("spring.flyway.user", () -> OWNER);
        registry.add("spring.flyway.password", () -> OWNER_PASSWORD);
    }

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Test
    void applicationRunsAsRestrictedAccountAndMigrationsAsOwner() {
        assertEquals(APP, jdbcTemplate.queryForObject("SELECT current_user", String.class));
        assertFalse(jdbcTemplate.queryForObject(
                "SELECT rolsuper FROM pg_roles WHERE rolname = current_user", Boolean.class));
        assertEquals(OWNER, jdbcTemplate.queryForObject(
                "SELECT tableowner FROM pg_tables WHERE tablename = 'audit_events'", String.class));
    }

    @Test
    void applicationWorksNormallyIncludingAuditing() throws Exception {
        Long before = jdbcTemplate.queryForObject("SELECT count(*) FROM audit_events", Long.class);
        String token = new TestAccessTokens(userRepository, passwordEncoder, jwtService).bearer(UserRole.AGENT);

        mockMvc.perform(post("/incidents").header(HttpHeaders.AUTHORIZATION, token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"Roles test\",\"category\":\"ROLES\"}"))
                .andExpect(status().isCreated());

        assertEquals(before + 1, jdbcTemplate.queryForObject("SELECT count(*) FROM audit_events", Long.class));
    }

    @Test
    void applicationAccountCannotTamperWithTheAuditLog() {
        assertPermissionDenied("UPDATE audit_events SET actor_email = 'tampered@example.com'", "permission denied");
        assertPermissionDenied("DELETE FROM audit_events", "permission denied");
        assertPermissionDenied("TRUNCATE audit_events", "permission denied");
        // Only the owner may switch triggers off, so the append-only guard cannot be bypassed either.
        assertPermissionDenied("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only", "must be owner");
        assertPermissionDenied("DROP TABLE audit_events", "must be owner");
    }

    @Test
    void applicationAccountCannotChangeTheSchemaOrMigrationHistory() {
        assertPermissionDenied("CREATE TABLE intruder (id INT)", "permission denied");
        assertPermissionDenied("ALTER TABLE incidents ADD COLUMN intruder INT", "must be owner");
        assertPermissionDenied("SELECT count(*) FROM flyway_schema_history", "permission denied");
    }

    private void assertPermissionDenied(String sql, String expectedMessage) {
        DataAccessException exception = assertThrows(DataAccessException.class, () -> jdbcTemplate.execute(sql), sql);
        String message = exception.getMostSpecificCause().getMessage();
        assertTrue(message.contains(expectedMessage), () -> sql + " failed for the wrong reason: " + message);
    }
}
