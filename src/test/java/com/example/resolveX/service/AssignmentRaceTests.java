package com.example.resolveX.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.example.resolveX.dto.IncidentRequest;
import com.example.resolveX.dto.UpdateUserRequest;
import com.example.resolveX.entity.IncidentPriority;
import com.example.resolveX.entity.IncidentStatus;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.exception.InvalidRequestException;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.support.TestAccessTokens;

/**
 * Claiming an incident at the same moment the claimant is disabled. One transaction is held open
 * part-way through (latches) while the other runs, so the overlap happens on every run rather than
 * by chance. Either order must end with the incident unassigned, never with a disabled assignee.
 */
@SpringBootTest
@Testcontainers
class AssignmentRaceTests {

    @Container
    static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

    @DynamicPropertySource
    static void configureDataSource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
        registry.add("spring.datasource.username", postgreSQL::getUsername);
        registry.add("spring.datasource.password", postgreSQL::getPassword);
    }

    /** Long enough for a request that is not blocked to finish; it must still be waiting after this. */
    private static final long BLOCKED_FOR_MILLIS = 750;

    @Autowired
    private IncidentService incidentService;

    @Autowired
    private UserService userService;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final ExecutorService executor = Executors.newFixedThreadPool(2);
    private User agent;
    private JwtPrincipal agentPrincipal;
    private long incidentId;

    @BeforeEach
    void setUp() {
        TestAccessTokens tokens = new TestAccessTokens(userRepository, passwordEncoder, jwtService);
        agent = tokens.user(UserRole.AGENT, "race-" + UUID.randomUUID().toString().substring(0, 8));
        agentPrincipal = new JwtPrincipal(agent.getId(), agent.getEmail(), UserRole.AGENT);
        User admin = tokens.user(UserRole.ADMIN);
        incidentId = incidentService.createIncident(
                new IncidentRequest("Race", "claim versus disable", IncidentStatus.NEW, IncidentPriority.P3_MEDIUM, "RACE"),
                new JwtPrincipal(admin.getId(), admin.getEmail(), UserRole.ADMIN)).id();
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow();
    }

    @Test
    void claimDuringADisableWaitsForItAndIsThenRefused() throws Exception {
        CountDownLatch disabled = new CountDownLatch(1);
        CountDownLatch commit = new CountDownLatch(1);
        Future<?> disable = executor.submit(() -> transactionTemplate.executeWithoutResult(status -> {
            userService.updateUser(agent.getId(), new UpdateUserRequest(agent.getName(), UserRole.AGENT, false));
            disabled.countDown();
            await(commit);
        }));
        try {
            await(disabled);
            Future<?> claim = executor.submit(() -> incidentService.assignIncident(incidentId, agent.getId(), null, agentPrincipal));

            Thread.sleep(BLOCKED_FOR_MILLIS);
            assertFalse(claim.isDone(), "the claim must wait for the disable that is in progress");

            commit.countDown();
            disable.get(10, TimeUnit.SECONDS);
            ExecutionException refused = assertThrows(ExecutionException.class, () -> claim.get(10, TimeUnit.SECONDS));
            assertInstanceOf(InvalidRequestException.class, refused.getCause());
        } finally {
            commit.countDown();
        }

        assertNull(assigneeOf(incidentId), "the incident stays in the unassigned queue");
    }

    @Test
    void disableDuringAClaimWaitsForItAndThenReleasesTheIncident() throws Exception {
        CountDownLatch claimed = new CountDownLatch(1);
        CountDownLatch commit = new CountDownLatch(1);
        Future<?> claim = executor.submit(() -> transactionTemplate.executeWithoutResult(status -> {
            incidentService.assignIncident(incidentId, agent.getId(), null, agentPrincipal);
            claimed.countDown();
            await(commit);
        }));
        try {
            await(claimed);
            Future<?> disable = executor.submit(() ->
                    userService.updateUser(agent.getId(), new UpdateUserRequest(agent.getName(), UserRole.AGENT, false)));

            Thread.sleep(BLOCKED_FOR_MILLIS);
            assertFalse(disable.isDone(), "the disable must wait for the claim that is in progress");

            commit.countDown();
            claim.get(10, TimeUnit.SECONDS);
            disable.get(10, TimeUnit.SECONDS);
        } finally {
            commit.countDown();
        }

        assertNull(assigneeOf(incidentId), "the disable returns the just-claimed incident to the queue");
        assertEquals("ASSIGNEE_DISABLED", jdbcTemplate.queryForObject("""
                SELECT details ->> 'reason' FROM audit_events
                WHERE action = 'INCIDENT_ASSIGNED' AND entity_id = ? AND details ->> 'reason' IS NOT NULL
                """, String.class, incidentId));
    }

    private Long assigneeOf(long id) {
        return jdbcTemplate.queryForObject("SELECT assigned_to_user_id FROM incidents WHERE id = ?", Long.class, id);
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out waiting for the other transaction");
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(exception);
        }
    }
}
