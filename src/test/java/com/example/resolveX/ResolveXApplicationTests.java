package com.example.resolveX;

import static com.example.resolveX.support.IncidentVersions.currentVersion;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.MediaType;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.repository.IncidentRepository;
import com.example.resolveX.support.TestAccessTokens;

import com.jayway.jsonpath.JsonPath;

import jakarta.servlet.Filter;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@Testcontainers
class ResolveXApplicationTests {
	@Container
	static final PostgreSQLContainer postgreSQL = new PostgreSQLContainer("postgres:17-alpine");

	@DynamicPropertySource
	static void configureDataSource(DynamicPropertyRegistry registry) {
		registry.add("spring.datasource.url", postgreSQL::getJdbcUrl);
		registry.add("spring.datasource.username", postgreSQL::getUsername);
		registry.add("spring.datasource.password", postgreSQL::getPassword);
	}

	@Autowired
	private WebApplicationContext context;

	@Autowired
	private IncidentRepository incidentRepository;

	@Autowired
	@Qualifier("springSecurityFilterChain")
	private Filter springSecurityFilterChain;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@Autowired
	private JwtService jwtService;

	@Autowired
	private JdbcTemplate jdbcTemplate;

	/** Sends an ADMIN bearer token by default; role-specific rules are covered by SecurityAuthorizationTests. */
	private MockMvc mockMvc;

	@BeforeEach
	void authenticateAsAdmin() {
		String adminToken = new TestAccessTokens(userRepository, passwordEncoder, jwtService).bearer(UserRole.ADMIN);
		mockMvc = MockMvcBuilders.webAppContextSetup(context)
				.addFilters(springSecurityFilterChain)
				.defaultRequest(get("/").header(HttpHeaders.AUTHORIZATION, adminToken))
				.build();
	}

	@Test
	void contextLoads() {
	}

	@Test
	void writeResponsesReturnTheTimestampsThatWereStored() throws Exception {
		String created = mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Timestamp check","description":"before","status":"New","priority":"P3 - Medium","category":"TIME"}
						"""))
				.andExpect(status().isCreated())
				.andReturn().getResponse().getContentAsString();
		long id = ((Number) JsonPath.read(created, "$.id")).longValue();
		assertEquals(text(created, "createdAt"), text(created, "updatedAt"),
				"a new incident is created and last updated at the same instant");
		assertSameTimestamps(created, getIncident(id));

		Thread.sleep(5);
		String updated = mockMvc.perform(put("/incidents/" + id).with(currentVersion(incidentRepository, id)).contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Timestamp check","description":"after","status":"Work In Progress","priority":"P3 - Medium","category":"TIME"}
						"""))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString();
		assertTrue(Instant.parse(text(updated, "updatedAt"))
				.isAfter(Instant.parse(text(created, "updatedAt"))),
				"an update moves updatedAt forward in its own response");
		assertSameTimestamps(updated, getIncident(id));

		long agentId = new TestAccessTokens(userRepository, passwordEncoder, jwtService).user(UserRole.AGENT).getId();
		Thread.sleep(5);
		String assigned = mockMvc.perform(put("/incidents/" + id + "/assignee").contentType(MediaType.APPLICATION_JSON)
				.content("{\"assigneeId\":" + agentId + "}"))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString();
		assertTrue(Instant.parse(text(assigned, "updatedAt"))
				.isAfter(Instant.parse(text(updated, "updatedAt"))));
		assertSameTimestamps(assigned, getIncident(id));
	}

	@Test
	void timestampsAreStoredAndReturnedAsUtcInstants() throws Exception {
		Instant before = Instant.now().truncatedTo(ChronoUnit.MICROS);
		String created = mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Time zone check","description":"utc","status":"New","priority":"P3 - Medium","category":"TIME"}
						"""))
				.andExpect(status().isCreated())
				.andReturn().getResponse().getContentAsString();
		Instant after = Instant.now();

		String createdAt = text(created, "createdAt");
		assertTrue(createdAt.endsWith("Z"), "timestamps say which zone they are in: " + createdAt);
		Instant createdInstant = Instant.parse(createdAt);
		assertTrue(!createdInstant.isBefore(before) && !createdInstant.isAfter(after),
				"createdAt is the real moment of creation, whatever the server's time zone: " + createdAt);

		long id = ((Number) JsonPath.read(created, "$.id")).longValue();
		OffsetDateTime stored = jdbcTemplate.queryForObject(
				"SELECT created_at FROM incidents WHERE id = ?", OffsetDateTime.class, id);
		assertEquals(createdInstant, stored.toInstant(), "the database holds the same instant the API returned");

		for (String table : List.of("incidents", "users")) {
			assertEquals(List.of("timestamp with time zone"), jdbcTemplate.queryForList("""
					SELECT DISTINCT data_type FROM information_schema.columns
					WHERE table_name = ? AND column_name IN ('created_at', 'updated_at')
					""", String.class, table), table + " timestamps record their time zone");
		}
	}

	@Test
	void staleEditIsRefusedInsteadOfOverwritingSomeoneElsesChange() throws Exception {
		String manager = new TestAccessTokens(userRepository, passwordEncoder, jwtService).bearer(UserRole.INCIDENT_MANAGER);
		MvcResult created = mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.ETAG, "\"0\""))
				.andExpect(jsonPath("$.version").value(0))
				.andReturn();
		long id = ((Number) JsonPath.read(created.getResponse().getContentAsString(), "$.id")).longValue();

		// Both people load version 0.
		mockMvc.perform(get("/incidents/" + id)).andExpect(header().string(HttpHeaders.ETAG, "\"0\""));

		// The admin saves first, which moves the incident to version 1.
		mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.IF_MATCH, "\"0\"")
				.contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON.replace("P3 - Medium", "P1 - Critical")))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ETAG, "\"1\""))
				.andExpect(jsonPath("$.version").value(1));

		// The manager's edit was made from version 0, so it must not silently undo the new priority.
		mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, manager).header(HttpHeaders.IF_MATCH, "\"0\"")
				.contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON.replace("New", "Work In Progress")))
				.andExpect(status().isPreconditionFailed())
				.andExpect(jsonPath("$.detail").value("Incident " + id + " has changed since you loaded it (you have version 0, "
						+ "the current version is 1); reload it and try again"));
		mockMvc.perform(get("/incidents/" + id))
				.andExpect(jsonPath("$.priority").value("P1 - Critical"))
				.andExpect(jsonPath("$.status").value("New"));

		// After reloading, the manager's edit goes through. Unquoted versions are accepted too.
		mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.AUTHORIZATION, manager).header(HttpHeaders.IF_MATCH, "1")
				.contentType(MediaType.APPLICATION_JSON)
				.content(VERSIONED_JSON.replace("P3 - Medium", "P1 - Critical").replace("New", "Work In Progress")))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ETAG, "\"2\""));
	}

	@Test
	void updateMustNameTheVersionItWasBasedOn() throws Exception {
		long id = createVersionedIncident();
		mockMvc.perform(put("/incidents/" + id).contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON))
				.andExpect(status().isPreconditionRequired())
				.andExpect(jsonPath("$.detail").value(containsString("If-Match is required")));
		for (String unusable : List.of("*", "W/\"0\"", "\"0\", \"1\"", "abc", "\"0")) {
			mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.IF_MATCH, unusable)
					.contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON))
					.andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.detail").value("If-Match must be the incident's ETag from your last read, for example \"3\""));
		}
		mockMvc.perform(get("/incidents/" + id)).andExpect(jsonPath("$.version").value(0));
	}

	@Test
	void assignmentAndDeleteCheckIfMatchOnlyWhenItIsSent() throws Exception {
		long agentId = new TestAccessTokens(userRepository, passwordEncoder, jwtService).user(UserRole.AGENT).getId();
		long id = createVersionedIncident();

		mockMvc.perform(put("/incidents/" + id + "/assignee").contentType(MediaType.APPLICATION_JSON)
				.content("{\"assigneeId\":" + agentId + "}"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ETAG, "\"1\""));
		mockMvc.perform(put("/incidents/" + id + "/assignee").header(HttpHeaders.IF_MATCH, "\"0\"")
				.contentType(MediaType.APPLICATION_JSON).content("{\"assigneeId\":null}"))
				.andExpect(status().isPreconditionFailed());
		mockMvc.perform(get("/incidents/" + id)).andExpect(jsonPath("$.assignedTo.id").value(agentId));

		mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.IF_MATCH, "\"0\""))
				.andExpect(status().isPreconditionFailed());
		mockMvc.perform(get("/incidents/" + id)).andExpect(status().isOk());
		mockMvc.perform(delete("/incidents/" + id).header(HttpHeaders.IF_MATCH, "\"1\""))
				.andExpect(status().isNoContent());
	}

	@Test
	void unchangedIncidentCanBeRevalidatedWithIfNoneMatch() throws Exception {
		long id = createVersionedIncident();
		mockMvc.perform(get("/incidents/" + id).header(HttpHeaders.IF_NONE_MATCH, "\"0\""))
				.andExpect(status().isNotModified());
		mockMvc.perform(put("/incidents/" + id).header(HttpHeaders.IF_MATCH, "\"0\"")
				.contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON.replace("New", "Closed")))
				.andExpect(status().isOk());
		mockMvc.perform(get("/incidents/" + id).header(HttpHeaders.IF_NONE_MATCH, "\"0\""))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ETAG, "\"1\""));
	}

	private static final String VERSIONED_JSON = """
			{"title":"Version check","description":"lost update","status":"New","priority":"P3 - Medium","category":"VERSION"}
			""";

	private long createVersionedIncident() throws Exception {
		String body = mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON).content(VERSIONED_JSON))
				.andExpect(status().isCreated())
				.andReturn().getResponse().getContentAsString();
		return ((Number) JsonPath.read(body, "$.id")).longValue();
	}

	private String getIncident(long id) throws Exception {
		return mockMvc.perform(get("/incidents/" + id)).andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString();
	}

	private static String text(String json, String field) {
		return JsonPath.read(json, "$." + field);
	}

	private static void assertSameTimestamps(String writeResponse, String readBack) {
		assertEquals(text(readBack, "createdAt"), text(writeResponse, "createdAt"));
		assertEquals(text(readBack, "updatedAt"), text(writeResponse, "updatedAt"));
	}

	@Test
	void titleSearchIsContainsWithStarAsTheOnlyWildcard() throws Exception {
		String tag = "lk" + System.nanoTime();
		for (String title : new String[] {tag + " 100% CPU", tag + " 1000 users", tag + " disk_full", tag + " disk-full",
				tag + " disk full", tag + " back\slash", tag + " backslash"}) {
			mockMvc.perform(post("/incidents").contentType(MediaType.APPLICATION_JSON)
					.content("{\"title\":\"" + title.replace("\\", "\\\\")
							+ "\",\"description\":\"x\",\"status\":\"New\",\"priority\":\"P3 - Medium\",\"category\":\"LIKE\"}"))
					.andExpect(status().isCreated());
		}

		// Plain text is a "contains" match; a leading or trailing * changes nothing.
		List<String> hundred = List.of(tag + " 100% CPU", tag + " 1000 users");
		assertEquals(hundred, titlesMatching(tag + " 100"));
		assertEquals(hundred, titlesMatching(tag + " *100"));
		assertEquals(hundred, titlesMatching(tag + " 100*"));
		// * in the middle matches any run of characters.
		assertEquals(List.of(tag + " disk_full", tag + " disk-full", tag + " disk full"), titlesMatching(tag + " disk*full"));
		// SQL's own wildcards and the escape character match only themselves.
		assertEquals(List.of(tag + " 100% CPU"), titlesMatching(tag + " 100%"));
		assertEquals(List.of(tag + " disk_full"), titlesMatching(tag + " disk_full"));
		assertEquals(List.of(tag + " back\slash"), titlesMatching(tag + " back\slash"));
		assertEquals(List.of(), titlesMatching(tag + " 1__"));
		for (String title : titlesMatching("%")) {
			assertTrue(title.contains("%"), "a lone % must not match every incident: " + title);
		}
		for (String title : titlesMatching("_")) {
			assertTrue(title.contains("_"), "a lone _ must not match every incident: " + title);
		}
	}

	private List<String> titlesMatching(String search) throws Exception {
		String body = mockMvc.perform(get("/incidents").param("title", search).param("size", "50"))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString();
		return JsonPath.read(body, "$.items[*].title");
	}

	@Test
	void creatingAnIncidentReturns201WithItsCanonicalLocation() throws Exception {
		for (String route : new String[] {"/incidents", "/incident"}) {
			MvcResult result = mockMvc.perform(post(route).contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"title":"Created check","description":"x","status":"New","priority":"P3 - Medium","category":"CREATED"}
							"""))
					.andExpect(status().isCreated())
					.andReturn();
			long id = ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
			String location = result.getResponse().getHeader(HttpHeaders.LOCATION);

			assertNotNull(location, "201 must say where the new incident is");
			assertTrue(location.endsWith("/incidents/" + id), route + " -> " + location);
			mockMvc.perform(get(URI.create(location).getPath()))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.id").value(id));
		}
	}

	@Test
	void missingStaticResourceGetsTheUsualProblemResponse() throws Exception {
		mockMvc.perform(get("/swagger-ui/"))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.detail").value("No resource exists at this path"));
	}

	@Test
	void springBootsDefaultInMemoryUserIsNotCreated() {
		// Its random password would otherwise be printed in the startup log.
		assertTrue(context.getBeansOfType(UserDetailsService.class).isEmpty());
	}

	@Test
	void openApiDocumentationIsAvailable() throws Exception {
		mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.info.title").value("ResolveX Incident API"))
				.andExpect(jsonPath("$.paths['/incidents']").exists())
				.andExpect(jsonPath("$.info.description").value(containsString("always UTC")))
				.andExpect(jsonPath("$.components.schemas.IncidentResponse.properties.createdAt.example")
						.value("2026-12-04T18:14:53.694324Z"));
	}

	@Test
	void createIncidentRejectsMalformedJson() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Incomplete JSON\""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("Malformed JSON request"));
	}

	@Test
	void createIncidentRejectsUnsupportedStatus() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Unsupported status\",\"description\":\"Test\",\"status\":\"OPEN\",\"priority\":\"P2 - High\",\"category\":\"TEST\"}"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value(
						"status must be one of: New, Work In Progress, Solution Proposed, Closed, Cancelled"));
	}

	@Test
	void getIncidentRejectsNonNumericId() throws Exception {
		mockMvc.perform(get("/incident/not-a-number"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("id must be a valid long"));
	}

	@Test
	void updateWithInvalidIdReturnsNotFoundWithInvalidIdMessage() throws Exception {
		mockMvc.perform(put("/incident/999").header(HttpHeaders.IF_MATCH, "\"0\"")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Missing\",\"description\":\"Test\",\"status\":\"New\",\"priority\":\"P4 - Low\",\"category\":\"TEST\"}"))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.detail").value("Incident not found with ID: 999"));
	}

	@Test
	void deleteWithInvalidIdReturnsNotFoundWithInvalidIdMessage() throws Exception {
		mockMvc.perform(delete("/incident/999"))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.detail").value("Incident not found with ID: 999"));
	}

	@Test
	void getIncidentWithMissingIdReturnsNotFound() throws Exception {
		mockMvc.perform(get("/incident/9999"))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.detail").value("Incident not found with ID: 9999"));
	}

	@Test
	void createIncidentAcceptsValidTitleAndDescription() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"%s","description":"Network outage","status":"New","priority":"P2 - High","category":"NETWORK"}
						""".formatted("T".repeat(120))))
				.andExpect(status().isCreated());
	}

	@Test
	void getIncidentsSupportsStatusAndPriorityFilters() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Filter by New","description":"Network outage","status":"New","priority":"P2 - High","category":"NETWORK"}
						"""))
				.andExpect(status().isCreated());

		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Filter by Closed","description":"Power issue","status":"Closed","priority":"P4 - Low","category":"POWER"}
						"""))
				.andExpect(status().isCreated());

		mockMvc.perform(get("/incidents")
				.param("status", "New")
				.param("priority", "P2 - High"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.items[0].status").value("New"))
				.andExpect(jsonPath("$.items[0].priority").value("P2 - High"))
				.andExpect(jsonPath("$.page").value(0))
				.andExpect(jsonPath("$.size").value(10));
	}

	@Test
	void getIncidentsSupportsCategoryAndTitleFilters() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Network outage in east wing","description":"Server down","status":"New","priority":"P2 - High","category":"NETWORK"}
						"""))
				.andExpect(status().isCreated());

		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Power failure backup generator","description":"Power issue","status":"Closed","priority":"P4 - Low","category":"POWER"}
						"""))
				.andExpect(status().isCreated());

		mockMvc.perform(get("/incidents")
				.param("category", "NETWORK")
				.param("title", "wing"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.items[0].category").value("NETWORK"))
				.andExpect(jsonPath("$.items[0].title").value("Network outage in east wing"));
	}

	@Test
	void getIncidentsAppliesManualPagination() throws Exception {
		for (int i = 1; i <= 5; i++) {
			mockMvc.perform(post("/incident")
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"title":"Pagination Incident %d","description":"Test %d","status":"New","priority":"P2 - High","category":"PAGINATION_TEST"}
							""".formatted(i, i)))
					.andExpect(status().isCreated());
		}

		mockMvc.perform(get("/incidents")
				.param("page", "1")
				.param("size", "2")
				.param("status", "New")
				.param("category", "PAGINATION_TEST"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.items[0].title").value("Pagination Incident 3"))
				.andExpect(jsonPath("$.items[1].title").value("Pagination Incident 4"))
				.andExpect(jsonPath("$.page").value(1))
				.andExpect(jsonPath("$.size").value(2))
				.andExpect(jsonPath("$.totalItems").value(5))
				.andExpect(jsonPath("$.hasNext").value(true));
	}

	@Test
	void getIncidentsSortsByAnySupportedField() throws Exception {
		mockMvc.perform(post("/incident").contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Zulu sort\",\"description\":\"z\",\"status\":\"New\",\"priority\":\"P4 - Low\",\"category\":\"SORT_TEST\"}"))
				.andExpect(status().isCreated());
		mockMvc.perform(post("/incident").contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Alpha sort\",\"description\":\"a\",\"status\":\"Closed\",\"priority\":\"P2 - High\",\"category\":\"SORT_TEST\"}"))
				.andExpect(status().isCreated());

		mockMvc.perform(get("/incidents").param("category", "SORT_TEST")
				.param("sortBy", "title").param("sortDirection", "desc"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.items[0].title").value("Zulu sort"))
				.andExpect(jsonPath("$.items[1].title").value("Alpha sort"));
	}

	@Test
	void getIncidentsGroupsTheCurrentPageByPriority() throws Exception {
		mockMvc.perform(post("/incident").contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"High group\",\"description\":\"test\",\"status\":\"New\",\"priority\":\"P2 - High\",\"category\":\"GROUP_TEST\"}"))
				.andExpect(status().isCreated());
		mockMvc.perform(post("/incident").contentType(MediaType.APPLICATION_JSON)
				.content("{\"title\":\"Low group\",\"description\":\"test\",\"status\":\"New\",\"priority\":\"P4 - Low\",\"category\":\"GROUP_TEST\"}"))
				.andExpect(status().isCreated());

		mockMvc.perform(get("/incidents").param("category", "GROUP_TEST")
				.param("sortBy", "priority").param("groupBy", "priority"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.groups[0].value").value("P2 - High"))
				.andExpect(jsonPath("$.groups[0].items[0].priority").value("P2 - High"))
				.andExpect(jsonPath("$.groups[1].value").value("P4 - Low"));
	}

	@Test
	void getIncidentsRejectsUnsupportedSortAndGroupFields() throws Exception {
		mockMvc.perform(get("/incidents").param("sortBy", "reporter"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("sortBy must be one of: id, title, description, status, priority, category, createdAt, updatedAt"));
		mockMvc.perform(get("/incidents").param("groupBy", "owner"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("groupBy must be one of: id, title, description, status, priority, category, createdAt, updatedAt"));
	}

	@Test
	void getIncidentsRejectsNegativePageNumber() throws Exception {
		mockMvc.perform(get("/incidents")
				.param("page", "-1")
				.param("size", "10"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("Page number must be greater than or equal to 0"));
	}

	@Test
	void getIncidentsRejectsZeroPageSize() throws Exception {
		mockMvc.perform(get("/incidents")
				.param("page", "0")
				.param("size", "0"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("Page size must be greater than 0"));
	}

	@Test
	void getIncidentsRejectsUnreasonablyLargePageSize() throws Exception {
		mockMvc.perform(get("/incidents")
				.param("page", "0")
				.param("size", "1000"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("Page size must not exceed 50"));
	}

	@Test
	void getIncidentsReturnsEmptyListWhenPageBeyondAvailableResults() throws Exception {
		mockMvc.perform(get("/incidents")
				.param("page", "99")
				.param("size", "10")
				.param("status", "New")
				.param("category", "PAGE_NOT_FOUND_CATEGORY"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.items").isArray())
				.andExpect(jsonPath("$.items.length()").value(0))
				.andExpect(jsonPath("$.totalItems").value(0))
				.andExpect(jsonPath("$.hasNext").value(false));
	}

	@Test
	void createIncidentRejectsEmptyTitle() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":" ","description":"Network outage","status":"New","priority":"P2 - High","category":"NETWORK"}
						"""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.detail").value("Request validation failed"))
				.andExpect(jsonPath("$.errors[0]").value("title: Title is required"));
	}

	@Test
	void createIncidentRejectsMissingRequiredField() throws Exception {
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"Network outage","description":"Network outage","status":"New","priority":"P2 - High"}
						"""))
				.andExpect(status().isBadRequest());
	}

	@Test
	void createIncidentRejectsTitleLongerThan120Characters() throws Exception {
		String title = "T".repeat(121);
		mockMvc.perform(post("/incident")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"title":"%s","description":"Network outage","status":"New","priority":"P2 - High","category":"NETWORK"}
						""".formatted(title)))
				.andExpect(status().isBadRequest());
	}

}
