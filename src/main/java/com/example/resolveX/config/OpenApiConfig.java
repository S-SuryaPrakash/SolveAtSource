package com.example.resolveX.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;

/**
 * OpenAPI metadata. Declares the JWT bearer scheme so Swagger UI offers an "Authorize" button and
 * sends the token on "Try it out" requests. This is documentation only; enforcement lives in
 * SecurityConfiguration.
 */
@Configuration
public class OpenApiConfig {

    /** Name the operations' security requirements refer to. */
    public static final String BEARER_SCHEME = "bearerAuth";

    /**
     * The API's single time-zone rule: it never converts times for display, so every client shows the
     * same moment in its own viewer's zone (in a browser, {@code new Date(value).toLocaleString()}).
     */
    static final String TIMESTAMP_NOTE = "**Timestamps** are always UTC, in ISO-8601 form ending in `Z` "
            + "(for example `2026-12-04T18:14:53.694324Z`). The API does not convert them to other time zones; "
            + "clients convert them to the viewer's own time zone for display.";

    @Bean
    OpenAPI resolveXOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("ResolveX Incident API")
                        .version("v1")
                        .description("API for creating, retrieving, filtering, sorting, grouping, updating, and deleting incidents.\n\n"
                                + TIMESTAMP_NOTE)
                        .license(new License().name("Internal use")))
                .components(new Components().addSecuritySchemes(BEARER_SCHEME, new SecurityScheme()
                        .type(SecurityScheme.Type.HTTP)
                        .scheme("bearer")
                        .bearerFormat("JWT")
                        .description("Access token from POST /auth/login. Paste the token only, without the \"Bearer \" prefix.")))
                // Protected by default; public operations opt out with an empty @SecurityRequirements.
                .addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME));
    }
}
