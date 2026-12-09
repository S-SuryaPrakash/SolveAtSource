package com.example.resolveX.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.example.resolveX.entity.UserRole;
import com.example.resolveX.security.JwtAuthenticationFilter;
import com.example.resolveX.security.RestAccessDeniedHandler;
import com.example.resolveX.security.RestAuthenticationEntryPoint;

/**
 * Stateless JWT security with deny-by-default route authorization.
 *
 * <p>Every route must be granted explicitly below; anything unlisted is denied. Role rules
 * follow the permission matrix in README section 5.2. Object-level checks (for example, an
 * AGENT updating only incidents assigned to them) belong in the service layer.</p>
 */
@Configuration
@EnableMethodSecurity
@EnableConfigurationProperties({BootstrapAdminProperties.class, JwtProperties.class, LoginRateLimitProperties.class,
        RejectedRequestAuditProperties.class})
public class SecurityConfiguration {

    private static final String[] INCIDENT_ROUTES = {"/incident/**", "/incidents/**"};
    private static final String[] API_DOCUMENTATION_ROUTES = {"/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html"};

    private static final String ADMIN = UserRole.ADMIN.name();
    private static final String INCIDENT_MANAGER = UserRole.INCIDENT_MANAGER.name();
    private static final String AGENT = UserRole.AGENT.name();
    private static final String VIEWER = UserRole.VIEWER.name();

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, JwtAuthenticationFilter jwtAuthenticationFilter,
            RestAuthenticationEntryPoint authenticationEntryPoint, RestAccessDeniedHandler accessDeniedHandler)
            throws Exception {
        return http
                .csrf(csrf -> csrf.disable())
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .authorizeHttpRequests(authorize -> authorize
                        // Public routes.
                        .requestMatchers(HttpMethod.POST, "/auth/login").permitAll()
                        .requestMatchers(HttpMethod.GET, "/health").permitAll()
                        .requestMatchers(API_DOCUMENTATION_ROUTES).permitAll()
                        .requestMatchers("/error").permitAll()

                        // Incidents.
                        .requestMatchers(HttpMethod.GET, INCIDENT_ROUTES).hasAnyRole(ADMIN, INCIDENT_MANAGER, AGENT, VIEWER)
                        .requestMatchers(HttpMethod.POST, INCIDENT_ROUTES).hasAnyRole(ADMIN, INCIDENT_MANAGER, AGENT)
                        .requestMatchers(HttpMethod.PUT, INCIDENT_ROUTES).hasAnyRole(ADMIN, INCIDENT_MANAGER, AGENT)
                        .requestMatchers(HttpMethod.DELETE, INCIDENT_ROUTES).hasRole(ADMIN)

                        // User management. The assignable-user directory must precede the ADMIN-only rule.
                        .requestMatchers(HttpMethod.GET, "/users/assignable").hasAnyRole(ADMIN, INCIDENT_MANAGER)
                        .requestMatchers("/users/**").hasRole(ADMIN)

                        // Audit log (read-only).
                        .requestMatchers(HttpMethod.GET, "/audit-events").hasRole(ADMIN)

                        // Deny anything not explicitly granted above.
                        .anyRequest().denyAll())
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    /**
     * Spring Boot registers every {@code Filter} bean with the servlet container. The JWT filter must
     * run only inside the security filter chain, so its container registration is disabled.
     */
    @Bean
    FilterRegistrationBean<JwtAuthenticationFilter> jwtAuthenticationFilterRegistration(
            JwtAuthenticationFilter jwtAuthenticationFilter) {
        FilterRegistrationBean<JwtAuthenticationFilter> registration =
                new FilterRegistrationBean<>(jwtAuthenticationFilter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
