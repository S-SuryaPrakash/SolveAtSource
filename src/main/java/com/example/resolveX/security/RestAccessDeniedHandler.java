package com.example.resolveX.security;

import java.io.IOException;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Writes a generic RFC 9457 response when an authenticated caller lacks permission, and records the
 * refusal. Covers both route rules and object-level checks in services (for example, an agent
 * editing another agent's incident), as both surface as {@link AccessDeniedException}.
 */
@Component
public class RestAccessDeniedHandler implements AccessDeniedHandler {

    private static final String ACCESS_DENIED_DETAIL = "You do not have permission to perform this action";

    private final RejectedRequestAuditor rejectedRequestAuditor;

    public RestAccessDeniedHandler(RejectedRequestAuditor rejectedRequestAuditor) {
        this.rejectedRequestAuditor = rejectedRequestAuditor;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
            AccessDeniedException accessDeniedException) throws IOException {
        rejectedRequestAuditor.accessDenied(request);
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE + ";charset=UTF-8");
        response.getWriter().write("""
                {"type":"about:blank","title":"Forbidden","status":403,"detail":"%s"}
                """.formatted(ACCESS_DENIED_DETAIL));
    }
}
