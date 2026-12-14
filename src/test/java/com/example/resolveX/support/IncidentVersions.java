package com.example.resolveX.support;

import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.example.resolveX.entity.Incident;
import com.example.resolveX.repository.IncidentRepository;

/** Test helper for the If-Match header that incident updates require. */
public final class IncidentVersions {

    private IncidentVersions() {
    }

    /**
     * Sends the incident's version as it is when the request is performed, like a client that has
     * just loaded it. A missing incident gets version 0, so the request still reaches the 404.
     */
    public static RequestPostProcessor currentVersion(IncidentRepository incidents, long id) {
        return request -> {
            long version = incidents.findById(id).map(Incident::getVersion).orElse(0L);
            request.addHeader(HttpHeaders.IF_MATCH, "\"" + version + "\"");
            return request;
        };
    }
}
