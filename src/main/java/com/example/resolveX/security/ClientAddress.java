package com.example.resolveX.security;

import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * The single source of the caller's network address, shared by login throttling and the audit log.
 *
 * <p>This is the connecting peer's address. Forwarded headers ({@code X-Forwarded-For}) are trusted
 * only when explicitly configured: behind a reverse proxy, set
 * {@code server.forward-headers-strategy=native} and restrict
 * {@code server.tomcat.remoteip.internal-proxies} to the proxy's address, so clients cannot spoof
 * their address to evade throttling or falsify audit records.</p>
 */
public final class ClientAddress {

    private ClientAddress() {
    }

    /** The current request's client address, or {@code null} outside a web request. */
    public static String current() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest().getRemoteAddr()
                : null;
    }
}
