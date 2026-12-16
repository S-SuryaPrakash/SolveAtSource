package com.example.resolveX.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * One-time administrator bootstrap values supplied through deployment configuration.
 *
 * <p>Disabled by default. {@link BootstrapAdminInitializer} validates and uses the values only when
 * bootstrap is explicitly enabled.</p>
 */
@ConfigurationProperties(prefix = "app.bootstrap-admin")
public record BootstrapAdminProperties(
        boolean enabled,
        String name,
        String email,
        String password
) {

    /** Never print the password, for example when configuration is logged or inspected. */
    @Override
    public String toString() {
        return "BootstrapAdminProperties[enabled=" + enabled + ", name=" + name + ", email=" + email
                + ", password=" + (password == null || password.isEmpty() ? "<not set>" : "<redacted>") + "]";
    }
}
