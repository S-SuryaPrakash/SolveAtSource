package com.example.resolveX.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Caps on how many rejected requests (403s and rejected bearer tokens) are written to the audit log,
 * so a flood of rejected requests cannot flood the audit table. Rejections over a cap are still
 * refused as usual; they are only not recorded individually.
 *
 * @param perSourceMax    rejections recorded per source (user for 403s, client address for rejected
 *                        tokens) per window
 * @param perSourceWindow window for {@code perSourceMax}
 * @param globalMax       rejections recorded across all sources per window, so many sources together
 *                        are bounded too
 * @param globalWindow    window for {@code globalMax}
 * @param maxTrackedKeys  upper bound on tracked sources, so the cap itself cannot exhaust memory
 */
@ConfigurationProperties("app.rejected-request-audit")
public record RejectedRequestAuditProperties(
        @DefaultValue("10") int perSourceMax,
        @DefaultValue("1m") Duration perSourceWindow,
        @DefaultValue("300") int globalMax,
        @DefaultValue("1m") Duration globalWindow,
        @DefaultValue("100000") int maxTrackedKeys
) {
    public RejectedRequestAuditProperties {
        if (perSourceMax < 1 || globalMax < 1 || maxTrackedKeys < 1) {
            throw new IllegalArgumentException("Rejected-request audit caps must be at least 1");
        }
        if (perSourceWindow.isNegative() || perSourceWindow.isZero()
                || globalWindow.isNegative() || globalWindow.isZero()) {
            throw new IllegalArgumentException("Rejected-request audit windows must be positive");
        }
    }
}
