package com.centralauth.secrets;

import java.util.Arrays;
import java.util.Optional;

/**
 * The secrets an admin can set in the portal. Each one falls back to its environment variable
 * while it isn't stored in MongoDB, so nothing breaks before an admin sets it.
 */
public enum SecretName {

    GOOGLE_CLIENT_SECRET("google-client-secret", "Google client secret",
            "spring.security.oauth2.client.registration.google.client-secret", 10),
    MONITORING_PASSWORD("monitoring-password", "Monitoring password (Prometheus)",
            "app.monitoring.password", 16);

    private final String key;              // in URLs and MongoDB, e.g. google-client-secret
    private final String label;            // for people
    private final String environmentProperty;
    private final int minLength;

    SecretName(String key, String label, String environmentProperty, int minLength) {
        this.key = key;
        this.label = label;
        this.environmentProperty = environmentProperty;
        this.minLength = minLength;
    }

    public String key() { return key; }
    public String label() { return label; }
    public String environmentProperty() { return environmentProperty; }
    public int minLength() { return minLength; }

    public static Optional<SecretName> fromKey(String key) {
        return Arrays.stream(values()).filter(n -> n.key.equals(key)).findFirst();
    }
}
