package com.centralauth.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * At startup: clear messages for private settings that are missing (normally in .env, see .env.example),
 * instead of a confusing error later (e.g. Google answering 401 to a missing client secret).
 */
@Component
public class SettingsCheck implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SettingsCheck.class);
    static final String NOT_SET = "set-in-.env";   // default in application.yml for missing private values

    private final String googleClientId;
    private final String googleClientSecret;
    private final String monitoringPassword;
    private final String adminEmails;

    public SettingsCheck(@Value("${spring.security.oauth2.client.registration.google.client-id}") String googleClientId,
                         @Value("${spring.security.oauth2.client.registration.google.client-secret}") String googleClientSecret,
                         @Value("${app.monitoring.password:}") String monitoringPassword,
                         @Value("${app.admin-emails:}") String adminEmails) {
        this.googleClientId = googleClientId;
        this.googleClientSecret = googleClientSecret;
        this.monitoringPassword = monitoringPassword;
        this.adminEmails = adminEmails;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (NOT_SET.equals(googleClientId) || NOT_SET.equals(googleClientSecret)) {
            log.warn("GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are not set: \"Continue with Google\" will fail. "
                    + "Put them in .env (see .env.example) or in the server's environment variables.");
        }
        if (monitoringPassword.isBlank()) {
            log.info("MONITORING_PASSWORD is not set: /actuator/prometheus is closed for everyone.");
        }
        if (adminEmails.isBlank()) {
            log.info("ADMIN_EMAILS is not set: a first admin can't be created (fine once an admin exists).");
        }
    }
}
