package com.centralauth.config;

import com.centralauth.secrets.SecretBox;
import com.centralauth.secrets.SecretName;
import com.centralauth.secrets.SecretService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * At startup: clear messages for private settings that are missing, instead of a confusing error later
 * (e.g. Google answering 401 to a missing client secret). Secrets can be in MongoDB (set in the portal)
 * or in environment variables / .env (see .env.example).
 */
@Component
public class SettingsCheck implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SettingsCheck.class);
    static final String NOT_SET = "set-in-.env";   // default in application.yml for missing private values

    private final String googleClientId;
    private final SecretService secrets;
    private final SecretBox box;

    public SettingsCheck(@Value("${spring.security.oauth2.client.registration.google.client-id}") String googleClientId,
                         SecretService secrets, SecretBox box) {
        this.googleClientId = googleClientId;
        this.secrets = secrets;
        this.box = box;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!box.isAvailable()) {
            log.warn("SETTINGS_ENCRYPTION_KEY is not set: secrets can't be stored in MongoDB and the token signing key "
                    + "changes at every restart. Create one (32 random bytes, Base64) and set it as an environment variable.");
        }
        if (NOT_SET.equals(googleClientId) || secrets.value(SecretName.GOOGLE_CLIENT_SECRET).isEmpty()) {
            log.warn("Google client id or secret is not set: \"Continue with Google\" will fail. "
                    + "Set GOOGLE_CLIENT_ID, and the secret in the portal (Admin → Secrets) or GOOGLE_CLIENT_SECRET.");
        }
        if (secrets.value(SecretName.MONITORING_PASSWORD).isEmpty()) {
            log.info("No monitoring password: /actuator/prometheus is closed for everyone.");
        }
    }
}
