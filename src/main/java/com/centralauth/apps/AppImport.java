package com.centralauth.apps;

import com.centralauth.audit.AuditLog;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.security.oauth2.server.servlet.OAuth2AuthorizationServerProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Map;

/**
 * First start only: copies the apps listed in application.yml
 * (spring.security.oauth2.authorizationserver.client.*) into MongoDB.
 * When the collection already has apps, it does nothing: from then on admins manage apps in the portal.
 * Only browser apps (client-authentication-methods: none) are copied.
 */
@Component
public class AppImport implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AppImport.class);
    static final String PREFIX = "spring.security.oauth2.authorizationserver.client";

    private final AppRepository repository;
    private final Environment environment;
    private final AuditLog audit;

    public AppImport(AppRepository repository, Environment environment, AuditLog audit) {
        this.repository = repository;
        this.environment = environment;
        this.audit = audit;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            if (repository.count() > 0) return;
        } catch (DataAccessException e) {
            log.warn("Could not check the apps in MongoDB, nothing imported: {}", e.getMessage());
            return;
        }

        Map<String, OAuth2AuthorizationServerProperties.Client> clients = Binder.get(environment)
                .bind(PREFIX, Bindable.mapOf(String.class, OAuth2AuthorizationServerProperties.Client.class))
                .orElse(Map.of());

        clients.forEach((key, client) -> {
            var registration = client.getRegistration();
            if (!registration.getClientAuthenticationMethods().contains("none")) {
                log.warn("App {} has a client secret: not imported (server-side apps come later)", key);
                return;
            }
            App app = new App();
            app.setClientId(registration.getClientId() != null ? registration.getClientId() : key);
            app.setName(registration.getClientName() != null ? registration.getClientName() : key);
            app.setRedirectUris(new ArrayList<>(registration.getRedirectUris()));
            app.setPostLogoutRedirectUris(new ArrayList<>(registration.getPostLogoutRedirectUris()));
            app.setScopes(new ArrayList<>(registration.getScopes()));
            app.setAccessTokenMinutes((int) Math.max(5, client.getToken().getAccessTokenTimeToLive().toMinutes()));
            app.setCreatedAt(Instant.now());
            app.setUpdatedAt(Instant.now());
            app.setUpdatedBy("application.yml");
            repository.save(app);
            log.info("Imported app {} from application.yml into MongoDB", app.getClientId());
        });
        if (!clients.isEmpty()) {
            audit.record("system", "app.import", "imported " + clients.keySet() + " from application.yml");
        }
    }
}
