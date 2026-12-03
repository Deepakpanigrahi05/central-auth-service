package com.centralauth.apps;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Where Spring Authorization Server looks up apps during sign-in: now MongoDB instead of application.yml.
 * Read on every sign-in (no cache), so a new or changed app works straight away on every server.
 * A disabled or unknown app → null → Spring answers "invalid client".
 */
@Component
public class MongoRegisteredClientRepository implements RegisteredClientRepository {

    private final AppRepository apps;

    public MongoRegisteredClientRepository(AppRepository apps) {
        this.apps = apps;
    }

    @Override
    public RegisteredClient findByClientId(String clientId) {
        return apps.findByClientId(clientId).filter(App::isEnabled).map(MongoRegisteredClientRepository::toRegisteredClient).orElse(null);
    }

    @Override
    public RegisteredClient findById(String id) {
        return apps.findById(id).filter(App::isEnabled).map(MongoRegisteredClientRepository::toRegisteredClient).orElse(null);
    }

    /** Apps are added through AppService (admin API), not through Spring. */
    @Override
    public void save(RegisteredClient registeredClient) {
        throw new UnsupportedOperationException("Add apps in the Account portal (AppService), not here");
    }

    /** Our App → Spring's RegisteredClient: browser app, no secret, PKCE required, no consent screen. */
    static RegisteredClient toRegisteredClient(App app) {
        return RegisteredClient.withId(app.getId())
                .clientId(app.getClientId())
                .clientName(app.getName())
                .clientIdIssuedAt(app.getCreatedAt())
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUris(uris -> uris.addAll(app.getRedirectUris()))
                .postLogoutRedirectUris(uris -> uris.addAll(app.getPostLogoutRedirectUris()))
                .scopes(scopes -> scopes.addAll(app.getScopes()))
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(app.getAccessTokenMinutes())).build())
                .build();
    }
}
