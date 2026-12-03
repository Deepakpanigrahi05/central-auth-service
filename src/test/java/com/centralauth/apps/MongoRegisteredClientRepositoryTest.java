package com.centralauth.apps;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** How a stored app becomes what Spring Authorization Server checks during sign-in. */
class MongoRegisteredClientRepositoryTest {

    private final AppRepository apps = mock(AppRepository.class);
    private final MongoRegisteredClientRepository repository = new MongoRegisteredClientRepository(apps);

    private static App nutriscan(boolean enabled) {
        App app = new App();
        app.setId("id-1");
        app.setClientId("nutriscan-web");
        app.setName("NutriScan");
        app.setRedirectUris(List.of("http://127.0.0.1:5174/callback"));
        app.setPostLogoutRedirectUris(List.of("http://127.0.0.1:5174/"));
        app.setAccessTokenMinutes(30);
        app.setCreatedAt(Instant.parse("2026-12-03T10:00:00Z"));
        app.setEnabled(enabled);
        return app;
    }

    @Test
    void anAppBecomesABrowserClientWithPkce() {
        when(apps.findByClientId("nutriscan-web")).thenReturn(Optional.of(nutriscan(true)));

        RegisteredClient client = repository.findByClientId("nutriscan-web");

        assertThat(client.getId()).isEqualTo("id-1");
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(client.getRedirectUris()).containsExactly("http://127.0.0.1:5174/callback");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("http://127.0.0.1:5174/");
        assertThat(client.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(client.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(30));
    }

    @Test
    void disabledOrUnknownAppsCannotSignIn() {
        when(apps.findByClientId("nutriscan-web")).thenReturn(Optional.of(nutriscan(false)));
        when(apps.findByClientId("nope")).thenReturn(Optional.empty());

        assertThat(repository.findByClientId("nutriscan-web")).isNull();
        assertThat(repository.findByClientId("nope")).isNull();
    }
}
