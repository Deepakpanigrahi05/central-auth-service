package com.centralauth.apps;

import com.centralauth.audit.AuditLog;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** First start: the apps in application.yml are copied into MongoDB, and only then. */
class AppImportTest {

    private final AppRepository repository = mock(AppRepository.class);

    private static MockEnvironment yaml() {
        String swagger = AppImport.PREFIX + ".swagger-ui.";
        String server = AppImport.PREFIX + ".orders-server.";
        return new MockEnvironment()
                .withProperty(swagger + "registration.client-id", "swagger-ui")
                .withProperty(swagger + "registration.client-authentication-methods", "none")
                .withProperty(swagger + "registration.authorization-grant-types", "authorization_code")
                .withProperty(swagger + "registration.redirect-uris", "http://127.0.0.1:8081/swagger-ui/oauth2-redirect.html")
                .withProperty(swagger + "registration.scopes", "openid,profile,email")
                .withProperty(swagger + "token.access-token-time-to-live", "30m")
                .withProperty(server + "registration.client-id", "orders-server")
                .withProperty(server + "registration.client-secret", "{noop}secret")
                .withProperty(server + "registration.client-authentication-methods", "client_secret_basic")
                .withProperty(server + "registration.authorization-grant-types", "authorization_code")
                .withProperty(server + "registration.redirect-uris", "https://orders.example.com/cb");
    }

    @Test
    void copiesTheBrowserAppsOnFirstStart() throws Exception {
        when(repository.count()).thenReturn(0L);

        new AppImport(repository, yaml(), mock(AuditLog.class)).run(null);

        ArgumentCaptor<App> saved = ArgumentCaptor.forClass(App.class);
        verify(repository, times(1)).save(saved.capture());   // the server app with a secret is skipped
        App app = saved.getValue();
        assertThat(app.getClientId()).isEqualTo("swagger-ui");
        assertThat(app.getRedirectUris()).containsExactly("http://127.0.0.1:8081/swagger-ui/oauth2-redirect.html");
        assertThat(app.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
        assertThat(app.getAccessTokenMinutes()).isEqualTo(30);
        assertThat(app.getUpdatedBy()).isEqualTo("application.yml");
        assertThat(List.of(app.isEnabled())).containsExactly(true);
    }

    @Test
    void doesNothingWhenAppsExist() throws Exception {
        when(repository.count()).thenReturn(3L);

        new AppImport(repository, yaml(), mock(AuditLog.class)).run(null);

        verify(repository, never()).save(any());
    }
}
