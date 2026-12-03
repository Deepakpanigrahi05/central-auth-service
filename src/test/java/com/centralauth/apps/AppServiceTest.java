package com.centralauth.apps;

import com.centralauth.audit.AuditLog;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Adding, changing and removing apps; what counts as a safe redirect URI; CORS origins. MongoDB is an in-memory list. */
class AppServiceTest {

    private final List<App> db = new ArrayList<>();
    private final AuditLog audit = mock(AuditLog.class);
    private final AppService service = new AppService(repository(), audit);

    private AppRepository repository() {
        AppRepository repository = mock(AppRepository.class);
        when(repository.save(any())).thenAnswer(call -> {
            App app = call.getArgument(0);
            if (app.getId() == null) app.setId(UUID.randomUUID().toString());
            db.removeIf(a -> a.getId().equals(app.getId()));
            db.add(app);
            return app;
        });
        when(repository.findByClientId(anyString())).thenAnswer(call ->
                db.stream().filter(a -> a.getClientId().equals(call.getArgument(0))).findFirst());
        when(repository.findByEnabledTrue()).thenAnswer(call -> db.stream().filter(App::isEnabled).toList());
        return repository;
    }

    private static AppRequest app(String clientId, String... redirectUris) {
        return new AppRequest(clientId, "My app", List.of(redirectUris), List.of(), null, null, null);
    }

    @Test
    void adminAddsABrowserApp() {
        App created = service.create(app("orders-web", "https://orders.example.com/callback"), "u-admin");

        assertThat(created.getId()).isNotNull();
        assertThat(created.getScopes()).containsExactly("openid", "profile", "email");   // defaults
        assertThat(created.getAccessTokenMinutes()).isEqualTo(30);
        assertThat(created.isEnabled()).isTrue();
        verify(audit).record(eq("u-admin"), eq("app.create"), startsWith("client=orders-web"));
    }

    @Test
    void localDevelopmentMustUse127001NotLocalhost() {
        service.create(app("dev-app", "http://127.0.0.1:5174/callback"), "u-admin");   // fine

        assertThatThrownBy(() -> service.create(app("dev-app-2", "http://localhost:5174/callback"), "u-admin"))
                .hasMessageContaining("must use https:// (http:// only for 127.0.0.1)");
    }

    @Test
    void unsafeRedirectUrisAreRefused() {
        assertThatThrownBy(() -> service.create(app("bad-app", "https://*.example.com/callback"), "u-admin"))
                .hasMessageContaining("must be a full address");
        assertThatThrownBy(() -> service.create(app("bad-app", "https://app.example.com/cb#x"), "u-admin"))
                .hasMessageContaining("may not contain #");
        assertThatThrownBy(() -> service.create(app("bad-app"), "u-admin"))
                .hasMessageContaining("At least one redirect URI");
        assertThatThrownBy(() -> service.create(app("Bad App!", "https://app.example.com/cb"), "u-admin"))
                .hasMessageContaining("Client id");
        verify(audit, never()).record(any(), any(), any());
    }

    @Test
    void clientIdsAreUnique() {
        service.create(app("orders-web", "https://orders.example.com/callback"), "u-admin");

        assertThatThrownBy(() -> service.create(app("orders-web", "https://other.example.com/callback"), "u-admin"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("409");
    }

    @Test
    void updateKeepsTheClientId() {
        service.create(app("orders-web", "https://orders.example.com/callback"), "u-admin");

        App changed = service.update("orders-web",
                new AppRequest("something-else", "Orders", List.of("https://new.example.com/callback"), List.of(), null, 15, false),
                "u-admin");

        assertThat(changed.getClientId()).isEqualTo("orders-web");
        assertThat(changed.getRedirectUris()).containsExactly("https://new.example.com/callback");
        assertThat(changed.getAccessTokenMinutes()).isEqualTo(15);
        assertThat(changed.isEnabled()).isFalse();
    }

    @Test
    void theAccountPortalCannotBeRemovedOrDisabled() {
        service.create(app(AppService.PORTAL_CLIENT_ID, "http://127.0.0.1:5173/callback"), "u-admin");

        assertThatThrownBy(() -> service.delete(AppService.PORTAL_CLIENT_ID, "u-admin"))
                .hasMessageContaining("can't be removed");
        assertThatThrownBy(() -> service.update(AppService.PORTAL_CLIENT_ID,
                new AppRequest(null, "Portal", List.of("http://127.0.0.1:5173/callback"), List.of(), null, null, false), "u-admin"))
                .hasMessageContaining("can't be disabled");
    }

    @Test
    void corsAllowsTheOriginsOfEnabledApps() {
        service.create(app("portal", "http://127.0.0.1:5173/callback"), "u-admin");
        service.create(new AppRequest("off-app", "Off", List.of("https://off.example.com/cb"), List.of(), null, null, false), "u-admin");

        assertThat(service.allowedOrigins()).containsExactly("http://127.0.0.1:5173");
    }

    @Test
    void unknownAppIs404() {
        assertThatThrownBy(() -> service.get("nope")).hasMessageContaining("404");
        assertThat(Optional.empty()).isEmpty();
    }
}
