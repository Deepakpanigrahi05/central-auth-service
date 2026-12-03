package com.centralauth.settings;

import com.centralauth.audit.AuditLog;
import org.junit.jupiter.api.Test;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Settings: first copy from the environment, the 30-second cache, validation and the audit log. */
class SettingsServiceTest {

    private final SettingsRepository repository = mock(SettingsRepository.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final MutableClock clock = new MutableClock();

    private static final AppSettings FROM_ENV = settings("invite", List.of("http://127.0.0.1:5173"));

    private static AppSettings settings(String mode, List<String> origins) {
        return new AppSettings(mode, List.of(), List.of("boss@example.com"), List.of("ROLE_USER", "ROLE_ADMIN"),
                origins, "http://127.0.0.1:5173", "", "", "", "");
    }

    private SettingsService service() {
        SettingsDefaults defaults = mock(SettingsDefaults.class);
        when(defaults.fromEnvironment()).thenReturn(FROM_ENV);
        when(repository.save(any())).thenAnswer(call -> call.getArgument(0));
        return new SettingsService(repository, defaults, audit, clock);
    }

    @Test
    void firstStartCopiesTheEnvironmentValuesIntoMongo() {
        when(repository.findById(StoredSettings.ID)).thenReturn(Optional.empty());

        AppSettings current = service().get();

        assertThat(current).isEqualTo(FROM_ENV);
        verify(repository).save(any(StoredSettings.class));
    }

    @Test
    void readsMongoAtMostEvery30Seconds() {
        when(repository.findById(StoredSettings.ID))
                .thenReturn(Optional.of(new StoredSettings(settings("open", List.of()), null, "u-admin")));
        SettingsService service = service();

        service.get();
        service.get();
        verify(repository, times(1)).findById(StoredSettings.ID);   // second call came from memory

        clock.advance(Duration.ofSeconds(31));
        service.get();
        verify(repository, times(2)).findById(StoredSettings.ID);   // another server may have changed it
    }

    @Test
    void adminChangeAppliesAtOnceAndIsAudited() {
        when(repository.findById(StoredSettings.ID)).thenReturn(Optional.of(new StoredSettings(FROM_ENV, null, "environment")));
        SettingsService service = service();

        StoredSettings saved = service.update(settings("open", List.of("https://nutriscan.example.com")), "u-admin");

        assertThat(saved.getUpdatedBy()).isEqualTo("u-admin");
        assertThat(service.get().signUpMode()).isEqualTo("open");
        verify(audit).record("u-admin", "settings.update", "changed signUpMode, corsAllowedOrigins");
    }

    @Test
    void invalidSettingsAreRefusedAndNothingIsSaved() {
        SettingsService service = service();
        AppSettings bad = new AppSettings("everyone", List.of(), List.of("not-an-email"), List.of("ROLE_USER"),
                List.of("https://app.example.com/"), "portal", "", "", "", "");

        assertThatThrownBy(() -> service.update(bad, "u-admin"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Sign-up mode must be invite, domains or open")
                .hasMessageContaining("Not an email: not-an-email")
                .hasMessageContaining("Roles must include ROLE_USER and ROLE_ADMIN")
                .hasMessageContaining("Not an origin: https://app.example.com/")
                .hasMessageContaining("Portal URL");
        verify(repository, never()).save(any());
        verify(audit, never()).record(any(), any(), any());
    }

    @Test
    void domainsModeNeedsADomain() {
        AppSettings noDomain = new AppSettings("domains", List.of(), List.of(), List.of("ROLE_USER", "ROLE_ADMIN"),
                List.of(), "https://portal.example.com", "", "", "", "");

        assertThatThrownBy(() -> service().update(noDomain, "u-admin"))
                .hasMessageContaining("needs at least one allowed domain");
    }

    @Test
    void twoAdminsSavingAtOnceGive409() {
        when(repository.findById(StoredSettings.ID)).thenReturn(Optional.of(new StoredSettings(FROM_ENV, null, "environment")));
        SettingsService service = service();
        when(repository.save(any())).thenThrow(new OptimisticLockingFailureException("version changed"));

        assertThatThrownBy(() -> service.update(settings("open", List.of()), "u-admin"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("409");
    }

    @Test
    void valuesAreTidiedUp() {
        AppSettings messy = new AppSettings(" Open ", null, List.of(" Boss@Example.com ", ""), List.of("role_user", "ROLE_ADMIN"),
                List.of("https://a.example.com", "https://a.example.com"), null, null, null, null, null);

        assertThat(messy.signUpMode()).isEqualTo("open");
        assertThat(messy.allowedDomains()).isEmpty();
        assertThat(messy.adminEmails()).containsExactly("boss@example.com");
        assertThat(messy.roles()).containsExactly("ROLE_USER", "ROLE_ADMIN");
        assertThat(messy.corsAllowedOrigins()).containsExactly("https://a.example.com");
        assertThat(messy.portalUrl()).isEmpty();
    }

    /** A clock the test can move forward. */
    static class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-03T10:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override public Instant instant() { return now; }
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
    }
}
