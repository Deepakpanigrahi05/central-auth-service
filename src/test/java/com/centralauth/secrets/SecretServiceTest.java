package com.centralauth.secrets;

import com.centralauth.audit.AuditLog;
import com.centralauth.user.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.web.server.ResponseStatusException;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Secrets: password re-entry, stored encrypted, fallback to the environment, never shown. MongoDB is a map. */
class SecretServiceTest {

    private static final String ADMIN = "u-admin";
    private static final String PASSWORD = "admin-password";

    private final Map<String, StoredSecret> db = new HashMap<>();
    private final UserService users = mock(UserService.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final MockEnvironment environment = new MockEnvironment()
            .withProperty("spring.security.oauth2.client.registration.google.client-secret", "from-environment");

    private SecretService service(boolean withKey) {
        SecretRepository repository = mock(SecretRepository.class);
        when(repository.findById(anyString())).thenAnswer(call -> Optional.ofNullable(db.get((String) call.getArgument(0))));
        when(repository.save(any())).thenAnswer(call -> {
            StoredSecret s = call.getArgument(0);
            db.put(s.getName(), s);
            return s;
        });
        doAnswer(call -> db.remove((String) call.getArgument(0))).when(repository).deleteById(anyString());
        when(users.hasPassword(ADMIN)).thenReturn(true);
        when(users.passwordMatches(ADMIN, PASSWORD)).thenReturn(true);
        SecretBox box = new SecretBox(withKey ? Base64.getEncoder().encodeToString(new byte[32]) : "");
        return new SecretService(repository, box, users, audit, environment);
    }

    @Test
    void usesTheEnvironmentUntilAnAdminSetsOne() {
        SecretService secrets = service(true);
        assertThat(secrets.value(SecretName.GOOGLE_CLIENT_SECRET)).contains("from-environment");
        assertThat(secrets.value(SecretName.MONITORING_PASSWORD)).isEmpty();

        secrets.set(SecretName.GOOGLE_CLIENT_SECRET, "GOCSPX-from-portal", ADMIN, PASSWORD);

        assertThat(secrets.value(SecretName.GOOGLE_CLIENT_SECRET)).contains("GOCSPX-from-portal");
        assertThat(db.get("google-client-secret").getCiphertext()).doesNotContain("GOCSPX");   // encrypted in MongoDB
        verify(audit).record(ADMIN, "secret.set", "name=google-client-secret");               // no value in the log
    }

    @Test
    void statusNeverContainsTheValue() {
        SecretService secrets = service(true);
        secrets.set(SecretName.MONITORING_PASSWORD, "a-long-monitoring-password-1234", ADMIN, PASSWORD);

        SecretService.SecretStatus status = secrets.statuses().stream()
                .filter(s -> s.name().equals("monitoring-password")).findFirst().orElseThrow();

        assertThat(status.set()).isTrue();
        assertThat(status.source()).isEqualTo("database");
        assertThat(status.hint()).isEqualTo("…1234");
        assertThat(status.toString()).doesNotContain("a-long-monitoring-password");
    }

    @Test
    void wrongPasswordIsRefusedAndAudited() {
        SecretService secrets = service(true);

        assertThatThrownBy(() -> secrets.set(SecretName.GOOGLE_CLIENT_SECRET, "GOCSPX-x1234", ADMIN, "guess"))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("403");
        assertThat(db).isEmpty();
        verify(audit).record(ADMIN, "secret.denied", "name=google-client-secret reason=wrong_password");
    }

    @Test
    void adminWithoutPasswordIsToldToSetOne() {
        SecretService secrets = service(true);
        when(users.hasPassword("u-google-admin")).thenReturn(false);

        assertThatThrownBy(() -> secrets.set(SecretName.GOOGLE_CLIENT_SECRET, "GOCSPX-x1234", "u-google-admin", "x"))
                .hasMessageContaining("Set a password on your profile first");
    }

    @Test
    void withoutEncryptionKeyNothingIsStored() {
        SecretService secrets = service(false);

        assertThatThrownBy(() -> secrets.set(SecretName.GOOGLE_CLIENT_SECRET, "GOCSPX-x1234", ADMIN, PASSWORD))
                .hasMessageContaining("SETTINGS_ENCRYPTION_KEY is not set");
        assertThat(db).isEmpty();
    }

    @Test
    void tooShortIsRefused() {
        assertThatThrownBy(() -> service(true).set(SecretName.MONITORING_PASSWORD, "short", ADMIN, PASSWORD))
                .hasMessageContaining("at least 16 characters");
    }

    @Test
    void clearingGoesBackToTheEnvironment() {
        SecretService secrets = service(true);
        secrets.set(SecretName.GOOGLE_CLIENT_SECRET, "GOCSPX-from-portal", ADMIN, PASSWORD);

        secrets.clear(SecretName.GOOGLE_CLIENT_SECRET, ADMIN, PASSWORD);

        assertThat(secrets.value(SecretName.GOOGLE_CLIENT_SECRET)).contains("from-environment");
        verify(audit, never()).record(any(), any(), org.mockito.ArgumentMatchers.contains("GOCSPX"));
    }
}
