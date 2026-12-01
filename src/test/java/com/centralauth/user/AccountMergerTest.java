package com.centralauth.user;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** The one-time merge of users that share an email (UserDataMigration). */
class AccountMergerTest {

    private User user(String id, String provider, boolean verified, Set<String> roles, Instant lastLogin, String password) {
        User u = new User();
        u.setId(id);
        u.setEmail("deepak@example.com");
        u.setEmailVerified(verified);
        u.getIdentities().add(new LinkedIdentity(provider, provider + "-sub", verified));
        u.setRoles(roles);
        u.setLastLoginAt(lastLogin);
        u.setCreatedAt(Instant.parse("2026-12-01T00:00:00Z").plusSeconds(id.hashCode() % 100));
        u.setPasswordHash(password);
        return u;
    }

    @Test
    void localPlusVerifiedBecomesTheVerifiedUserWithoutPassword() {
        User local = user("local-1", "local", false, Set.of("ROLE_USER"), null, "$2a$hash");
        User verified = user("kc-1", "google", true, Set.of("ROLE_USER", "ROLE_ADMIN"), Instant.now(), null);

        AccountMerger.Result result = AccountMerger.merge(List.of(local, verified));

        assertThat(result.keep().getId()).isEqualTo("kc-1");
        assertThat(result.keep().getProviders()).containsExactly("google");
        assertThat(result.keep().getPasswordHash()).isNull();
        assertThat(result.keep().getRoles()).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        assertThat(result.remove()).extracting(User::getId).containsExactly("local-1");
    }

    @Test
    void twoVerifiedUsersAreJoinedWithAllSignInMethodsAndRoles() {
        User google = user("g-1", "google", true, Set.of("ROLE_USER"), Instant.now().minusSeconds(60), null);
        User other = user("kc-1", "other", true, Set.of("ROLE_USER", "ROLE_ADMIN"), Instant.now(), null);

        AccountMerger.Result result = AccountMerger.merge(List.of(google, other));

        assertThat(result.keep().getId()).isEqualTo("kc-1");          // most recently used
        assertThat(result.keep().getProviders()).containsExactlyInAnyOrder("other", "google");
        assertThat(result.keep().getRoles()).contains("ROLE_ADMIN");
    }
}
