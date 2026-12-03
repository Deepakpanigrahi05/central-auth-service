package com.centralauth.user;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.centralauth.monitoring.AuthEvents;
import com.centralauth.settings.AppSettings;
import com.centralauth.settings.SettingsService;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Sign-up policy, account linking, first admin and role changes. The repository is an in-memory list. */
class UserServiceTest {

    private static final String ADMIN_EMAIL = "boss@example.com";

    private final List<User> db = new ArrayList<>();
    private final SimpleMeterRegistry meters = new SimpleMeterRegistry();   // metrics, checked in tests
    private final AuthEvents events = new AuthEvents(meters);

    private UserService service(String signUpMode, String... allowedDomains) {
        UserRepository repository = mock(UserRepository.class);
        when(repository.save(any())).thenAnswer(call -> {
            User u = call.getArgument(0);
            if (u.getId() == null) u.setId(UUID.randomUUID().toString());
            db.removeIf(x -> x.getId().equals(u.getId()));
            db.add(u);
            return u;
        });
        when(repository.findByEmail(any())).thenAnswer(call ->
                db.stream().filter(u -> call.getArgument(0).equals(u.getEmail())).findFirst());
        when(repository.findById(anyString())).thenAnswer(call ->
                db.stream().filter(u -> u.getId().equals(call.getArgument(0))).findFirst());
        when(repository.findByIdentity(anyString(), anyString())).thenAnswer(call -> db.stream()
                .filter(u -> u.getIdentities().stream().anyMatch(i ->
                        i.getProvider().equals(call.getArgument(0)) && i.getSubject().equals(call.getArgument(1))))
                .findFirst());
        when(repository.countWithRole(anyString())).thenAnswer(call ->
                db.stream().filter(u -> u.getRoles().contains((String) call.getArgument(0))).count());
        return new UserService(repository, new BCryptPasswordEncoder(4),
                settings(signUpMode, List.of(ADMIN_EMAIL), List.of(allowedDomains)), events);
    }

    /** Settings as an admin would have saved them in the portal. */
    private static SettingsService settings(String signUpMode, List<String> adminEmails, List<String> allowedDomains) {
        SettingsService settings = mock(SettingsService.class);
        when(settings.get()).thenReturn(new AppSettings(signUpMode, allowedDomains, adminEmails,
                List.of("ROLE_USER", "ROLE_ADMIN"), List.of(), "http://127.0.0.1:5173", "", "", "", ""));
        return settings;
    }

    private static ProviderLogin google(String sub, String email, boolean verified) {
        return new ProviderLogin("google", sub, email, verified, "Name", "https://pic");
    }

    private static int status(Throwable e) {
        return ((ResponseStatusException) e).getStatusCode().value();
    }

    // ---------------------------------------------------------------- sign-up policy

    @Test
    void inviteModeRefusesStrangers() {
        UserService users = service("invite");

        assertThatThrownBy(() -> users.registerLocal("X", "stranger@example.com", "Password123"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
        assertThatThrownBy(() -> users.loginWithProvider(google("g-x", "stranger@gmail.com", true)))
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
        assertThat(db).isEmpty();
    }

    @Test
    void invitedEmailCanSignUpWithPasswordOrGoogle() {
        UserService users = service("invite");
        users.invite("admin-1", "Jane@Example.com");
        users.invite("admin-1", "ravi@gmail.com");

        User jane = users.registerLocal("Jane", "jane@example.com", "Password123");
        User ravi = users.loginWithProvider(google("g-ravi", "ravi@gmail.com", true));

        assertThat(jane.getProviders()).containsExactly("local");
        assertThat(ravi.getProviders()).containsExactly("google");
        assertThat(jane.getRoles()).containsExactly("ROLE_USER");
        assertThat(users.findLocalUser("jane@example.com")).isPresent();
    }

    @Test
    void domainsModeAllowsOnlyThoseDomains() {
        UserService users = service("domains", "mycompany.com");

        assertThat(users.registerLocal("A", "a@mycompany.com", "Password123").getEmail()).isEqualTo("a@mycompany.com");
        assertThatThrownBy(() -> users.registerLocal("B", "b@gmail.com", "Password123"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
    }

    @Test
    void openModeAllowsAnyoneAsNormalUser() {
        User user = service("open").loginWithProvider(google("g-1", "anyone@gmail.com", true));

        assertThat(user.getRoles()).containsExactly("ROLE_USER");
    }

    // ---------------------------------------------------------------- first admin

    @Test
    void adminEmailBecomesAdminOnlyWithVerifiedGoogleSignIn() {
        UserService users = service("invite");

        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));

        assertThat(boss.getRoles()).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }

    @Test
    void adminEmailWithPasswordSignUpIsNotAdmin() {
        UserService users = service("invite");

        User squatter = users.registerLocal("Not the boss", ADMIN_EMAIL, "Password123");

        assertThat(squatter.getRoles()).containsExactly("ROLE_USER");   // unverified email: no admin
    }

    @Test
    void adminEmailsOnlyWorkWhileThereIsNoAdmin() {
        UserService users = service("open");
        users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));                  // first admin

        User other = new UserService(mockedRepository(), new BCryptPasswordEncoder(4),
                settings("open", List.of("other@gmail.com"), List.of()), events)
                .loginWithProvider(google("g-2", "other@gmail.com", true));

        assertThat(other.getRoles()).containsExactly("ROLE_USER");     // an admin already exists
    }

    private UserRepository mockedRepository() {
        UserRepository repository = mock(UserRepository.class);
        when(repository.save(any())).thenAnswer(call -> {
            User u = call.getArgument(0);
            if (u.getId() == null) u.setId(UUID.randomUUID().toString());
            db.removeIf(x -> x.getId().equals(u.getId()));
            db.add(u);
            return u;
        });
        when(repository.findByEmail(any())).thenAnswer(call ->
                db.stream().filter(u -> call.getArgument(0).equals(u.getEmail())).findFirst());
        when(repository.findByIdentity(anyString(), anyString())).thenAnswer(call -> java.util.Optional.empty());
        when(repository.countWithRole(anyString())).thenAnswer(call ->
                db.stream().filter(u -> u.getRoles().contains((String) call.getArgument(0))).count());
        return repository;
    }

    // ---------------------------------------------------------------- account linking

    @Test
    void verifiedGoogleSignInLinksToTheExistingVerifiedUserAndKeepsRoles() {
        UserService users = service("open");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));
        boss.getIdentities().clear();                                   // e.g. a former Keycloak-only user

        User again = users.loginWithProvider(google("g-boss-2", ADMIN_EMAIL, true));

        assertThat(again.getId()).isEqualTo(boss.getId());
        assertThat(again.getRoles()).contains("ROLE_ADMIN");
        assertThat(db).hasSize(1);
    }

    @Test
    void verifiedGoogleSignInClaimsAnUnverifiedPasswordAccount() {
        UserService users = service("open");
        users.registerLocal("Attacker", "deepak@example.com", "attacker-pass");

        User owner = users.loginWithProvider(google("g-1", "deepak@example.com", true));

        assertThat(owner.getProviders()).containsExactly("google");
        assertThat(owner.getPasswordHash()).isNull();
        assertThat(users.findLocalUser("deepak@example.com")).isEmpty();
    }

    @Test
    void passwordSignUpCannotTakeOverAnExistingAccount() {
        UserService users = service("open");
        users.loginWithProvider(google("g-1", "deepak@example.com", true));

        assertThatThrownBy(() -> users.registerLocal("X", "deepak@example.com", "Password123"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(409))
                .hasMessageContaining("Google");
    }

    // ---------------------------------------------------------------- role changes

    @Test
    void adminCanGiveAndRemoveAdminRole() {
        UserService users = service("open");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));
        User jane = users.loginWithProvider(google("g-jane", "jane@gmail.com", true));

        assertThat(users.changeRoles(boss.getId(), jane.getId(), Set.of("ROLE_ADMIN")).getRoles())
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");      // ROLE_USER is always kept
        assertThat(users.changeRoles(boss.getId(), jane.getId(), Set.of()).getRoles())
                .containsExactly("ROLE_USER");
    }

    @Test
    void adminCannotRemoveOwnAdminRole() {
        UserService users = service("open");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));

        assertThatThrownBy(() -> users.changeRoles(boss.getId(), boss.getId(), Set.of("ROLE_USER")))
                .hasMessageContaining("your own admin role");
    }

    @Test
    void lastAdminCannotLoseTheRole() {
        UserService users = service("open");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));
        User jane = users.loginWithProvider(google("g-jane", "jane@gmail.com", true));
        users.changeRoles(boss.getId(), jane.getId(), Set.of("ROLE_ADMIN"));   // two admins
        users.changeRoles(jane.getId(), boss.getId(), Set.of("ROLE_USER"));    // fine: jane is still admin

        assertThatThrownBy(() -> users.changeRoles(boss.getId(), jane.getId(), Set.of("ROLE_USER")))
                .hasMessageContaining("last admin");                           // jane is the only admin left
    }

    @Test
    void unknownRolesAndPendingInvitesAreRefused() {
        UserService users = service("invite");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));
        User invited = users.invite(boss.getId(), "new@example.com");

        assertThatThrownBy(() -> users.changeRoles(boss.getId(), invited.getId(), Set.of("ROLE_ADMIN")))
                .hasMessageContaining("not signed in yet");                    // invitations start as ROLE_USER

        User signedIn = users.loginWithProvider(google("g-new", "new@example.com", true));
        assertThat(signedIn.getId()).isEqualTo(invited.getId());
        assertThatThrownBy(() -> users.changeRoles(boss.getId(), signedIn.getId(), Set.of("ROLE_GOD")))
                .hasMessageContaining("Unknown role");
    }

    // ---------------------------------------------------------------- set / change password

    @Test
    void googleUserSetsAPasswordAndCanThenSignInWithIt() {
        UserService users = service("open");
        User deepak = users.loginWithProvider(google("g-1", "deepak@gmail.com", true));

        users.setPassword(deepak.getId(), null, "MyNewPassword1");     // no current password needed

        User after = users.findLocalUser("deepak@gmail.com").orElseThrow();
        assertThat(after.getId()).isEqualTo(deepak.getId());           // same user, same roles
        assertThat(after.getProviders()).containsExactlyInAnyOrder("google", "local");
        assertThat(new BCryptPasswordEncoder().matches("MyNewPassword1", after.getPasswordHash())).isTrue();
        assertThat(after.isEmailVerified()).isTrue();                  // still verified: Google proved it
    }

    @Test
    void changingAPasswordNeedsTheCurrentOne() {
        UserService users = service("open");
        User jane = users.registerLocal("Jane", "jane@example.com", "OldPassword1");

        assertThatThrownBy(() -> users.setPassword(jane.getId(), null, "NewPassword1"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(400)).hasMessageContaining("current password");
        assertThatThrownBy(() -> users.setPassword(jane.getId(), "wrong-one", "NewPassword1"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(400));

        users.setPassword(jane.getId(), "OldPassword1", "NewPassword1");
        assertThat(new BCryptPasswordEncoder().matches("NewPassword1", jane.getPasswordHash())).isTrue();
        assertThat(jane.getProviders()).containsExactly("local");      // no second "local" method
    }

    @Test
    void newPasswordMustBeLongEnough() {
        UserService users = service("open");
        User deepak = users.loginWithProvider(google("g-1", "deepak@gmail.com", true));

        assertThatThrownBy(() -> users.setPassword(deepak.getId(), null, "short"))
                .satisfies(e -> assertThat(status(e)).isEqualTo(400));
        assertThat(deepak.getPasswordHash()).isNull();
    }

    @Test
    void googleUserWithPasswordStaysLinkedOnTheNextGoogleSignIn() {
        UserService users = service("open");
        User deepak = users.loginWithProvider(google("g-1", "deepak@gmail.com", true));
        users.setPassword(deepak.getId(), null, "MyNewPassword1");

        User again = users.loginWithProvider(google("g-1", "deepak@gmail.com", true));

        assertThat(again.getProviders()).containsExactlyInAnyOrder("google", "local");   // password is kept
        assertThat(users.findLocalUser("deepak@gmail.com")).isPresent();
    }

    // ---------------------------------------------------------------- metrics and audit log

    private double count(String name, String... tags) {
        var counter = meters.find(name).tags(tags).counter();
        return counter == null ? 0 : counter.count();
    }

    @Test
    void signUpsAndAdminActionsAreCounted() {
        UserService users = service("invite");
        User boss = users.loginWithProvider(google("g-boss", ADMIN_EMAIL, true));
        assertThatThrownBy(() -> users.registerLocal("X", "stranger@example.com", "Password123"));
        users.invite(boss.getId(), "jane@example.com");
        User jane = users.registerLocal("Jane", "jane@example.com", "Password123");
        users.changeRoles(boss.getId(), jane.getId(), Set.of("ROLE_ADMIN"));

        assertThat(count("auth.signup", "method", "google", "result", "created")).isEqualTo(1);
        assertThat(count("auth.signup", "method", "local", "result", "refused")).isEqualTo(1);
        assertThat(count("auth.signup", "method", "local", "result", "created")).isEqualTo(1);
        assertThat(count("auth.admin.actions", "action", "invite")).isEqualTo(1);
        assertThat(count("auth.admin.actions", "action", "role_change")).isEqualTo(1);
    }

    @Test
    void auditLogNeverContainsPasswords() {
        Logger auditLogger = (Logger) LoggerFactory.getLogger("AUDIT");
        ListAppender<ILoggingEvent> lines = new ListAppender<>();
        lines.start();
        auditLogger.addAppender(lines);
        try {
            UserService users = service("open");
            User jane = users.registerLocal("Jane", "jane@example.com", "Secret-Password-1");
            assertThatThrownBy(() -> users.setPassword(jane.getId(), "Wrong-Password-9", "Secret-Password-2"));
            users.setPassword(jane.getId(), "Secret-Password-1", "Secret-Password-2");
        } finally {
            auditLogger.detachAppender(lines);
        }

        assertThat(lines.list).extracting(ILoggingEvent::getFormattedMessage)
                .anyMatch(line -> line.startsWith("password.change user="))
                .anyMatch(line -> line.startsWith("password.change.failure"))
                .noneMatch(line -> line.contains("Password-"));                       // no password, right or wrong
        assertThat(count("auth.password.changes", "type", "change", "result", "failure")).isEqualTo(1);
    }
}
