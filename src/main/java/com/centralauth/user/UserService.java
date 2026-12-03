package com.centralauth.user;

import com.centralauth.monitoring.AuthEvents;
import com.centralauth.settings.AppSettings;
import com.centralauth.settings.SettingsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Users: sign-up, sign-in, account linking, invitations and roles. Roles live only in MongoDB.
 *
 * Account linking (protects against someone registering YOUR email first):
 *  - A known sign-in method → that user.
 *  - A Google sign-in whose verified email already belongs to a user → linked to that user.
 *    If nobody had verified that email before, the old sign-in methods and password are removed.
 *  - An email + password sign-up with an existing email → refused (except an unused invitation).
 *
 * Who may sign up (settings: signUpMode, changed by admins in the portal, see SettingsService):
 *  - invite:  only emails an admin invited (and the bootstrap admin emails)
 *  - domains: only emails ending in one of the allowed domains (or invited)
 *  - open:    anyone
 *
 * First admin: an email in the adminEmails setting gets ROLE_ADMIN when it signs in with a VERIFIED email
 * (Google), and only while there is no admin yet. After that, admins manage roles in the portal.
 */
@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    public static final String LOCAL = "local";
    public static final String ROLE_USER = "ROLE_USER";
    public static final String ROLE_ADMIN = "ROLE_ADMIN";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final SettingsService settings;   // read on every use, so admin changes apply at once
    private final AuthEvents events;          // metrics + audit log

    public UserService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       SettingsService settings,
                       AuthEvents events) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.settings = settings;
        this.events = events;
    }

    // ------------------------------------------------------------------ sign-in and sign-up

    /** "Continue with Google" (token already verified by Spring). Finds, links or creates the user. */
    public User loginWithProvider(ProviderLogin login) {
        String email = clean(login.email());

        // 1. Known sign-in method → same user as before
        Optional<User> known = userRepository.findByIdentity(login.provider(), login.subject());
        if (known.isPresent()) {
            User user = known.get();
            if (login.emailVerified()) user.setEmailVerified(true);
            return save(user, login);
        }

        // 2. New sign-in method for an email we already know → link, but only if the email is verified
        Optional<User> sameEmail = email == null ? Optional.empty() : userRepository.findByEmail(email);
        if (sameEmail.isPresent()) {
            if (!login.emailVerified()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "This email already belongs to another account. Sign in the way you signed up.");
            }
            User user = sameEmail.get();
            if (!user.isEmailVerified() && !user.getIdentities().isEmpty()) {
                log.warn("Verified {} sign-in claims {}: removing its unverified sign-in methods {}",
                        login.provider(), email, user.getProviders());
                user.getIdentities().clear();
                user.setPasswordHash(null);
                user.setRoles(new HashSet<>(Set.of(ROLE_USER)));
            }
            user.getIdentities().add(new LinkedIdentity(login.provider(), login.subject(), true));
            user.setEmailVerified(true);
            log.info("Linked {} sign-in to user {} ({})", login.provider(), user.getId(), email);
            return save(user, login);
        }

        // 3. A new person: only if sign-up is allowed for this email
        checkSignUpAllowed(login.provider(), email);
        User user = new User();
        user.setEmail(email);
        user.setEmailVerified(login.emailVerified());
        user.getIdentities().add(new LinkedIdentity(login.provider(), login.subject(), login.emailVerified()));
        user.setRoles(new HashSet<>(Set.of(ROLE_USER)));
        user.setCreatedAt(Instant.now());
        events.signUp(login.provider(), "created", email);
        return save(user, login);
    }

    /** Sign-up with email + password. 400 for bad input, 403 if sign-up is not allowed, 409 if the email is used. */
    public User registerLocal(String name, String email, String password) {
        if (email == null || email.isBlank() || !email.contains("@")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Please enter a valid email");
        }
        if (password == null || password.length() < 8) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at least 8 characters");
        }

        String cleanEmail = clean(email);
        User user = userRepository.findByEmail(cleanEmail).orElse(null);
        if (user != null && !(user.isPendingInvite() && !user.isEmailVerified())) {
            String message = user.hasProvider(LOCAL) || user.getIdentities().isEmpty()
                    ? "This email is already registered. Please sign in."
                    : "This email is already registered with " + labels(user) + ". Please sign in with " + labels(user)
                      + ". You can add a password on your profile page.";
            throw new ResponseStatusException(HttpStatus.CONFLICT, message);
        }
        if (user == null) {
            checkSignUpAllowed(LOCAL, cleanEmail);
            user = new User();
            user.setEmail(cleanEmail);
            user.setCreatedAt(Instant.now());
        }

        // A new user, or an invitation used for the first time: always starts as ROLE_USER
        user.setEmailVerified(false);                              // no confirmation email is sent yet
        user.getIdentities().add(new LinkedIdentity(LOCAL, cleanEmail, false));
        user.setName(name == null || name.isBlank() ? cleanEmail : name.trim());
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setRoles(new HashSet<>(Set.of(ROLE_USER)));
        events.signUp(LOCAL, "created", cleanEmail);
        return userRepository.save(user);
    }

    /** The user who can sign in with this email + a password (Spring Security checks the password). */
    public Optional<User> findLocalUser(String email) {
        return userRepository.findByEmail(clean(email))
                .filter(u -> u.hasProvider(LOCAL) && u.getPasswordHash() != null);
    }

    /**
     * Sets or changes the password of the SIGNED-IN user (never someone else's).
     *  - No password yet (e.g. signed up with Google): the sign-in already proved who they are,
     *    so a new password is enough. The user can then also sign in with email + password.
     *  - Has a password: the current password is needed, so a forgotten open session can't be used to lock the owner out.
     */
    public User setPassword(String userId, String currentPassword, String newPassword) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
        if (newPassword == null || newPassword.length() < 8) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at least 8 characters");
        }
        if (user.getEmail() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Your account has no email, so a password can't be used");
        }

        boolean change = user.getPasswordHash() != null;
        if (change && (currentPassword == null || !passwordEncoder.matches(currentPassword, user.getPasswordHash()))) {
            events.passwordChanged(userId, "change", false);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Your current password is not correct");
        }

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        if (!user.hasProvider(LOCAL)) {
            user.getIdentities().add(new LinkedIdentity(LOCAL, user.getEmail(), false));   // email + password sign-in
        }
        events.passwordChanged(userId, change ? "change" : "set", true);
        return userRepository.save(user);
    }

    /** Remembers the time of a successful email + password sign-in. */
    public void recordLogin(String userId) {
        userRepository.findById(userId).ifPresent(user -> {
            user.setLastLoginAt(Instant.now());
            userRepository.save(user);
        });
    }

    // ------------------------------------------------------------------ admin actions

    /** Admin invites an email (needed when app.signup.mode = invite). 409 if the email already exists. */
    public User invite(String adminId, String email) {
        String cleanEmail = clean(email);
        if (cleanEmail == null || !cleanEmail.contains("@")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Please enter a valid email");
        }
        if (userRepository.findByEmail(cleanEmail).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This email already has an account or an invitation");
        }
        User user = new User();
        user.setEmail(cleanEmail);
        user.setRoles(new HashSet<>(Set.of(ROLE_USER)));
        user.setCreatedAt(Instant.now());
        user.setInvitedAt(Instant.now());
        user.setInvitedBy(adminId);
        User saved = userRepository.save(user);
        events.adminAction("invite", adminId, saved.getId(), "email=" + cleanEmail);
        return saved;
    }

    /**
     * Admin changes a user's roles. ROLE_USER is always kept. Refused (400) when:
     * a role is unknown, admins would remove their own admin role, the last admin would lose it,
     * or the user has not signed in yet (invitations always start as ROLE_USER).
     */
    public User changeRoles(String adminId, String userId, Set<String> requested) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
        Set<String> roles = new HashSet<>(requested == null ? Set.of() : requested);
        roles.add(ROLE_USER);
        Set<String> availableRoles = getAvailableRoles();

        if (!availableRoles.containsAll(roles)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown role. Available roles: " + availableRoles);
        }
        if (user.isPendingInvite()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This user has not signed in yet");
        }
        boolean removesAdmin = user.getRoles().contains(ROLE_ADMIN) && !roles.contains(ROLE_ADMIN);
        if (removesAdmin && userId.equals(adminId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot remove your own admin role");
        }
        if (removesAdmin && userRepository.countWithRole(ROLE_ADMIN) <= 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The last admin cannot lose the admin role");
        }

        events.adminAction("role_change", adminId, userId, "roles=" + user.getRoles() + " -> " + roles);
        user.setRoles(roles);
        return userRepository.save(user);
    }

    public Set<String> getAvailableRoles() {
        return new LinkedHashSet<>(settings.get().roles());
    }

    /** True when this user has a password (Google-only users don't). */
    public boolean hasPassword(String userId) {
        return userRepository.findById(userId).map(u -> u.getPasswordHash() != null).orElse(false);
    }

    /** Re-authentication for sensitive actions (changing secrets): is this the user's current password? */
    public boolean passwordMatches(String userId, String password) {
        if (password == null || password.isEmpty()) return false;
        return userRepository.findById(userId)
                .map(User::getPasswordHash)
                .map(hash -> passwordEncoder.matches(password, hash))
                .orElse(false);
    }

    public Optional<User> findById(String id) {
        return userRepository.findById(id);
    }

    public List<User> findAll() {
        return userRepository.findAll();
    }

    /** Admin removes a user (or cancels an invitation). The removed user gets no new tokens (see TokenClaims). */
    public void removeUser(String adminId, String id) {
        userRepository.deleteById(id);
        events.adminAction("remove_user", adminId, id, "");
    }

    // ------------------------------------------------------------------ helpers

    /** 403 when this email may not create a new account (see the signUpMode setting). */
    private void checkSignUpAllowed(String method, String email) {
        AppSettings current = settings.get();
        List<String> allowedDomains = current.allowedDomains();
        if (email != null && current.adminEmails().contains(email)) return;  // the bootstrap admin can always sign up
        String refused = switch (current.signUpMode()) {
            case "open" -> null;
            case "domains" -> allowedDomains.contains(email == null ? "" : email.substring(email.indexOf('@') + 1))
                    ? null
                    : "Sign-up is only open to " + String.join(", ", allowedDomains) + " addresses.";
            default -> "Sign-up is by invitation only. Ask an administrator to invite you.";
        };
        if (refused != null) {
            events.signUp(method, "refused", email);
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, refused);
        }
    }

    /** Updates name and picture from the provider, applies the bootstrap admin rule, then saves. */
    private User save(User user, ProviderLogin login) {
        if (login.name() != null && !login.name().isBlank()) user.setName(login.name());
        if (login.pictureUrl() != null && !login.pictureUrl().isBlank()) user.setPictureUrl(login.pictureUrl());
        if (user.getRoles() == null || user.getRoles().isEmpty()) user.setRoles(new HashSet<>(Set.of(ROLE_USER)));

        boolean bootstrapAdmin = login.emailVerified() && user.getEmail() != null
                && settings.get().adminEmails().contains(user.getEmail()) && userRepository.countWithRole(ROLE_ADMIN) == 0;
        if (bootstrapAdmin) {
            Set<String> roles = new HashSet<>(user.getRoles());
            roles.add(ROLE_ADMIN);
            user.setRoles(roles);
            log.warn("First admin: {} got ROLE_ADMIN (adminEmails setting)", user.getEmail());
        }
        user.setLastLoginAt(Instant.now());
        return userRepository.save(user);
    }

    static String clean(String email) {
        return email == null || email.isBlank() ? null : email.trim().toLowerCase(Locale.ROOT);
    }


    private static String labels(User user) {
        return user.getProviders().stream().map(UserService::label).collect(Collectors.joining(" or "));
    }

    private static String label(String provider) {
        return switch (provider) {
            case "google" -> "Google";
            case LOCAL -> "email and password";
            default -> provider;
        };
    }
}
