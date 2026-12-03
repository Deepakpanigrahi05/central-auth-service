package com.centralauth.secrets;

import com.centralauth.audit.AuditLog;
import com.centralauth.user.UserService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Secrets set by admins: stored encrypted (SecretBox), never returned by the API, never logged.
 *
 * value(name): the secret from MongoDB, or, while none is stored, from its environment variable.
 * Decrypted values are kept in memory for 30 seconds, so a change reaches every server within 30 s.
 *
 * Changing a secret needs the admin's own password again ("re-authentication"): a stolen access token
 * alone isn't enough. Every change and every refused attempt goes to the audit log (without values).
 */
@Service
public class SecretService {

    private static final Logger log = LoggerFactory.getLogger(SecretService.class);
    static final Duration REFRESH_EVERY = Duration.ofSeconds(30);
    static final String NOT_SET_PLACEHOLDER = "set-in-.env";   // application.yml default for missing values

    /** What the admin screen shows for a secret. Never the value. */
    public record SecretStatus(String name, String label, boolean set, String source, String hint,
                               Instant updatedAt, String updatedBy) {
    }

    private record Cached(Optional<String> value, Instant loadedAt) {
    }

    private final SecretRepository repository;
    private final SecretBox box;
    private final UserService users;
    private final AuditLog audit;
    private final Environment environment;
    private final Clock clock;
    private final Map<SecretName, Cached> cache = new ConcurrentHashMap<>();

    @Autowired
    public SecretService(SecretRepository repository, SecretBox box, UserService users, AuditLog audit, Environment environment) {
        this(repository, box, users, audit, environment, Clock.systemUTC());
    }

    SecretService(SecretRepository repository, SecretBox box, UserService users, AuditLog audit,
                  Environment environment, Clock clock) {
        this.repository = repository;
        this.box = box;
        this.users = users;
        this.audit = audit;
        this.environment = environment;
        this.clock = clock;
    }

    /** The secret in use now (MongoDB first, then the environment variable), or empty when neither is set. */
    public Optional<String> value(SecretName name) {
        Cached cached = cache.get(name);
        if (cached == null || clock.instant().isAfter(cached.loadedAt().plus(REFRESH_EVERY))) {
            cached = new Cached(stored(name).or(() -> fromEnvironment(name)), clock.instant());
            cache.put(name, cached);
        }
        return cached.value();
    }

    /** Status of every secret for the admin screen. */
    public List<SecretStatus> statuses() {
        return Arrays.stream(SecretName.values()).map(this::status).toList();
    }

    /** Sets a secret. 403 wrong password, 400 too short, 409 no encryption key configured. */
    public SecretStatus set(SecretName name, String value, String adminId, String currentPassword) {
        checkPassword(adminId, currentPassword, name);
        requireEncryptionKey();
        if (value == null || value.isBlank() || value.length() < name.minLength()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, name.label() + " must be at least " + name.minLength() + " characters");
        }
        StoredSecret secret = repository.findById(name.key()).orElseGet(StoredSecret::new);
        secret.setName(name.key());
        secret.setCiphertext(box.encrypt(name.key(), value));
        secret.setHint(hint(value));
        secret.setUpdatedAt(clock.instant());
        secret.setUpdatedBy(adminId);
        repository.save(secret);
        cache.remove(name);
        audit.record(adminId, "secret.set", "name=" + name.key());   // never the value
        return status(name);
    }

    /** Removes the stored secret: the environment variable (if any) is used again. */
    public SecretStatus clear(SecretName name, String adminId, String currentPassword) {
        checkPassword(adminId, currentPassword, name);
        repository.deleteById(name.key());
        cache.remove(name);
        audit.record(adminId, "secret.clear", "name=" + name.key());
        return status(name);
    }

    // ------------------------------------------------------------------ helpers

    private SecretStatus status(SecretName name) {
        Optional<StoredSecret> stored = findStored(name);
        if (stored.isPresent()) {
            StoredSecret s = stored.get();
            return new SecretStatus(name.key(), name.label(), true, "database", s.getHint(), s.getUpdatedAt(), s.getUpdatedBy());
        }
        boolean inEnvironment = fromEnvironment(name).isPresent();
        return new SecretStatus(name.key(), name.label(), inEnvironment, inEnvironment ? "environment" : "not set",
                null, null, null);
    }

    private Optional<String> stored(SecretName name) {
        Optional<StoredSecret> stored = findStored(name);
        if (stored.isEmpty() || !box.isAvailable()) return Optional.empty();
        try {
            return Optional.of(box.decrypt(name.key(), stored.get().getCiphertext()));
        } catch (IllegalStateException e) {
            log.error("{}: falling back to the environment variable", e.getMessage());
            return Optional.empty();
        }
    }

    private Optional<StoredSecret> findStored(SecretName name) {
        try {
            return repository.findById(name.key());
        } catch (DataAccessException e) {
            log.warn("Could not read secret {} from MongoDB: {}", name.key(), e.getMessage());
            return Optional.empty();
        }
    }

    private Optional<String> fromEnvironment(SecretName name) {
        String value = environment.getProperty(name.environmentProperty(), "");
        return value.isBlank() || NOT_SET_PLACEHOLDER.equals(value) ? Optional.empty() : Optional.of(value);
    }

    private void checkPassword(String adminId, String currentPassword, SecretName name) {
        if (!users.hasPassword(adminId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Changing secrets needs your password. Set a password on your profile first (you signed up with Google).");
        }
        if (!users.passwordMatches(adminId, currentPassword)) {
            audit.record(adminId, "secret.denied", "name=" + name.key() + " reason=wrong_password");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Your password is not correct");
        }
    }

    private void requireEncryptionKey() {
        if (!box.isAvailable()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "SETTINGS_ENCRYPTION_KEY is not set on the server, so secrets can't be stored safely");
        }
    }

    /** "…x9f2" for long secrets; short ones only show "set" (4 characters would give too much away). */
    static String hint(String value) {
        return value.length() >= 16 ? "…" + value.substring(value.length() - 4) : "set";
    }
}
