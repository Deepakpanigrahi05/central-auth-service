package com.centralauth.settings;

import com.centralauth.audit.AuditLog;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Reads and changes the admin-managed settings.
 *
 * get() is called on every sign-in and page, so the settings are kept in memory and re-read from
 * MongoDB at most every 30 seconds. That way a change saved on one server (Vercel may run several)
 * reaches the others within 30 seconds, without a restart. The server that saved it uses it at once.
 *
 * First start: the collection is empty, so the values from application.yml / environment variables
 * are copied in (SettingsDefaults). From then on, MongoDB is the source and those variables are ignored.
 */
@Service
public class SettingsService {

    private static final Logger log = LoggerFactory.getLogger(SettingsService.class);
    static final Duration REFRESH_EVERY = Duration.ofSeconds(30);

    private final SettingsRepository repository;
    private final SettingsDefaults defaults;
    private final AuditLog audit;
    private final Clock clock;

    private record Snapshot(StoredSettings stored, Instant loadedAt) {
    }

    private volatile Snapshot cached;   // volatile: every request thread sees the newest snapshot

    @Autowired   // two constructors: tell Spring to use this one (the other is for tests, with a fake clock)
    public SettingsService(SettingsRepository repository, SettingsDefaults defaults, AuditLog audit) {
        this(repository, defaults, audit, Clock.systemUTC());
    }

    SettingsService(SettingsRepository repository, SettingsDefaults defaults, AuditLog audit, Clock clock) {
        this.repository = repository;
        this.defaults = defaults;
        this.audit = audit;
        this.clock = clock;
    }

    /** The settings in use now. */
    public AppSettings get() {
        return current().getValues();
    }

    /** The settings with who changed them last (for the admin screen). */
    public StoredSettings current() {
        Snapshot snapshot = cached;
        if (snapshot == null || clock.instant().isAfter(snapshot.loadedAt().plus(REFRESH_EVERY))) {
            snapshot = reload();
        }
        return snapshot.stored();
    }

    /** Admin saves new settings. 400 if invalid, 409 if someone else saved in the meantime. */
    public StoredSettings update(AppSettings values, String adminId) {
        SettingsValidator.validate(values);

        StoredSettings stored = repository.findById(StoredSettings.ID).orElseGet(this::copyFromEnvironment);
        List<String> changed = changedFields(stored.getValues(), values);
        stored.setValues(values);
        stored.setUpdatedAt(clock.instant());
        stored.setUpdatedBy(adminId);

        StoredSettings saved;
        try {
            saved = repository.save(stored);
        } catch (OptimisticLockingFailureException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Someone else just changed the settings. Reload and try again.");
        }
        if (saved == null) saved = stored;   // (only mocked repositories return null)

        cached = new Snapshot(saved, clock.instant());
        audit.record(adminId, "settings.update", changed.isEmpty() ? "no changes" : "changed " + String.join(", ", changed));
        return saved;
    }

    // ------------------------------------------------------------------ helpers

    private synchronized Snapshot reload() {
        Snapshot previous = cached;
        if (previous != null && !clock.instant().isAfter(previous.loadedAt().plus(REFRESH_EVERY))) {
            return previous;   // another thread reloaded while we waited
        }
        try {
            StoredSettings stored = repository.findById(StoredSettings.ID).orElseGet(this::copyFromEnvironment);
            cached = new Snapshot(stored, clock.instant());
        } catch (DataAccessException e) {
            // MongoDB unreachable: keep what we had (or the environment values) and try again later
            log.warn("Could not read settings from MongoDB, using the last known values: {}", e.getMessage());
            StoredSettings fallback = previous != null ? previous.stored()
                    : new StoredSettings(defaults.fromEnvironment(), null, "environment");
            cached = new Snapshot(fallback, clock.instant());
        }
        return cached;
    }

    /** First start: copy application.yml / environment values into MongoDB. */
    private StoredSettings copyFromEnvironment() {
        StoredSettings first = new StoredSettings(defaults.fromEnvironment(), clock.instant(), "environment");
        try {
            StoredSettings saved = repository.save(first);
            log.info("Settings copied from the environment into MongoDB. From now on, change them in the Account portal.");
            return saved != null ? saved : first;
        } catch (DuplicateKeyException e) {
            // another server did it at the same moment: use theirs
            return repository.findById(StoredSettings.ID).orElse(first);
        }
    }

    /** Names of the settings that differ, for the audit log (values are not secret, but names are enough). */
    static List<String> changedFields(AppSettings before, AppSettings after) {
        List<String> changed = new ArrayList<>();
        if (before == null) return List.of("all");
        if (!Objects.equals(before.signUpMode(), after.signUpMode())) changed.add("signUpMode");
        if (!Objects.equals(before.allowedDomains(), after.allowedDomains())) changed.add("allowedDomains");
        if (!Objects.equals(before.adminEmails(), after.adminEmails())) changed.add("adminEmails");
        if (!Objects.equals(before.roles(), after.roles())) changed.add("roles");
        if (!Objects.equals(before.corsAllowedOrigins(), after.corsAllowedOrigins())) changed.add("corsAllowedOrigins");
        if (!Objects.equals(before.portalUrl(), after.portalUrl())) changed.add("portalUrl");
        if (!Objects.equals(before.siteOwner(), after.siteOwner())) changed.add("siteOwner");
        if (!Objects.equals(before.siteSourceUrl(), after.siteSourceUrl())) changed.add("siteSourceUrl");
        if (!Objects.equals(before.siteContactEmail(), after.siteContactEmail())) changed.add("siteContactEmail");
        if (!Objects.equals(before.googleSiteVerification(), after.googleSiteVerification())) changed.add("googleSiteVerification");
        return changed;
    }
}
