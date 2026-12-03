package com.centralauth.apps;

import com.centralauth.audit.AuditLog;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Admins add, change and remove apps here (see AppController). Changes apply on the next sign-in:
 * MongoRegisteredClientRepository reads the app from MongoDB every time.
 */
@Service
public class AppService {

    /** The Account portal itself: can't be removed or disabled, or no admin could sign in to undo it. */
    public static final String PORTAL_CLIENT_ID = "account-portal";
    static final Duration ORIGINS_REFRESH_EVERY = Duration.ofSeconds(30);

    private final AppRepository repository;
    private final AuditLog audit;
    private final Clock clock;

    private record CachedOrigins(Set<String> origins, Instant loadedAt) {
    }

    private volatile CachedOrigins origins;

    @Autowired
    public AppService(AppRepository repository, AuditLog audit) {
        this(repository, audit, Clock.systemUTC());
    }

    AppService(AppRepository repository, AuditLog audit, Clock clock) {
        this.repository = repository;
        this.audit = audit;
        this.clock = clock;
    }

    public List<App> findAll() {
        return repository.findAllByOrderByClientIdAsc();
    }

    public App get(String clientId) {
        return repository.findByClientId(clientId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No app with client id " + clientId));
    }

    /** 201 created, 400 invalid, 409 client id already used. */
    public App create(AppRequest request, String adminId) {
        AppValidator.validate(request);
        if (repository.findByClientId(request.clientId()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Client id " + request.clientId() + " is already used");
        }
        App app = new App();
        app.setClientId(request.clientId());
        app.setCreatedAt(clock.instant());
        apply(app, request, adminId);
        App saved = save(app);
        audit.record(adminId, "app.create", "client=" + app.getClientId() + " redirects=" + app.getRedirectUris());
        return saved;
    }

    /** Changes everything except the client id. 400 invalid, 404 unknown, 409 changed meanwhile. */
    public App update(String clientId, AppRequest request, String adminId) {
        App app = get(clientId);
        AppRequest sameId = new AppRequest(clientId, request.name(), request.redirectUris(),
                request.postLogoutRedirectUris(), request.scopes(), request.accessTokenMinutes(), request.enabled());
        AppValidator.validate(sameId);
        if (PORTAL_CLIENT_ID.equals(clientId) && !sameId.enabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The Account portal can't be disabled");
        }
        apply(app, sameId, adminId);
        App saved = save(app);
        audit.record(adminId, "app.update", "client=" + clientId + " enabled=" + app.isEnabled()
                + " redirects=" + app.getRedirectUris());
        return saved;
    }

    /** Sign-in stops at once. Tokens already issued keep working until they expire (30 min by default). */
    public void delete(String clientId, String adminId) {
        if (PORTAL_CLIENT_ID.equals(clientId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The Account portal can't be removed");
        }
        App app = get(clientId);
        repository.delete(app);
        origins = null;
        audit.record(adminId, "app.delete", "client=" + clientId);
    }

    /**
     * Browser origins of the enabled apps, from their redirect URIs (https://app.example.com/callback →
     * https://app.example.com). Used for CORS. Read from MongoDB at most every 30 seconds.
     */
    public Set<String> allowedOrigins() {
        CachedOrigins cached = origins;
        if (cached == null || clock.instant().isAfter(cached.loadedAt().plus(ORIGINS_REFRESH_EVERY))) {
            try {
                Set<String> fresh = new LinkedHashSet<>();
                repository.findByEnabledTrue().forEach(app ->
                        Stream.concat(app.getRedirectUris().stream(), app.getPostLogoutRedirectUris().stream())
                                .map(AppService::originOf).forEach(fresh::add));
                cached = new CachedOrigins(Set.copyOf(fresh), clock.instant());
            } catch (DataAccessException e) {
                cached = new CachedOrigins(cached == null ? Set.of() : cached.origins(), clock.instant());
            }
            origins = cached;
        }
        return cached.origins();
    }

    static String originOf(String uri) {
        URI parsed = URI.create(uri);
        return parsed.getScheme() + "://" + parsed.getRawAuthority();
    }

    private void apply(App app, AppRequest request, String adminId) {
        app.setName(request.name());
        app.setRedirectUris(request.redirectUris());
        app.setPostLogoutRedirectUris(request.postLogoutRedirectUris());
        app.setScopes(request.scopes());
        app.setAccessTokenMinutes(request.accessTokenMinutes());
        app.setEnabled(request.enabled());
        app.setUpdatedAt(clock.instant());
        app.setUpdatedBy(adminId);
    }

    private App save(App app) {
        try {
            App saved = repository.save(app);
            origins = null;   // CORS picks up the change at once on this server
            return saved != null ? saved : app;
        } catch (OptimisticLockingFailureException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Someone else just changed this app. Reload and try again.");
        } catch (DuplicateKeyException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Client id " + app.getClientId() + " is already used");
        }
    }
}
