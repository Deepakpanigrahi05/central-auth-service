package com.centralauth.apps;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Checks an app before it is saved. Redirect URIs matter most: sign-in codes are sent there,
 * so a wrong one could hand a user's sign-in to someone else.
 */
final class AppValidator {

    private static final Pattern CLIENT_ID = Pattern.compile("^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$");
    private static final Set<String> SCOPES = Set.of("openid", "profile", "email");
    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "[::1]");

    private AppValidator() {
    }

    static void validate(AppRequest app) {
        List<String> problems = new ArrayList<>();

        if (!CLIENT_ID.matcher(app.clientId()).matches()) {
            problems.add("Client id: 3-50 characters, lower-case letters, digits and -, like my-app");
        }
        if (app.name().isEmpty() || app.name().length() > 80) problems.add("Name: 1-80 characters");

        if (app.redirectUris().isEmpty()) problems.add("At least one redirect URI is needed");
        app.redirectUris().forEach(uri -> checkUri("Redirect URI", uri, problems));
        app.postLogoutRedirectUris().forEach(uri -> checkUri("Sign-out redirect URI", uri, problems));

        if (!app.scopes().contains("openid")) problems.add("Scopes must include openid");
        app.scopes().stream().filter(s -> !SCOPES.contains(s))
                .forEach(s -> problems.add("Unknown scope: " + s + " (allowed: openid, profile, email)"));

        if (app.accessTokenMinutes() < 5 || app.accessTokenMinutes() > 1440) {
            problems.add("Access token lifetime: 5 to 1440 minutes");
        }

        if (!problems.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, String.join("; ", problems));
        }
    }

    /**
     * https:// anywhere, or http:// only on this computer (127.0.0.1 or [::1], not "localhost":
     * a rule of OAuth 2.1 that Spring Authorization Server enforces). No wildcards, no #fragment.
     */
    private static void checkUri(String label, String uri, List<String> problems) {
        URI parsed;
        try {
            parsed = URI.create(uri);
        } catch (IllegalArgumentException e) {
            problems.add(label + " is not a valid address: " + uri);
            return;
        }
        String scheme = parsed.getScheme();
        String host = parsed.getHost();
        if (scheme == null || host == null || uri.contains("*")) {
            problems.add(label + " must be a full address like https://app.example.com/callback: " + uri);
        } else if (parsed.getFragment() != null) {
            problems.add(label + " may not contain #: " + uri);
        } else if (scheme.equals("http") && !LOOPBACK.contains(host)) {
            problems.add(label + " must use https:// (http:// only for 127.0.0.1): " + uri);
        } else if (!scheme.equals("http") && !scheme.equals("https")) {
            problems.add(label + " must start with https://: " + uri);
        }
    }
}
