package com.centralauth.settings;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Checks settings before they are saved: a typo here could lock everyone out, so we are strict. */
final class SettingsValidator {

    private static final Set<String> SIGN_UP_MODES = Set.of("invite", "domains", "open");
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final Pattern DOMAIN = Pattern.compile("^[a-z0-9-]+(\\.[a-z0-9-]+)+$");
    private static final Pattern ROLE = Pattern.compile("^ROLE_[A-Z0-9_]+$");
    // scheme://host[:port] and nothing else: no path, no trailing "/" (a trailing "/" never matches a browser Origin)
    private static final Pattern ORIGIN = Pattern.compile("^https?://[^/\\s?#]+$");
    private static final Pattern URL = Pattern.compile("^https?://[^\\s]+$");
    private static final Pattern VERIFICATION_CODE = Pattern.compile("^[A-Za-z0-9_-]{0,100}$");

    private SettingsValidator() {
    }

    /** 400 Bad Request listing every problem, or nothing when all is well. */
    static void validate(AppSettings s) {
        List<String> problems = new ArrayList<>();

        if (!SIGN_UP_MODES.contains(s.signUpMode())) problems.add("Sign-up mode must be invite, domains or open");
        if (s.signUpMode().equals("domains") && s.allowedDomains().isEmpty()) {
            problems.add("Sign-up mode 'domains' needs at least one allowed domain");
        }
        s.allowedDomains().stream().filter(d -> !DOMAIN.matcher(d).matches())
                .forEach(d -> problems.add("Not a domain: " + d + " (write it like mycompany.com)"));
        s.adminEmails().stream().filter(e -> !EMAIL.matcher(e).matches())
                .forEach(e -> problems.add("Not an email: " + e));

        s.roles().stream().filter(r -> !ROLE.matcher(r).matches())
                .forEach(r -> problems.add("Role names look like ROLE_SOMETHING: " + r));
        if (!s.roles().contains("ROLE_USER") || !s.roles().contains("ROLE_ADMIN")) {
            problems.add("Roles must include ROLE_USER and ROLE_ADMIN");
        }

        s.corsAllowedOrigins().stream().filter(o -> !ORIGIN.matcher(o).matches())
                .forEach(o -> problems.add("Not an origin: " + o + " (like https://app.example.com, no path or trailing /)"));

        if (!URL.matcher(s.portalUrl()).matches() || s.portalUrl().endsWith("/")) {
            problems.add("Portal URL must start with http:// or https:// and not end with /");
        }
        if (!s.siteSourceUrl().isEmpty() && !URL.matcher(s.siteSourceUrl()).matches()) {
            problems.add("Source code URL must start with http:// or https://");
        }
        if (!s.siteContactEmail().isEmpty() && !EMAIL.matcher(s.siteContactEmail()).matches()) {
            problems.add("Contact email is not an email");
        }
        if (!VERIFICATION_CODE.matcher(s.googleSiteVerification()).matches()) {
            problems.add("Google verification code: paste only the content=\"…\" value (letters, digits, - and _)");
        }

        if (!problems.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, String.join("; ", problems));
        }
    }
}
