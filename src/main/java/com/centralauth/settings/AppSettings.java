package com.centralauth.settings;

import java.util.List;
import java.util.Locale;

/**
 * Settings an admin can change in the Account portal, without a redeploy.
 * Stored in MongoDB (collection "settings"); no secrets here (those come in a later step, encrypted).
 *
 * The compact constructor tidies the values (trims, lower-cases emails and domains, no nulls),
 * so the rest of the code never has to.
 */
public record AppSettings(
        String signUpMode,                 // invite | domains | open
        List<String> allowedDomains,       // for signUpMode = domains, e.g. ["mycompany.com"]
        List<String> adminEmails,          // first admin (verified Google sign-in, only while no admin exists)
        List<String> roles,                // roles an admin can give; always includes ROLE_USER and ROLE_ADMIN
        List<String> corsAllowedOrigins,   // EXTRA browser origins; registered apps' origins are allowed automatically
        String portalUrl,                  // link on the central home page
        String siteOwner,                  // footer of the sign-in pages
        String siteSourceUrl,
        String siteContactEmail,
        String googleSiteVerification) {   // Google Search Console HTML-tag code

    public AppSettings {
        signUpMode = text(signUpMode).toLowerCase(Locale.ROOT);
        allowedDomains = lowerCase(allowedDomains);
        adminEmails = lowerCase(adminEmails);
        roles = list(roles).stream().map(String::toUpperCase).toList();
        corsAllowedOrigins = list(corsAllowedOrigins);
        portalUrl = text(portalUrl);
        siteOwner = text(siteOwner);
        siteSourceUrl = text(siteSourceUrl);
        siteContactEmail = text(siteContactEmail).toLowerCase(Locale.ROOT);
        googleSiteVerification = text(googleSiteVerification);
    }

    private static String text(String value) {
        return value == null ? "" : value.trim();
    }

    /** Trimmed, without blanks and duplicates. */
    private static List<String> list(List<String> values) {
        return values == null ? List.of()
                : values.stream().filter(v -> v != null && !v.isBlank()).map(String::trim).distinct().toList();
    }

    private static List<String> lowerCase(List<String> values) {
        return list(values).stream().map(v -> v.toLowerCase(Locale.ROOT)).distinct().toList();
    }
}
