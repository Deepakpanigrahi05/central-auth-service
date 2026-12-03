package com.centralauth.settings;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * The values from application.yml / environment variables (app.*).
 * Used ONCE: to fill the "settings" collection the first time the service starts.
 * Also the fallback if MongoDB can't be read before any settings were loaded.
 */
@Component
public class SettingsDefaults {

    private final AppSettings fromEnvironment;

    public SettingsDefaults(@Value("${app.signup.mode:invite}") String signUpMode,
                            @Value("${app.signup.allowed-domains:}") List<String> allowedDomains,
                            @Value("${app.admin-emails:}") List<String> adminEmails,
                            @Value("${app.roles:ROLE_USER,ROLE_ADMIN}") List<String> roles,
                            @Value("${app.cors.allowed-origins:}") List<String> corsAllowedOrigins,
                            @Value("${app.portal-url:http://127.0.0.1:5173}") String portalUrl,
                            @Value("${app.site.owner:}") String siteOwner,
                            @Value("${app.site.source-url:}") String siteSourceUrl,
                            @Value("${app.site.contact-email:}") String siteContactEmail,
                            @Value("${app.site.google-verification:}") String googleSiteVerification) {
        this.fromEnvironment = new AppSettings(signUpMode, allowedDomains, adminEmails, roles, corsAllowedOrigins,
                portalUrl, siteOwner, siteSourceUrl, siteContactEmail, googleSiteVerification);
    }

    public AppSettings fromEnvironment() {
        return fromEnvironment;
    }
}
