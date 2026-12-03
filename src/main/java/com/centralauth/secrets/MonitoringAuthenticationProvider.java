package com.centralauth.secrets;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Optional;

/**
 * HTTP Basic for /actuator/prometheus: user "monitoring", password = the monitoring-password secret
 * (MongoDB, or MONITORING_PASSWORD). Read on each scrape (cached 30 s), so a new password works without a restart.
 * No password set → nobody gets in.
 */
public class MonitoringAuthenticationProvider implements AuthenticationProvider {

    private final SecretService secrets;

    public MonitoringAuthenticationProvider(SecretService secrets) {
        this.secrets = secrets;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        Optional<String> expected = secrets.value(SecretName.MONITORING_PASSWORD);
        Object given = authentication.getCredentials();
        boolean ok = "monitoring".equals(authentication.getName()) && expected.isPresent() && given != null
                // constant-time comparison: the time taken doesn't reveal how much of the password was right
                && MessageDigest.isEqual(expected.get().getBytes(StandardCharsets.UTF_8),
                                         given.toString().getBytes(StandardCharsets.UTF_8));
        if (!ok) throw new BadCredentialsException("Bad monitoring credentials");
        return UsernamePasswordAuthenticationToken.authenticated("monitoring", null,
                AuthorityUtils.createAuthorityList("ROLE_MONITORING"));
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
