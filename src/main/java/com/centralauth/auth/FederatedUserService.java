package com.centralauth.auth;

import com.centralauth.user.ProviderLogin;
import com.centralauth.user.User;
import com.centralauth.user.UserService;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Runs after "Continue with Google" on the central login page.
 * Finds, links or creates our user (UserService.loginWithProvider) and makes OUR user id the login's name,
 * so tokens for the apps carry our id as "sub", whichever way the person signed in.
 */
@Service
public class FederatedUserService extends OidcUserService {

    private final UserService userService;

    public FederatedUserService(UserService userService) {
        this.userService = userService;
    }

    @Override
    public OidcUser loadUser(OidcUserRequest request) throws OAuth2AuthenticationException {
        OidcUser external = super.loadUser(request);
        String provider = request.getClientRegistration().getRegistrationId();   // "google"
        String name = external.getFullName() != null ? external.getFullName() : external.getPreferredUsername();

        User user;
        try {
            user = userService.loginWithProvider(new ProviderLogin(
                    provider,
                    external.getSubject(),
                    external.getEmail(),
                    Boolean.TRUE.equals(external.getEmailVerified()),
                    name,
                    external.getPicture()));                        // roles are managed in MongoDB only
        } catch (ResponseStatusException e) {
            // e.g. "Sign-up is by invitation only…" or "This email already belongs…": shown on the login page
            String code = e.getStatusCode().value() == 403 ? "signup_not_allowed" : "account_link_refused";  // for metrics
            throw new OAuth2AuthenticationException(new OAuth2Error(code, e.getReason(), null), e.getReason());
        }

        Map<String, Object> claims = new HashMap<>(external.getUserInfo() != null ? external.getUserInfo().getClaims() : Map.of());
        claims.put("uid", user.getId());
        Set<SimpleGrantedAuthority> authorities = new HashSet<>();
        user.getRoles().forEach(role -> authorities.add(new SimpleGrantedAuthority(role)));
        return new DefaultOidcUser(authorities, external.getIdToken(), new OidcUserInfo(claims), "uid");
    }
}
