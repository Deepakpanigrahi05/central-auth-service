package com.centralauth.auth;

import com.centralauth.monitoring.AuthEvents;
import com.centralauth.user.User;
import com.centralauth.user.UserService;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.ArrayList;

/**
 * Adds our user data to the tokens the authorization server issues.
 * "sub" is already the MongoDB user id (the signed-in user's name, see LocalUserDetailsService / FederatedUserService).
 *
 * Access token: roles, email, name, login_method, typ = "access"
 * ID token:     email, email_verified, name, picture (for the app's display)
 */
@Component
public class TokenClaims implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final UserService userService;
    private final AuthEvents events;

    public TokenClaims(UserService userService, AuthEvents events) {
        this.userService = userService;
        this.events = events;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            events.tokenIssued(context.getRegisteredClient().getClientId());   // metric: tokens per app
        }
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
            return;                                     // a service calling for itself: no user
        }

        Authentication login = context.getPrincipal();
        // Read the user fresh from MongoDB, so role changes apply to the next token. Removed user → no token.
        User user = userService.findById(login.getName()).orElseThrow(() -> new OAuth2AuthenticationException(
                new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "This user no longer exists", null)));
        String loginMethod = login instanceof OAuth2AuthenticationToken oauth
                ? oauth.getAuthorizedClientRegistrationId()   // google
                : "local";                                    // email + password

        JwtClaimsSet.Builder claims = context.getClaims();
        if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            claims.claim("typ", "access")
                  .claim("roles", new ArrayList<>(user.getRoles()))   // a plain list: it is also stored (JSON) with the sign-in in MongoDB
                  .claim("login_method", loginMethod);
            if (user.getEmail() != null) claims.claim("email", user.getEmail());
            if (user.getName() != null) claims.claim("name", user.getName());
        } else if (OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
            if (user.getEmail() != null) claims.claim("email", user.getEmail()).claim("email_verified", user.isEmailVerified());
            if (user.getName() != null) claims.claim("name", user.getName());
            if (user.getPictureUrl() != null) claims.claim("picture", user.getPictureUrl());
        }
    }
}
