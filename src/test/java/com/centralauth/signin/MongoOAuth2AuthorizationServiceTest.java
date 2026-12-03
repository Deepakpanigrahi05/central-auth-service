package com.centralauth.signin;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.security.Principal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Sign-ins survive the trip to MongoDB and back (stored here in a map, in the same document format). */
class MongoOAuth2AuthorizationServiceTest {

    private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.MILLIS);   // MongoDB keeps milliseconds

    private final Map<String, StoredAuthorization> db = new HashMap<>();
    private final RegisteredClient app = RegisteredClient.withId("app-1").clientId("nutriscan-web")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:5174/callback").scope("openid").scope("profile").scope("email")
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .build();
    private final RegisteredClientRepository apps = mock(RegisteredClientRepository.class);
    private final MongoOAuth2AuthorizationService service;

    MongoOAuth2AuthorizationServiceTest() {
        when(apps.findById("app-1")).thenReturn(app);
        service = new MongoOAuth2AuthorizationService(StoredAuthorizationsInMemory.create(db), apps);
    }

    private OAuth2AuthorizationRequest request() {
        return OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri("http://localhost:8081/oauth2/authorize").clientId("nutriscan-web")
                .redirectUri("http://127.0.0.1:5174/callback").scopes(Set.of("openid", "profile", "email"))
                .state("state-1")
                .additionalParameters(Map.of("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                        "code_challenge_method", "S256"))
                .build();
    }

    private OAuth2Authorization.Builder signIn(Authentication who) {
        return OAuth2Authorization.withRegisteredClient(app).id("auth-1").principalName(who.getName())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(Set.of("openid", "profile", "email"))
                .attribute(Principal.class.getName(), who)
                .attribute(OAuth2AuthorizationRequest.class.getName(), request());
    }

    private static Authentication localUser() {
        User user = (User) User.withUsername("u-1").password("hash").authorities("ROLE_USER").build();
        user.eraseCredentials();
        return UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities());
    }

    @Test
    void codeIsFoundByItsValueWithEverythingSpringNeeds() {
        service.save(signIn(localUser()).token(new OAuth2AuthorizationCode("code-1", NOW, NOW.plusSeconds(300))).build());

        OAuth2Authorization found = service.findByToken("code-1", new OAuth2TokenType(OAuth2ParameterNames.CODE));

        assertThat(found.getId()).isEqualTo("auth-1");
        assertThat(found.getToken(OAuth2AuthorizationCode.class).getToken().getExpiresAt()).isEqualTo(NOW.plusSeconds(300));
        Authentication who = found.getAttribute(Principal.class.getName());
        assertThat(who).isInstanceOf(UsernamePasswordAuthenticationToken.class);
        assertThat(who.getName()).isEqualTo("u-1");
        assertThat(who.getAuthorities()).extracting(Object::toString).containsExactly("ROLE_USER");
        OAuth2AuthorizationRequest request = found.getAttribute(OAuth2AuthorizationRequest.class.getName());
        assertThat(request.getAdditionalParameters()).containsEntry("code_challenge_method", "S256");
        assertThat(db.get("auth-1").getAuthorizationCodeHash()).isNotEqualTo("code-1");   // looked up by hash
    }

    @Test
    void tokensAndTheirClaimsComeBack() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "u-1");
        claims.put("aud", Collections.singletonList("nutriscan-web"));   // as Spring builds it
        claims.put("iat", NOW);
        claims.put("roles", new ArrayList<>(List.of("ROLE_USER", "ROLE_ADMIN")));
        claims.put("typ", "access");
        OAuth2AccessToken access = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-1",
                NOW, NOW.plusSeconds(1800), Set.of("openid", "profile", "email"));
        OidcIdToken idToken = new OidcIdToken("id-1", NOW, NOW.plusSeconds(1800), Map.of("sub", "u-1", "email", "a@b.c"));

        service.save(signIn(localUser())
                .token(access, m -> m.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims))
                .token(idToken, m -> m.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, idToken.getClaims()))
                .build());

        OAuth2Authorization byAccess = service.findByToken("access-1", OAuth2TokenType.ACCESS_TOKEN);
        assertThat(byAccess.getAccessToken().getToken().getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
        assertThat(byAccess.getAccessToken().getClaims()).containsEntry("roles", List.of("ROLE_USER", "ROLE_ADMIN"));
        assertThat(service.findByToken("id-1", null).getToken(OidcIdToken.class).getToken().getEmail()).isEqualTo("a@b.c");
        // kept 12 h after the tokens expire: sign-out with an expired ID token still works
        assertThat(db.get("auth-1").getExpireAt()).isEqualTo(NOW.plusSeconds(1800).plus(MongoOAuth2AuthorizationService.KEEP_AFTER_EXPIRY));
    }

    @Test
    void googleSignInsComeBackAsGoogleSignIns() {
        OidcIdToken googleIdToken = new OidcIdToken("google-id", NOW, NOW.plusSeconds(3600), Map.of("sub", "g-1", "uid", "u-1"));
        DefaultOidcUser oidcUser = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("ROLE_USER")), googleIdToken,
                new OidcUserInfo(Map.of("sub", "g-1", "uid", "u-1")), "uid");
        Authentication google = new OAuth2AuthenticationToken(oidcUser, oidcUser.getAuthorities(), "google");

        service.save(signIn(google).token(new OAuth2AuthorizationCode("code-g", NOW, NOW.plusSeconds(300))).build());

        Authentication who = service.findByToken("code-g", new OAuth2TokenType(OAuth2ParameterNames.CODE))
                .getAttribute(Principal.class.getName());
        assertThat(who).isInstanceOf(OAuth2AuthenticationToken.class);   // TokenClaims → login_method = google
        assertThat(((OAuth2AuthenticationToken) who).getAuthorizedClientRegistrationId()).isEqualTo("google");
        assertThat(who.getName()).isEqualTo("u-1");
    }

    @Test
    void unfinishedSignInsExpireAfter10MinutesAndRemovedAppsDontCount() {
        service.save(signIn(localUser()).attribute(OAuth2ParameterNames.STATE, "state-1").build());
        assertThat(db.get("auth-1").getExpireAt()).isBetween(Instant.now().plusSeconds(590), Instant.now().plusSeconds(610));
        assertThat(service.findByToken("state-1", new OAuth2TokenType(OAuth2ParameterNames.STATE))).isNotNull();

        when(apps.findById("app-1")).thenReturn(null);   // app removed or disabled
        assertThat(service.findById("auth-1")).isNull();
    }

    @Test
    void removeDeletesIt() {
        OAuth2Authorization authorization = signIn(localUser()).build();
        service.save(authorization);

        service.remove(authorization);

        assertThat(db).isEmpty();
        assertThat(service.findByToken("anything", null)).isNull();
    }
}
