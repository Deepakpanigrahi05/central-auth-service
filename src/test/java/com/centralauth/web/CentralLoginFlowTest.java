package com.centralauth.web;

import com.centralauth.auth.FederatedUserService;
import com.centralauth.auth.LocalUserDetailsService;
import com.centralauth.auth.TokenClaims;
import com.centralauth.config.JwtConfig;
import com.centralauth.config.SecurityConfig;
import com.centralauth.monitoring.AuthEvents;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import com.centralauth.user.LinkedIdentity;
import com.centralauth.user.User;
import com.centralauth.user.UserService;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The single sign-on flow as an app sees it, with the real security setup (only the database is mocked):
 * app → /oauth2/authorize → central login → code → /oauth2/token → access token → /api/users/me.
 */
@WebMvcTest(controllers = {LoginController.class, UserController.class, PublicController.class})
@Import({SecurityConfig.class, JwtConfig.class, TokenClaims.class, LocalUserDetailsService.class, AuthEvents.class,
        CentralLoginFlowTest.Setup.class})
class CentralLoginFlowTest {

    static final String APP = "account-portal";
    static final String CALLBACK = "http://127.0.0.1:5173/callback";
    // PKCE pair from the specification (RFC 7636)
    static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @TestConfiguration
    static class Setup {
        @Bean
        RegisteredClientRepository apps() {
            return new InMemoryRegisteredClientRepository(RegisteredClient.withId(UUID.randomUUID().toString())
                    .clientId(APP)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri(CALLBACK)
                    .scope("openid").scope("profile").scope("email")
                    .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                    .build());
        }

        @Bean
        MeterRegistry meters() {
            return new SimpleMeterRegistry();
        }

        @Bean
        AuthorizationServerSettings authorizationServerSettings() {
            return AuthorizationServerSettings.builder().issuer("http://localhost:8081").build();
        }

        @Bean
        ClientRegistrationRepository providers() {
            return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId("google")
                    .clientName("Google").clientId("test").clientSecret("test")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                    .authorizationUri("https://accounts.google.com/o/oauth2/v2/auth")
                    .tokenUri("https://oauth2.googleapis.com/token")
                    .build());
        }
    }

    @Autowired MockMvc mvc;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired MeterRegistry meters;
    @MockitoBean UserService userService;
    @MockitoBean FederatedUserService federatedUserService;

    private User account(String id, String... roles) {
        User u = new User();
        u.setId(id);
        u.setEmail(id + "@example.com");
        u.setEmailVerified(true);
        u.setName("Test " + id);
        u.setRoles(Set.of(roles));
        u.getIdentities().add(new LinkedIdentity("local", u.getEmail(), false));
        return u;
    }

    /** The address an app sends the browser to (parameters must be in the query string). */
    private static URI authorizeUrl() {
        return UriComponentsBuilder.fromPath("/oauth2/authorize")
                .queryParam("response_type", "code").queryParam("client_id", APP).queryParam("redirect_uri", CALLBACK)
                .queryParam("scope", "openid profile email").queryParam("state", "xyz")
                .queryParam("code_challenge", CHALLENGE).queryParam("code_challenge_method", "S256")
                .encode().build().toUri();
    }

    /** Runs the whole flow for a signed-in user and returns the app's access token. */
    private String accessTokenFor(User u) throws Exception {
        when(userService.findById(u.getId())).thenReturn(Optional.of(u));

        String location = mvc.perform(get(authorizeUrl()).with(user(u.getId()).roles("USER")))   // the SSO session
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
        assertThat(location).startsWith(CALLBACK);
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");

        String body = mvc.perform(post("/oauth2/token")
                        .param("grant_type", "authorization_code").param("code", code)
                        .param("redirect_uri", CALLBACK).param("client_id", APP).param("code_verifier", VERIFIER))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id_token").exists())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.access_token");
    }

    @Test
    void discoveryDocumentDescribesTheCentralLogin() throws Exception {
        mvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("http://localhost:8081"))
                .andExpect(jsonPath("$.authorization_endpoint").value("http://localhost:8081/oauth2/authorize"))
                .andExpect(jsonPath("$.jwks_uri").value("http://localhost:8081/oauth2/jwks"));
    }

    @Test
    void appSendsUnknownUserToTheLoginPage() throws Exception {
        mvc.perform(get(authorizeUrl()).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", "http://localhost/login"));
    }

    @Test
    void loginPageShowsTheFormAndProviderButtons() throws Exception {
        mvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("name=\"username\"")))
                .andExpect(content().string(containsString("Continue with Google")))
                .andExpect(content().string(containsString("name=\"_csrf\"")));
    }

    @Test
    void signedInUserGetsAnAccessTokenWithRolesAndCanCallTheApi() throws Exception {
        String token = accessTokenFor(account("u-admin", "ROLE_USER", "ROLE_ADMIN"));

        Jwt jwt = jwtDecoder.decode(token);
        assertThat(jwt.getSubject()).isEqualTo("u-admin");
        assertThat(jwt.getClaimAsString("iss")).isEqualTo("http://localhost:8081");
        assertThat(jwt.getClaimAsStringList("roles")).contains("ROLE_ADMIN");
        assertThat(jwt.getClaimAsString("login_method")).isEqualTo("local");
        assertThat(jwt.getAudience()).contains(APP);

        mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("u-admin"));
        mvc.perform(get("/api/users").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void normalUserGets403OnAdminApi() throws Exception {
        String token = accessTokenFor(account("u-user", "ROLE_USER"));

        mvc.perform(get("/api/users").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void apiWithoutTokenIs401() throws Exception {
        mvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void removedUserGetsNoToken() throws Exception {
        when(userService.findById("gone")).thenReturn(Optional.empty());
        String location = mvc.perform(get(authorizeUrl()).with(user("gone")))
                .andReturn().getResponse().getRedirectedUrl();
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");

        mvc.perform(post("/oauth2/token")
                        .param("grant_type", "authorization_code").param("code", code)
                        .param("redirect_uri", CALLBACK).param("client_id", APP).param("code_verifier", VERIFIER))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    @Test
    void signUpSignsTheUserInAndContinues() throws Exception {
        User created = account("u-new", "ROLE_USER");
        created.setPasswordHash("$2a$10$abcdefghijklmnopqrstuv");
        when(userService.registerLocal(any(), any(), any())).thenReturn(created);
        when(userService.findLocalUser("u-new@example.com")).thenReturn(Optional.of(created));

        mvc.perform(post("/register").with(csrf())
                        .param("name", "New").param("email", "u-new@example.com").param("password", "Password123"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", "/"));
    }

    @Test
    void adminChangesRolesAndInvitesThroughTheApi() throws Exception {
        String token = accessTokenFor(account("u-admin", "ROLE_USER", "ROLE_ADMIN"));
        when(userService.changeRoles("u-admin", "u-jane", Set.of("ROLE_ADMIN"))).thenReturn(account("u-jane", "ROLE_USER", "ROLE_ADMIN"));
        when(userService.invite("u-admin", "new@example.com")).thenReturn(account("u-new", "ROLE_USER"));

        mvc.perform(put("/api/users/u-jane/roles").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"ROLE_ADMIN\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles").isArray());
        verify(userService).changeRoles("u-admin", "u-jane", Set.of("ROLE_ADMIN"));   // the admin is taken from the token

        mvc.perform(post("/api/users/invitations").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"new@example.com\"}"))
                .andExpect(status().isCreated());
    }

    @Test
    void normalUserCannotChangeRoles() throws Exception {
        String token = accessTokenFor(account("u-user", "ROLE_USER"));

        mvc.perform(put("/api/users/u-user/roles").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"ROLE_ADMIN\"]}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void anySignedInUserSetsOwnPassword() throws Exception {
        String token = accessTokenFor(account("u-user", "ROLE_USER"));   // not an admin

        mvc.perform(put("/api/users/me/password").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"MyNewPassword1\"}"))
                .andExpect(status().isNoContent());
        verify(userService).setPassword("u-user", null, "MyNewPassword1");    // only for the token's user

        mvc.perform(put("/api/users/me/password")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"MyNewPassword1\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void signInsAndTokensAreCounted() throws Exception {
        double failuresBefore = count("auth.login", "method", "local", "result", "failure", "reason", "bad_credentials");
        double tokensBefore = count("auth.tokens.issued", "client", APP);   // other tests use the same counters

        mvc.perform(post("/login").with(csrf()).param("username", "nobody@example.com").param("password", "wrong"))
                .andExpect(status().is3xxRedirection());                        // back to /login?error
        accessTokenFor(account("u-user", "ROLE_USER"));

        assertThat(count("auth.login", "method", "local", "result", "failure", "reason", "bad_credentials"))
                .isEqualTo(failuresBefore + 1);
        assertThat(count("auth.tokens.issued", "client", APP)).isEqualTo(tokensBefore + 1);
    }

    private double count(String name, String... tags) {
        var counter = meters.find(name).tags(tags).counter();
        return counter == null ? 0 : counter.count();
    }
}
