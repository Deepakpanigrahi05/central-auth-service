package com.centralauth.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.OAuthFlow;
import io.swagger.v3.oas.models.security.OAuthFlows;
import io.swagger.v3.oas.models.security.Scopes;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * API documentation: Swagger UI at /swagger-ui.html, OpenAPI JSON at /v3/api-docs.
 *
 * "Authorize" in Swagger UI offers two ways to send a token:
 *  - central-login: signs in through the central login itself (Authorization Code + PKCE, client "swagger-ui")
 *  - bearer-token:  paste an access token you already have (e.g. from Postman)
 * The OAuth2 / OpenID Connect endpoints themselves (/oauth2/*) are standard: see /.well-known/openid-configuration.
 */
@Configuration
public class OpenApiConfig {

    public static final String CENTRAL_LOGIN = "central-login";
    public static final String BEARER_TOKEN = "bearer-token";

    @Bean
    public OpenAPI centralAuthApi(@Value("${spring.security.oauth2.authorizationserver.issuer}") String issuer) {
        return new OpenAPI()
                .info(new Info()
                        .title("Central Auth Service API")
                        .version("1.0")
                        .description("""
                                Users, roles, invitations and passwords of the central login (single sign-on).

                                **Try it:** click **Authorize** → *central-login* → **Authorize** and sign in. \
                                Admin endpoints need ROLE_ADMIN in the token (401 without a token, 403 without the role).

                                Sign-in for apps (OAuth 2.0 / OpenID Connect): `%s/.well-known/openid-configuration`""".formatted(issuer)))
                .components(new Components()
                        .addSecuritySchemes(CENTRAL_LOGIN, new SecurityScheme()
                                .type(SecurityScheme.Type.OAUTH2)
                                .description("Sign in through the central login (Authorization Code + PKCE)")
                                .flows(new OAuthFlows().authorizationCode(new OAuthFlow()
                                        .authorizationUrl(issuer + "/oauth2/authorize")
                                        .tokenUrl(issuer + "/oauth2/token")
                                        .scopes(new Scopes()
                                                .addString("openid", "Sign in")
                                                .addString("profile", "Name and picture")
                                                .addString("email", "Email address")))))
                        .addSecuritySchemes(BEARER_TOKEN, new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP).scheme("bearer").bearerFormat("JWT")
                                .description("Paste an access token from the central login")));
    }
}
