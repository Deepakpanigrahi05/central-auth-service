package com.centralauth.web;

import com.centralauth.apps.App;
import com.centralauth.apps.AppRepository;
import com.centralauth.audit.AuditLogRepository;
import com.centralauth.secrets.SecretRepository;
import com.centralauth.signin.StoredAuthorizationRepository;
import com.centralauth.settings.SettingsRepository;
import com.centralauth.user.UserDataMigration;
import com.centralauth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Swagger UI and the OpenAPI document (the whole app, MongoDB replaced). */
@SpringBootTest(properties = {
        "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.mongo.MongoAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.data.mongo.MongoDataAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.data.mongo.MongoRepositoriesAutoConfiguration",
        "management.health.mongo.enabled=false",
        "app.sessions.store=memory"})
@AutoConfigureMockMvc
class ApiDocsTest {

    @Autowired MockMvc mvc;
    @MockitoBean UserRepository userRepository;
    @MockitoBean SettingsRepository settingsRepository;   // MongoDB is replaced: no stored settings → environment values
    @MockitoBean AuditLogRepository auditLogRepository;
    @MockitoBean AppRepository appRepository;
    @MockitoBean StoredAuthorizationRepository storedAuthorizationRepository;
    @MockitoBean SecretRepository secretRepository;   // no secrets stored → environment values, new signing key
    @MockitoBean UserDataMigration migration;

    @Test
    void openApiDocumentDescribesTheApiAndTheCentralLogin() throws Exception {
        mvc.perform(get("/v3/api-docs"))                                   // public, no sign-in
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.info.title").value("Central Auth Service API"))
                .andExpect(jsonPath("$.paths['/api/users/me'].get.summary").value("My profile"))
                .andExpect(jsonPath("$.paths['/api/users/{id}/roles'].put").exists())
                .andExpect(jsonPath("$.paths['/api/users/me/password'].put").exists())
                .andExpect(jsonPath("$.paths['/login']").doesNotExist())      // HTML pages are not API
                .andExpect(jsonPath("$.components.securitySchemes['central-login'].flows.authorizationCode.authorizationUrl")
                        .value("http://localhost:8081/oauth2/authorize"))
                .andExpect(jsonPath("$.components.securitySchemes['bearer-token'].scheme").value("bearer"));
    }

    @Test
    void swaggerUiIsServed() throws Exception {
        mvc.perform(get("/swagger-ui.html")).andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", containsString("/swagger-ui/index.html")));
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
    }

    @Test
    void swaggerUiIsARegisteredAppOfTheCentralLogin() throws Exception {
        // Apps live in MongoDB (replaced here): this is the swagger-ui app as AppImport copies it from application.yml
        App swagger = new App();
        swagger.setId("swagger-id");
        swagger.setClientId("swagger-ui");
        swagger.setName("swagger-ui");
        swagger.setRedirectUris(java.util.List.of("http://127.0.0.1:8081/swagger-ui/oauth2-redirect.html"));
        org.mockito.Mockito.when(appRepository.findByClientId("swagger-ui")).thenReturn(java.util.Optional.of(swagger));

        String authorize = UriComponentsBuilder.fromPath("/oauth2/authorize")
                .queryParam("response_type", "code").queryParam("client_id", "swagger-ui")
                .queryParam("redirect_uri", "http://127.0.0.1:8081/swagger-ui/oauth2-redirect.html")
                .queryParam("scope", "openid").queryParam("state", "s")
                .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                .queryParam("code_challenge_method", "S256").encode().build().toUriString();

        mvc.perform(get(authorize).accept("text/html"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith("http://localhost/login")));   // known app → sign in
    }
}
