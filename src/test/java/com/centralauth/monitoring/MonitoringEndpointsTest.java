package com.centralauth.monitoring;

import com.centralauth.user.LinkedIdentity;
import com.centralauth.user.User;
import com.centralauth.apps.AppRepository;
import com.centralauth.audit.AuditLogRepository;
import com.centralauth.secrets.SecretRepository;
import com.centralauth.signin.StoredAuthorizationRepository;
import com.centralauth.settings.SettingsRepository;
import com.centralauth.user.UserDataMigration;
import com.centralauth.user.UserRepository;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The whole application (only MongoDB is replaced): who may see which /actuator endpoint,
 * the auth metrics in Prometheus format, and the traceId in the X-Trace-Id header and in the log.
 */
@SpringBootTest(properties = {
        "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.mongo.MongoAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.data.mongo.MongoDataAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.data.mongo.MongoRepositoriesAutoConfiguration",
        "management.health.mongo.enabled=false",
        "app.sessions.store=memory",
        "app.monitoring.password=scrape-secret"})
@AutoConfigureMockMvc
@AutoConfigureObservability                         // metrics and tracing as in production
@ExtendWith(OutputCaptureExtension.class)
class MonitoringEndpointsTest {

    @Autowired MockMvc mvc;
    @Autowired JWKSource<SecurityContext> keys;
    @Autowired AuthEvents events;
    @MockitoBean UserRepository userRepository;
    @MockitoBean SettingsRepository settingsRepository;   // MongoDB is replaced: no stored settings → environment values
    @MockitoBean AuditLogRepository auditLogRepository;
    @MockitoBean AppRepository appRepository;
    @MockitoBean StoredAuthorizationRepository storedAuthorizationRepository;
    @MockitoBean SecretRepository secretRepository;   // no secrets stored → environment values, new signing key
    @MockitoBean UserDataMigration migration;          // needs a real MongoDB

    /** An access token as the central login would issue it. */
    private String token(String... roles) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("http://localhost:8081").subject("u-1").audience(List.of("account-portal"))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300))
                .claim("typ", "access").claim("roles", List.of(roles)).build();
        return new NimbusJwtEncoder(keys).encode(JwtEncoderParameters.from(
                JwsHeader.with(SignatureAlgorithm.RS256).build(), claims)).getTokenValue();
    }

    @Test
    void healthAndInfoAreOpenButDetailsAreForAdminsOnly() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").doesNotExist());
        mvc.perform(get("/actuator/health").header("Authorization", "Bearer " + token("ROLE_USER", "ROLE_ADMIN")))
                .andExpect(jsonPath("$.components").exists());
        mvc.perform(get("/actuator/health/liveness")).andExpect(status().isOk());
        mvc.perform(get("/actuator/info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.app.name").value("central-auth-service"));
    }

    @Test
    void prometheusNeedsTheMonitoringPassword() throws Exception {
        events.loginFailed("local", "bad_credentials", "x@example.com", "127.0.0.1");

        mvc.perform(get("/actuator/prometheus")).andExpect(status().isUnauthorized());
        mvc.perform(get("/actuator/prometheus").with(httpBasic("monitoring", "wrong"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/actuator/prometheus").header("Authorization", "Bearer " + token("ROLE_USER", "ROLE_ADMIN")))
                .andExpect(status().isForbidden());                         // even admins: only Prometheus reads this
        mvc.perform(get("/actuator/prometheus").with(httpBasic("monitoring", "scrape-secret")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("auth_login_total{")))
                .andExpect(content().string(containsString("reason=\"bad_credentials\"")))
                .andExpect(content().string(containsString("application=\"central-auth-service\"")));
    }

    @Test
    void appUsersCannotUseTheirPasswordOnActuator() throws Exception {
        User deepak = new User();
        deepak.setId("u-1");
        deepak.setEmail("deepak@example.com");
        deepak.setRoles(java.util.Set.of("ROLE_USER", "ROLE_ADMIN"));
        deepak.setPasswordHash(new BCryptPasswordEncoder().encode("Password123"));
        deepak.getIdentities().add(new LinkedIdentity("local", "deepak@example.com", false));
        when(userRepository.findByEmail(anyString())).thenReturn(Optional.of(deepak));

        mvc.perform(get("/actuator/metrics").with(httpBasic("deepak@example.com", "Password123")))
                .andExpect(status().isUnauthorized());                      // Basic is for the monitoring user only
        mvc.perform(get("/actuator/prometheus").with(httpBasic("deepak@example.com", "Password123")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void metricsAndLoggersAreForAdmins() throws Exception {
        mvc.perform(get("/actuator/metrics")).andExpect(status().isUnauthorized());
        mvc.perform(get("/actuator/metrics").header("Authorization", "Bearer " + token("ROLE_USER")))
                .andExpect(status().isForbidden());
        mvc.perform(get("/actuator/metrics").header("Authorization", "Bearer " + token("ROLE_USER", "ROLE_ADMIN")))
                .andExpect(status().isOk());
        mvc.perform(post("/actuator/loggers/AUDIT").header("Authorization", "Bearer " + token("ROLE_USER", "ROLE_ADMIN"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"configuredLevel\":\"DEBUG\"}"))
                .andExpect(status().isNoContent());                         // change a log level without restart
        mvc.perform(get("/actuator/env").header("Authorization", "Bearer " + token("ROLE_USER", "ROLE_ADMIN")))
                .andExpect(status().is3xxRedirection());                    // not exposed (would show settings): not an endpoint at all
    }

    @Test
    void everyResponseCarriesItsTraceIdWhichIsAlsoInTheLog(CapturedOutput output) throws Exception {
        String traceId = mvc.perform(post("/login").with(csrf())
                        .param("username", "nobody@example.com").param("password", "wrong-password"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().exists("X-Trace-Id"))
                .andReturn().getResponse().getHeader("X-Trace-Id");

        assertThat(traceId).matches("[0-9a-f]{16,32}");
        assertThat(output.getOut()).contains("login.failure method=local reason=bad_credentials")
                .contains(traceId)                                          // the audit line carries the traceId
                .doesNotContain("wrong-password");

        mvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized())
                .andExpect(header().exists("X-Trace-Id"));                  // also on errors
    }
}
