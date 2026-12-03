package com.centralauth.secrets;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;

import java.util.Iterator;
import java.util.List;

/**
 * "Continue with Google": builds Google's registration on each use, with the client secret from
 * SecretService (MongoDB, or GOOGLE_CLIENT_SECRET while none is stored). So an admin can replace the
 * Google secret in the portal and the next Google sign-in uses it, without a restart.
 * Replaces the fixed registration Spring Boot would build from application.yml.
 * Iterable: the login page lists the buttons from it.
 */
@Component
public class GoogleClientRegistrationRepository implements ClientRegistrationRepository, Iterable<ClientRegistration> {

    static final String GOOGLE = "google";

    private final String clientId;
    private final SecretService secrets;

    public GoogleClientRegistrationRepository(
            @Value("${spring.security.oauth2.client.registration.google.client-id:}") String clientId,
            SecretService secrets) {
        this.clientId = clientId;
        this.secrets = secrets;
    }

    @Override
    public ClientRegistration findByRegistrationId(String registrationId) {
        return GOOGLE.equals(registrationId) ? google() : null;
    }

    @Override
    public Iterator<ClientRegistration> iterator() {
        return List.of(google()).iterator();
    }

    private ClientRegistration google() {
        return CommonOAuth2Provider.GOOGLE.getBuilder(GOOGLE)
                .clientId(clientId.isBlank() ? "not-set" : clientId)   // Spring requires some text here
                .clientSecret(secrets.value(SecretName.GOOGLE_CLIENT_SECRET).orElse(""))
                .scope("openid", "profile", "email")
                .build();
    }
}
