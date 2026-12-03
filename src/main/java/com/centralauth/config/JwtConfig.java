package com.centralauth.config;

import com.centralauth.secrets.SigningKeyStore;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;


/**
 * The RSA key pair that signs all tokens.
 *  - The authorization server signs with the private key (via the JWKSource bean).
 *  - Everyone checks with the public key, published at /oauth2/jwks.
 * The key comes from MongoDB, encrypted (SigningKeyStore), so it survives restarts and is shared by
 * every server. Without SigningKeyStore (some tests) a new key is made for this run.
 */
@Configuration
public class JwtConfig {

    private final RSAKey rsaKey;

    public JwtConfig(ObjectProvider<SigningKeyStore> store) {
        SigningKeyStore keys = store.getIfAvailable();
        this.rsaKey = keys != null ? keys.loadOrCreate() : SigningKeyStore.generate();
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    /** Checks access tokens sent to /api/** and /userinfo: signature, expiry, issuer and typ = "access". */
    @Bean
    public JwtDecoder jwtDecoder(@Value("${spring.security.oauth2.authorizationserver.issuer}") String issuer) {
        try {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build();
            OAuth2TokenValidator<Jwt> accessTokensOnly = jwt -> "access".equals(jwt.getClaimAsString("typ"))
                    ? OAuth2TokenValidatorResult.success()
                    : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Not an access token", null));
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    JwtValidators.createDefaultWithIssuer(issuer), accessTokensOnly));
            return decoder;
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not read the public key", e);
        }
    }

}
