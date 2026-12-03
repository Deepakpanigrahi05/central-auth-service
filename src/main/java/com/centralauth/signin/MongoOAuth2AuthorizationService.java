package com.centralauth.signin;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationServerJackson2Module;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Where Spring Authorization Server keeps sign-ins in progress and the tokens it issued: MongoDB instead
 * of the server's memory. On Vercel several servers may run; with memory, the server that receives
 * POST /oauth2/token often didn't know the code another server had issued ("invalid_grant").
 *
 * Same approach as Spring's own JdbcOAuth2AuthorizationService: the parts Spring needs back
 * (who signed in, the original request, token claims) are stored as JSON with Spring Security's
 * Jackson modules, which only rebuild known, safe classes.
 */
@Component
public class MongoOAuth2AuthorizationService implements OAuth2AuthorizationService {

    /** Kept a while after the last token expires: sign-out with an expired ID token still finds it. */
    static final Duration KEEP_AFTER_EXPIRY = Duration.ofHours(12);
    /** A sign-in that never got a code (user closed the tab) is removed after this. */
    static final Duration UNFINISHED_SIGN_IN = Duration.ofMinutes(10);

    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };

    private final StoredAuthorizationRepository repository;
    private final RegisteredClientRepository apps;
    private final ObjectMapper json = new ObjectMapper();

    public MongoOAuth2AuthorizationService(StoredAuthorizationRepository repository, RegisteredClientRepository apps) {
        this.repository = repository;
        this.apps = apps;
        ClassLoader classLoader = getClass().getClassLoader();
        json.registerModules(SecurityJackson2Modules.getModules(classLoader));
        json.registerModule(new OAuth2AuthorizationServerJackson2Module());
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        repository.save(toStored(authorization));
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        repository.deleteById(authorization.getId());
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return repository.findById(id).map(this::toAuthorization).orElse(null);
    }

    /** tokenType null: the token could be any of them (e.g. token revocation without a hint). */
    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        String hash = sha256(token);
        Optional<StoredAuthorization> found;
        if (tokenType == null) {
            found = Stream.<Optional<StoredAuthorization>>of(
                            repository.findByStateHash(hash), repository.findByAuthorizationCodeHash(hash),
                            repository.findByAccessTokenHash(hash), repository.findByOidcIdTokenHash(hash),
                            repository.findByRefreshTokenHash(hash))
                    .flatMap(Optional::stream).findFirst();
        } else {
            found = switch (tokenType.getValue()) {
                case OAuth2ParameterNames.STATE -> repository.findByStateHash(hash);
                case OAuth2ParameterNames.CODE -> repository.findByAuthorizationCodeHash(hash);
                case OAuth2ParameterNames.ACCESS_TOKEN -> repository.findByAccessTokenHash(hash);
                case OidcParameterNames.ID_TOKEN -> repository.findByOidcIdTokenHash(hash);
                case OAuth2ParameterNames.REFRESH_TOKEN -> repository.findByRefreshTokenHash(hash);
                default -> Optional.empty();
            };
        }
        return found.map(this::toAuthorization).orElse(null);
    }

    // ------------------------------------------------------------------ Spring's object → MongoDB document

    StoredAuthorization toStored(OAuth2Authorization a) {
        StoredAuthorization s = new StoredAuthorization();
        s.setId(a.getId());
        s.setRegisteredClientId(a.getRegisteredClientId());
        s.setPrincipalName(a.getPrincipalName());
        s.setAuthorizationGrantType(a.getAuthorizationGrantType().getValue());
        s.setAuthorizedScopes(new HashSet<>(a.getAuthorizedScopes()));
        s.setAttributes(write(a.getAttributes()));

        String state = a.getAttribute(OAuth2ParameterNames.STATE);
        if (state != null) s.setStateHash(sha256(state));

        Instant latestExpiry = null;

        OAuth2Authorization.Token<OAuth2AuthorizationCode> code = a.getToken(OAuth2AuthorizationCode.class);
        if (code != null) {
            OAuth2AuthorizationCode t = code.getToken();
            s.setAuthorizationCodeValue(t.getTokenValue());
            s.setAuthorizationCodeHash(sha256(t.getTokenValue()));
            s.setAuthorizationCodeIssuedAt(t.getIssuedAt());
            s.setAuthorizationCodeExpiresAt(t.getExpiresAt());
            s.setAuthorizationCodeMetadata(write(code.getMetadata()));
            latestExpiry = later(latestExpiry, t.getExpiresAt());
        }

        OAuth2Authorization.Token<OAuth2AccessToken> access = a.getToken(OAuth2AccessToken.class);
        if (access != null) {
            OAuth2AccessToken t = access.getToken();
            s.setAccessTokenValue(t.getTokenValue());
            s.setAccessTokenHash(sha256(t.getTokenValue()));
            s.setAccessTokenIssuedAt(t.getIssuedAt());
            s.setAccessTokenExpiresAt(t.getExpiresAt());
            s.setAccessTokenMetadata(write(access.getMetadata()));
            s.setAccessTokenType(t.getTokenType().getValue());
            s.setAccessTokenScopes(new HashSet<>(t.getScopes()));
            latestExpiry = later(latestExpiry, t.getExpiresAt());
        }

        OAuth2Authorization.Token<OidcIdToken> idToken = a.getToken(OidcIdToken.class);
        if (idToken != null) {
            OidcIdToken t = idToken.getToken();
            s.setOidcIdTokenValue(t.getTokenValue());
            s.setOidcIdTokenHash(sha256(t.getTokenValue()));
            s.setOidcIdTokenIssuedAt(t.getIssuedAt());
            s.setOidcIdTokenExpiresAt(t.getExpiresAt());
            s.setOidcIdTokenMetadata(write(idToken.getMetadata()));   // includes the claims
            latestExpiry = later(latestExpiry, t.getExpiresAt());
        }

        OAuth2Authorization.Token<OAuth2RefreshToken> refresh = a.getRefreshToken();
        if (refresh != null) {
            OAuth2RefreshToken t = refresh.getToken();
            s.setRefreshTokenValue(t.getTokenValue());
            s.setRefreshTokenHash(sha256(t.getTokenValue()));
            s.setRefreshTokenIssuedAt(t.getIssuedAt());
            s.setRefreshTokenExpiresAt(t.getExpiresAt());
            s.setRefreshTokenMetadata(write(refresh.getMetadata()));
            latestExpiry = later(latestExpiry, t.getExpiresAt());
        }

        s.setExpireAt(latestExpiry == null ? Instant.now().plus(UNFINISHED_SIGN_IN) : latestExpiry.plus(KEEP_AFTER_EXPIRY));
        return s;
    }

    // ------------------------------------------------------------------ MongoDB document → Spring's object

    OAuth2Authorization toAuthorization(StoredAuthorization s) {
        RegisteredClient app = apps.findById(s.getRegisteredClientId());
        if (app == null) return null;   // the app was removed or disabled: its sign-ins no longer count

        OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(app)
                .id(s.getId())
                .principalName(s.getPrincipalName())
                .authorizationGrantType(new AuthorizationGrantType(s.getAuthorizationGrantType()))
                .authorizedScopes(s.getAuthorizedScopes() == null ? new HashSet<>() : new HashSet<>(s.getAuthorizedScopes()))
                .attributes(attributes -> attributes.putAll(read(s.getAttributes())));

        if (s.getAuthorizationCodeValue() != null) {
            builder.token(new OAuth2AuthorizationCode(s.getAuthorizationCodeValue(),
                    s.getAuthorizationCodeIssuedAt(), s.getAuthorizationCodeExpiresAt()),
                    metadata(s.getAuthorizationCodeMetadata()));
        }
        if (s.getAccessTokenValue() != null) {
            OAuth2AccessToken.TokenType type = OAuth2AccessToken.TokenType.BEARER.getValue().equalsIgnoreCase(s.getAccessTokenType())
                    ? OAuth2AccessToken.TokenType.BEARER : new OAuth2AccessToken.TokenType(s.getAccessTokenType());
            builder.token(new OAuth2AccessToken(type, s.getAccessTokenValue(), s.getAccessTokenIssuedAt(),
                    s.getAccessTokenExpiresAt(), s.getAccessTokenScopes()), metadata(s.getAccessTokenMetadata()));
        }
        if (s.getOidcIdTokenValue() != null) {
            Map<String, Object> metadata = read(s.getOidcIdTokenMetadata());
            @SuppressWarnings("unchecked")
            Map<String, Object> claims = (Map<String, Object>) metadata.get(OAuth2Authorization.Token.CLAIMS_METADATA_NAME);
            builder.token(new OidcIdToken(s.getOidcIdTokenValue(), s.getOidcIdTokenIssuedAt(),
                    s.getOidcIdTokenExpiresAt(), claims), m -> m.putAll(metadata));
        }
        if (s.getRefreshTokenValue() != null) {
            builder.token(new OAuth2RefreshToken(s.getRefreshTokenValue(), s.getRefreshTokenIssuedAt(),
                    s.getRefreshTokenExpiresAt()), metadata(s.getRefreshTokenMetadata()));
        }
        return builder.build();
    }

    // ------------------------------------------------------------------ helpers

    private Consumer<Map<String, Object>> metadata(String jsonText) {
        Map<String, Object> values = read(jsonText);
        return m -> m.putAll(values);
    }

    private String write(Map<String, Object> values) {
        try {
            return json.writeValueAsString(values);
        } catch (Exception e) {
            throw new IllegalStateException("Could not store sign-in data: " + e.getMessage(), e);
        }
    }

    private Map<String, Object> read(String jsonText) {
        if (jsonText == null) return Map.of();
        try {
            return json.readValue(jsonText, MAP);
        } catch (Exception e) {
            throw new IllegalStateException("Could not read sign-in data: " + e.getMessage(), e);
        }
    }

    private static Instant later(Instant a, Instant b) {
        if (b == null) return a;
        return a == null || b.isAfter(a) ? b : a;
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
