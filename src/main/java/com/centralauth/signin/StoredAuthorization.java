package com.centralauth.signin;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.Set;

/**
 * One sign-in of a user to an app, as Spring Authorization Server tracks it: the "state" while the user
 * is signing in, then the one-time code, then the tokens issued for it. Stored in MongoDB
 * (collection oauth_authorizations) so every server sees the same sign-ins.
 *
 * Lookups go by the SHA-256 hash of a code / token (…Hash fields, indexed), not by the value itself.
 * MongoDB deletes a document by itself after expireAt (TTL index).
 */
@Document("oauth_authorizations")
public class StoredAuthorization {

    @Id
    private String id;
    private String registeredClientId;
    private String principalName;
    private String authorizationGrantType;
    private Set<String> authorizedScopes;
    private String attributes;                 // JSON (who signed in, the original request, …)

    @Indexed(sparse = true)
    private String stateHash;

    private String authorizationCodeValue;
    @Indexed(sparse = true)
    private String authorizationCodeHash;
    private Instant authorizationCodeIssuedAt;
    private Instant authorizationCodeExpiresAt;
    private String authorizationCodeMetadata;  // JSON

    private String accessTokenValue;
    @Indexed(sparse = true)
    private String accessTokenHash;
    private Instant accessTokenIssuedAt;
    private Instant accessTokenExpiresAt;
    private String accessTokenMetadata;
    private String accessTokenType;
    private Set<String> accessTokenScopes;

    private String oidcIdTokenValue;
    @Indexed(sparse = true)
    private String oidcIdTokenHash;
    private Instant oidcIdTokenIssuedAt;
    private Instant oidcIdTokenExpiresAt;
    private String oidcIdTokenMetadata;

    private String refreshTokenValue;
    @Indexed(sparse = true)
    private String refreshTokenHash;
    private Instant refreshTokenIssuedAt;
    private Instant refreshTokenExpiresAt;
    private String refreshTokenMetadata;

    @Indexed(expireAfter = "0s")
    private Instant expireAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getRegisteredClientId() { return registeredClientId; }
    public void setRegisteredClientId(String v) { this.registeredClientId = v; }
    public String getPrincipalName() { return principalName; }
    public void setPrincipalName(String v) { this.principalName = v; }
    public String getAuthorizationGrantType() { return authorizationGrantType; }
    public void setAuthorizationGrantType(String v) { this.authorizationGrantType = v; }
    public Set<String> getAuthorizedScopes() { return authorizedScopes; }
    public void setAuthorizedScopes(Set<String> v) { this.authorizedScopes = v; }
    public String getAttributes() { return attributes; }
    public void setAttributes(String v) { this.attributes = v; }
    public String getStateHash() { return stateHash; }
    public void setStateHash(String v) { this.stateHash = v; }
    public String getAuthorizationCodeValue() { return authorizationCodeValue; }
    public void setAuthorizationCodeValue(String v) { this.authorizationCodeValue = v; }
    public String getAuthorizationCodeHash() { return authorizationCodeHash; }
    public void setAuthorizationCodeHash(String v) { this.authorizationCodeHash = v; }
    public Instant getAuthorizationCodeIssuedAt() { return authorizationCodeIssuedAt; }
    public void setAuthorizationCodeIssuedAt(Instant v) { this.authorizationCodeIssuedAt = v; }
    public Instant getAuthorizationCodeExpiresAt() { return authorizationCodeExpiresAt; }
    public void setAuthorizationCodeExpiresAt(Instant v) { this.authorizationCodeExpiresAt = v; }
    public String getAuthorizationCodeMetadata() { return authorizationCodeMetadata; }
    public void setAuthorizationCodeMetadata(String v) { this.authorizationCodeMetadata = v; }
    public String getAccessTokenValue() { return accessTokenValue; }
    public void setAccessTokenValue(String v) { this.accessTokenValue = v; }
    public String getAccessTokenHash() { return accessTokenHash; }
    public void setAccessTokenHash(String v) { this.accessTokenHash = v; }
    public Instant getAccessTokenIssuedAt() { return accessTokenIssuedAt; }
    public void setAccessTokenIssuedAt(Instant v) { this.accessTokenIssuedAt = v; }
    public Instant getAccessTokenExpiresAt() { return accessTokenExpiresAt; }
    public void setAccessTokenExpiresAt(Instant v) { this.accessTokenExpiresAt = v; }
    public String getAccessTokenMetadata() { return accessTokenMetadata; }
    public void setAccessTokenMetadata(String v) { this.accessTokenMetadata = v; }
    public String getAccessTokenType() { return accessTokenType; }
    public void setAccessTokenType(String v) { this.accessTokenType = v; }
    public Set<String> getAccessTokenScopes() { return accessTokenScopes; }
    public void setAccessTokenScopes(Set<String> v) { this.accessTokenScopes = v; }
    public String getOidcIdTokenValue() { return oidcIdTokenValue; }
    public void setOidcIdTokenValue(String v) { this.oidcIdTokenValue = v; }
    public String getOidcIdTokenHash() { return oidcIdTokenHash; }
    public void setOidcIdTokenHash(String v) { this.oidcIdTokenHash = v; }
    public Instant getOidcIdTokenIssuedAt() { return oidcIdTokenIssuedAt; }
    public void setOidcIdTokenIssuedAt(Instant v) { this.oidcIdTokenIssuedAt = v; }
    public Instant getOidcIdTokenExpiresAt() { return oidcIdTokenExpiresAt; }
    public void setOidcIdTokenExpiresAt(Instant v) { this.oidcIdTokenExpiresAt = v; }
    public String getOidcIdTokenMetadata() { return oidcIdTokenMetadata; }
    public void setOidcIdTokenMetadata(String v) { this.oidcIdTokenMetadata = v; }
    public String getRefreshTokenValue() { return refreshTokenValue; }
    public void setRefreshTokenValue(String v) { this.refreshTokenValue = v; }
    public String getRefreshTokenHash() { return refreshTokenHash; }
    public void setRefreshTokenHash(String v) { this.refreshTokenHash = v; }
    public Instant getRefreshTokenIssuedAt() { return refreshTokenIssuedAt; }
    public void setRefreshTokenIssuedAt(Instant v) { this.refreshTokenIssuedAt = v; }
    public Instant getRefreshTokenExpiresAt() { return refreshTokenExpiresAt; }
    public void setRefreshTokenExpiresAt(Instant v) { this.refreshTokenExpiresAt = v; }
    public String getRefreshTokenMetadata() { return refreshTokenMetadata; }
    public void setRefreshTokenMetadata(String v) { this.refreshTokenMetadata = v; }
    public Instant getExpireAt() { return expireAt; }
    public void setExpireAt(Instant v) { this.expireAt = v; }
}
