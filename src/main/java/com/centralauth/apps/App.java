package com.centralauth.apps;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Version;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * An app that signs in through the central login (an OAuth "client"), stored in MongoDB
 * (collection "oauth_clients") instead of application.yml, so admins can add one without a redeploy.
 *
 * All apps are browser / mobile apps: no client secret, PKCE required, Authorization Code flow.
 * (Server-side apps with a secret come with the secrets step.)
 */
@Document("oauth_clients")
public class App {

    @Id
    private String id;                       // internal id (Spring Authorization Server's "registered client id")
    @Indexed(unique = true)
    private String clientId;                 // what apps send, e.g. nutriscan-web
    private String name;                     // shown to admins, e.g. NutriScan
    private List<String> redirectUris = new ArrayList<>();             // where sign-in may return, e.g. https://app/callback
    private List<String> postLogoutRedirectUris = new ArrayList<>();   // where sign-out may return
    private List<String> scopes = new ArrayList<>(List.of("openid", "profile", "email"));
    private int accessTokenMinutes = 30;
    private boolean enabled = true;          // disabled: sign-in refused, the app keeps its settings
    private Instant createdAt;
    private Instant updatedAt;
    private String updatedBy;                // admin user id, or "application.yml" for imported apps
    @Version
    private Long version;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public List<String> getRedirectUris() { return redirectUris; }
    public void setRedirectUris(List<String> redirectUris) { this.redirectUris = redirectUris; }
    public List<String> getPostLogoutRedirectUris() { return postLogoutRedirectUris; }
    public void setPostLogoutRedirectUris(List<String> postLogoutRedirectUris) { this.postLogoutRedirectUris = postLogoutRedirectUris; }
    public List<String> getScopes() { return scopes; }
    public void setScopes(List<String> scopes) { this.scopes = scopes; }
    public int getAccessTokenMinutes() { return accessTokenMinutes; }
    public void setAccessTokenMinutes(int accessTokenMinutes) { this.accessTokenMinutes = accessTokenMinutes; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public Long getVersion() { return version; }
    public void setVersion(Long version) { this.version = version; }
}
