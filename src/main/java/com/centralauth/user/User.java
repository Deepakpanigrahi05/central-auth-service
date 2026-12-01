package com.centralauth.user;

import com.fasterxml.jackson.annotation.JsonIgnore;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Transient;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One person = one user, stored in the "users" collection.
 *
 * A user can sign in in several ways (email + password, Google). Each way is a
 * LinkedIdentity in "identities". The email is unique: two users never share an email.
 * The indexes are created by UserDataMigration at startup.
 */
@Document(collection = "users")
public class User {

    @Id
    private String id;

    private String email;                                     // unique (lower case)
    private boolean emailVerified;                            // true once Google confirmed the address
    private String name;
    private String pictureUrl;
    private Set<String> roles = new HashSet<>();
    private List<LinkedIdentity> identities = new ArrayList<>();
    private Instant createdAt;
    private Instant lastLoginAt;
    private Instant invitedAt;                                // set when an admin invited this email
    private String invitedBy;                                 // id of that admin

    @JsonIgnore                   // never sent in API responses
    private String passwordHash;  // only when the user has a "local" identity (BCrypt hash)

    /** The sign-in methods of this user, e.g. ["local", "google"]. Shown in API responses, not stored. */
    @Transient
    public List<String> getProviders() {
        return identities.stream().map(LinkedIdentity::getProvider).distinct().toList();
    }

    public boolean hasProvider(String provider) {
        return identities.stream().anyMatch(i -> provider.equals(i.getProvider()));
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getPictureUrl() { return pictureUrl; }
    public void setPictureUrl(String pictureUrl) { this.pictureUrl = pictureUrl; }

    public Set<String> getRoles() { return roles; }
    public void setRoles(Set<String> roles) { this.roles = roles; }

    public List<LinkedIdentity> getIdentities() { return identities; }
    public void setIdentities(List<LinkedIdentity> identities) { this.identities = identities; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }

    public Instant getInvitedAt() { return invitedAt; }
    public void setInvitedAt(Instant invitedAt) { this.invitedAt = invitedAt; }

    public String getInvitedBy() { return invitedBy; }
    public void setInvitedBy(String invitedBy) { this.invitedBy = invitedBy; }

    /** Invited by an admin but never signed in yet. Shown in API responses, not stored. */
    @Transient
    public boolean isPendingInvite() {
        return invitedAt != null && identities.isEmpty();
    }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }
}
