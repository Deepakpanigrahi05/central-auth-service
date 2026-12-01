package com.centralauth.user;

import java.time.Instant;

/**
 * One way a user can sign in, e.g. { provider: "google", subject: "1123…" }.
 *
 *  - provider:      "local" (email + password) or "google"
 *  - subject:       the provider's id for this person ("sub"); for "local" it is the email
 *  - emailVerified: did this provider confirm the person owns the email address?
 */
public class LinkedIdentity {

    private String provider;
    private String subject;
    private boolean emailVerified;
    private Instant linkedAt;

    public LinkedIdentity() {
    }

    public LinkedIdentity(String provider, String subject, boolean emailVerified) {
        this.provider = provider;
        this.subject = subject;
        this.emailVerified = emailVerified;
        this.linkedAt = Instant.now();
    }

    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }

    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }

    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }

    public Instant getLinkedAt() { return linkedAt; }
    public void setLinkedAt(Instant linkedAt) { this.linkedAt = linkedAt; }
}
