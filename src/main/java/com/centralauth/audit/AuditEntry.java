package com.centralauth.audit;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * One admin change, kept in MongoDB (collection "audit_log") so the portal can show the history.
 * Never holds secret values: only what was changed, by whom, when. Entries are deleted after a year.
 */
@Document("audit_log")
public class AuditEntry {

    @Id
    private String id;
    @Indexed(expireAfter = "365d")
    private Instant at;
    private String actor;      // user id of the admin
    private String action;     // e.g. settings.update
    private String details;    // e.g. "changed signUpMode, corsAllowedOrigins"

    public AuditEntry() {
    }

    public AuditEntry(Instant at, String actor, String action, String details) {
        this.at = at;
        this.actor = actor;
        this.action = action;
        this.details = details;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public Instant getAt() { return at; }
    public void setAt(Instant at) { this.at = at; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }
}
