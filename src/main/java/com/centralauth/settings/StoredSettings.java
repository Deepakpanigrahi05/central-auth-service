package com.centralauth.settings;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Version;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** The one document in the "settings" collection (id "app"): the values plus who changed them last. */
@Document("settings")
public class StoredSettings {

    public static final String ID = "app";

    @Id
    private String id = ID;
    private AppSettings values;
    private Instant updatedAt;
    private String updatedBy;      // user id of the admin, or "environment" for the first copy
    @Version
    private Long version;          // two admins saving at once: the second gets 409 instead of overwriting

    public StoredSettings() {
    }

    public StoredSettings(AppSettings values, Instant updatedAt, String updatedBy) {
        this.values = values;
        this.updatedAt = updatedAt;
        this.updatedBy = updatedBy;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public AppSettings getValues() { return values; }
    public void setValues(AppSettings values) { this.values = values; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public Long getVersion() { return version; }
    public void setVersion(Long version) { this.version = version; }
}
