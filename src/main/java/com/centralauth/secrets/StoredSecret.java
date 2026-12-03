package com.centralauth.secrets;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Version;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** One secret in MongoDB (collection "secrets"): only the encrypted value, never the plain one. */
@Document("secrets")
public class StoredSecret {

    @Id
    private String name;          // e.g. google-client-secret, signing-key
    private String ciphertext;    // SecretBox format "v1:…"
    private String hint;          // e.g. "…x9f2" so admins can recognise it, or "set"
    private Instant updatedAt;
    private String updatedBy;
    @Version
    private Long version;

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getCiphertext() { return ciphertext; }
    public void setCiphertext(String ciphertext) { this.ciphertext = ciphertext; }
    public String getHint() { return hint; }
    public void setHint(String hint) { this.hint = hint; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public Long getVersion() { return version; }
    public void setVersion(Long version) { this.version = version; }
}
