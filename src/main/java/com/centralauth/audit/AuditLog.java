package com.centralauth.audit;

import com.centralauth.monitoring.AuthEvents;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

/**
 * Records admin changes twice: in the AUDIT log + metrics (AuthEvents, as before)
 * and in MongoDB, so admins can read the history in the portal.
 * Callers must never pass secret values in "details".
 */
@Service
public class AuditLog {

    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);

    private final AuditLogRepository repository;
    private final AuthEvents events;

    public AuditLog(AuditLogRepository repository, AuthEvents events) {
        this.repository = repository;
        this.events = events;
    }

    public void record(String actor, String action, String details) {
        events.adminAction(action.replace('.', '_'), actor, action, details);
        try {
            repository.save(new AuditEntry(Instant.now(), actor, action, details));
        } catch (DataAccessException e) {
            // the change itself already happened; the AUDIT log line above still has it
            log.warn("Could not store audit entry {} in MongoDB: {}", action, e.getMessage());
        }
    }

    public List<AuditEntry> latest() {
        return repository.findTop100ByOrderByAtDesc();
    }
}
