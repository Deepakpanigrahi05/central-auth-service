package com.centralauth.audit;

import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AuditLogRepository extends MongoRepository<AuditEntry, String> {

    /** The newest 100 entries, newest first. */
    List<AuditEntry> findTop100ByOrderByAtDesc();
}
