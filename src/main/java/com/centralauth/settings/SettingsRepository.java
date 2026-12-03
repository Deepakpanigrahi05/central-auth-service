package com.centralauth.settings;

import org.springframework.data.mongodb.repository.MongoRepository;

public interface SettingsRepository extends MongoRepository<StoredSettings, String> {
}
