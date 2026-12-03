package com.centralauth.secrets;

import org.springframework.data.mongodb.repository.MongoRepository;

public interface SecretRepository extends MongoRepository<StoredSecret, String> {
}
