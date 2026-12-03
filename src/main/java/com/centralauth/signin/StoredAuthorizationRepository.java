package com.centralauth.signin;

import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface StoredAuthorizationRepository extends MongoRepository<StoredAuthorization, String> {

    Optional<StoredAuthorization> findByStateHash(String hash);

    Optional<StoredAuthorization> findByAuthorizationCodeHash(String hash);

    Optional<StoredAuthorization> findByAccessTokenHash(String hash);

    Optional<StoredAuthorization> findByOidcIdTokenHash(String hash);

    Optional<StoredAuthorization> findByRefreshTokenHash(String hash);
}
