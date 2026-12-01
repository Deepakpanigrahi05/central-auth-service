package com.centralauth.user;

import org.springframework.data.mongodb.repository.MongoRepository;
import org.springframework.data.mongodb.repository.Query;

import java.util.Optional;

public interface UserRepository extends MongoRepository<User, String> {

    Optional<User> findByEmail(String email);

    /** The user that has this sign-in method, e.g. ("google", "1123…"). */
    @Query("{ 'identities': { '$elemMatch': { 'provider': ?0, 'subject': ?1 } } }")
    Optional<User> findByIdentity(String provider, String subject);

    /** How many users have this role, e.g. "ROLE_ADMIN". */
    @Query(value = "{ 'roles': ?0 }", count = true)
    long countWithRole(String role);
}
