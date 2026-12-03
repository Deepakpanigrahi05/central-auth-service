package com.centralauth.apps;

import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface AppRepository extends MongoRepository<App, String> {

    Optional<App> findByClientId(String clientId);

    List<App> findByEnabledTrue();

    List<App> findAllByOrderByClientIdAsc();
}
