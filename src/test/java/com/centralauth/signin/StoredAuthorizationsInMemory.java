package com.centralauth.signin;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** A StoredAuthorizationRepository backed by a map: the real MongoDB documents, without MongoDB. */
public final class StoredAuthorizationsInMemory {

    private StoredAuthorizationsInMemory() {
    }

    public static StoredAuthorizationRepository create(Map<String, StoredAuthorization> db) {
        StoredAuthorizationRepository repository = mock(StoredAuthorizationRepository.class);
        when(repository.save(any())).thenAnswer(call -> {
            StoredAuthorization s = call.getArgument(0);
            db.put(s.getId(), s);
            return s;
        });
        when(repository.findById(anyString())).thenAnswer(call -> Optional.ofNullable(db.get((String) call.getArgument(0))));
        doAnswer(call -> db.remove((String) call.getArgument(0))).when(repository).deleteById(anyString());
        when(repository.findByStateHash(anyString())).thenAnswer(call -> by(db, StoredAuthorization::getStateHash, call.getArgument(0)));
        when(repository.findByAuthorizationCodeHash(anyString())).thenAnswer(call -> by(db, StoredAuthorization::getAuthorizationCodeHash, call.getArgument(0)));
        when(repository.findByAccessTokenHash(anyString())).thenAnswer(call -> by(db, StoredAuthorization::getAccessTokenHash, call.getArgument(0)));
        when(repository.findByOidcIdTokenHash(anyString())).thenAnswer(call -> by(db, StoredAuthorization::getOidcIdTokenHash, call.getArgument(0)));
        when(repository.findByRefreshTokenHash(anyString())).thenAnswer(call -> by(db, StoredAuthorization::getRefreshTokenHash, call.getArgument(0)));
        return repository;
    }

    public static StoredAuthorizationRepository create() {
        return create(new HashMap<>());
    }

    private static Optional<StoredAuthorization> by(Map<String, StoredAuthorization> db,
                                                    Function<StoredAuthorization, String> field, String hash) {
        return db.values().stream().filter(s -> hash.equals(field.apply(s))).findFirst();
    }
}
