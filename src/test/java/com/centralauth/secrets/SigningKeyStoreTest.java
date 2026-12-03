package com.centralauth.secrets;

import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The signing key survives restarts and is shared by every server. */
class SigningKeyStoreTest {

    private final Map<String, StoredSecret> db = new HashMap<>();
    private final SecretBox box = new SecretBox(Base64.getEncoder().encodeToString(new byte[32]));

    private SecretRepository repository() {
        SecretRepository repository = mock(SecretRepository.class);
        when(repository.findById(anyString())).thenAnswer(call -> Optional.ofNullable(db.get((String) call.getArgument(0))));
        when(repository.save(any())).thenAnswer(call -> {
            StoredSecret s = call.getArgument(0);
            db.put(s.getName(), s);
            return s;
        });
        return repository;
    }

    @Test
    void firstStartCreatesTheKeyAndLaterStartsLoadTheSameOne() {
        RSAKey first = new SigningKeyStore(repository(), box).loadOrCreate();
        RSAKey afterRestart = new SigningKeyStore(repository(), box).loadOrCreate();   // or another server

        assertThat(afterRestart.getKeyID()).isEqualTo(first.getKeyID());
        assertThat(afterRestart.toPublicJWK()).isEqualTo(first.toPublicJWK());
        assertThat(afterRestart.isPrivate()).isTrue();
        assertThat(db.get("signing-key").getCiphertext()).doesNotContain("\"d\"");   // private key is encrypted
    }

    @Test
    void withoutEncryptionKeyEachStartGetsANewKey() {
        SecretBox noKey = new SecretBox("");

        RSAKey a = new SigningKeyStore(repository(), noKey).loadOrCreate();
        RSAKey b = new SigningKeyStore(repository(), noKey).loadOrCreate();

        assertThat(a.getKeyID()).isNotEqualTo(b.getKeyID());
        assertThat(db).isEmpty();
    }
}
