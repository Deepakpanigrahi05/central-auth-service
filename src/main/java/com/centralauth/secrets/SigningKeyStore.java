package com.centralauth.secrets;

import com.nimbusds.jose.jwk.RSAKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Component;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.UUID;

/**
 * The RSA key that signs every token, kept encrypted in MongoDB (secret "signing-key").
 *
 * Before: a new key at every start, so a restart (or a second server on Vercel) made every token invalid.
 * Now: the first server creates the key and stores it; every later start and every other server loads
 * the same key. Without SETTINGS_ENCRYPTION_KEY it falls back to a new key per start (as before).
 */
@Component
public class SigningKeyStore {

    private static final Logger log = LoggerFactory.getLogger(SigningKeyStore.class);
    static final String NAME = "signing-key";

    private final SecretRepository repository;
    private final SecretBox box;

    public SigningKeyStore(SecretRepository repository, SecretBox box) {
        this.repository = repository;
        this.box = box;
    }

    public RSAKey loadOrCreate() {
        if (!box.isAvailable()) {
            log.warn("SETTINGS_ENCRYPTION_KEY is not set: using a new signing key for this run only. "
                    + "Tokens stop working after a restart, and several servers won't accept each other's tokens.");
            return generate();
        }
        return repository.findById(NAME).map(this::read).orElseGet(this::createAndStore);
    }

    private RSAKey createAndStore() {
        RSAKey key = generate();
        StoredSecret secret = new StoredSecret();
        secret.setName(NAME);
        secret.setCiphertext(box.encrypt(NAME, key.toJSONString()));   // includes the private key: encrypted
        secret.setHint("kid " + key.getKeyID().substring(0, 8));
        secret.setUpdatedAt(Instant.now());
        secret.setUpdatedBy("system");
        try {
            repository.save(secret);
            log.info("Created a new token signing key ({}) and stored it encrypted in MongoDB", secret.getHint());
            return key;
        } catch (DuplicateKeyException e) {
            // another server stored one at the same moment: use that one, so we all sign alike
            return repository.findById(NAME).map(this::read).orElse(key);
        }
    }

    /** A wrong SETTINGS_ENCRYPTION_KEY makes decrypt() throw: we stop with a clear message rather than start
     *  with a different key, which would silently break the tokens of every other server. */
    private RSAKey read(StoredSecret secret) {
        try {
            RSAKey key = RSAKey.parse(box.decrypt(NAME, secret.getCiphertext()));
            log.info("Loaded the token signing key ({}) from MongoDB", secret.getHint());
            return key;
        } catch (ParseException e) {
            throw new IllegalStateException("The stored signing key is damaged", e);
        }
    }

    /** A new 2048-bit RSA key with a random key id. */
    public static RSAKey generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey((RSAPrivateKey) keyPair.getPrivate())
                    .keyID(UUID.randomUUID().toString())
                    .build();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA is not available", e);
        }
    }
}
