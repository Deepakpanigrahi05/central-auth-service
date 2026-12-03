package com.centralauth.secrets;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Encrypts secrets before they go to MongoDB, and decrypts them when needed.
 *
 * AES-256-GCM: a 256-bit key from the environment variable SETTINGS_ENCRYPTION_KEY (never in MongoDB),
 * a fresh random 12-byte IV for every encryption, and a tag that detects any change to the stored bytes.
 * The secret's name is bound in as "associated data": a value encrypted as one secret
 * can't be moved to another secret's slot.
 *
 * Stored format: "v1:" + Base64(IV + ciphertext-with-tag).
 */
@Component
public class SecretBox {

    private static final String PREFIX = "v1:";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;   // null when SETTINGS_ENCRYPTION_KEY is not set

    public SecretBox(@Value("${app.secrets.encryption-key:}") String base64Key) {
        if (base64Key == null || base64Key.isBlank()) {
            this.key = null;
            return;
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(base64Key.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("SETTINGS_ENCRYPTION_KEY is not valid Base64");
        }
        if (bytes.length != 32) {
            throw new IllegalStateException("SETTINGS_ENCRYPTION_KEY must be 32 bytes (Base64 of 32 random bytes), got " + bytes.length);
        }
        this.key = new SecretKeySpec(bytes, "AES");
    }

    /** False when SETTINGS_ENCRYPTION_KEY is not set: secrets can't be stored, only read from the environment. */
    public boolean isAvailable() {
        return key != null;
    }

    public String encrypt(String name, String plaintext) {
        requireKey();
        try {
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            byte[] sealed = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return PREFIX + Base64.getEncoder().encodeToString(ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not encrypt " + name, e);
        }
    }

    public String decrypt(String name, String stored) {
        requireKey();
        if (stored == null || !stored.startsWith(PREFIX)) throw new IllegalStateException("Unknown format for secret " + name);
        try {
            byte[] all = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, all, 0, IV_BYTES));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(all, IV_BYTES, all.length - IV_BYTES), StandardCharsets.UTF_8);
        } catch (AEADBadTagException e) {
            throw new IllegalStateException("Secret " + name + " can't be decrypted: wrong SETTINGS_ENCRYPTION_KEY, or the stored value was changed");
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Secret " + name + " can't be decrypted", e);
        }
    }

    private void requireKey() {
        if (key == null) throw new IllegalStateException("SETTINGS_ENCRYPTION_KEY is not set");
    }
}
