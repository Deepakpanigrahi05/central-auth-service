package com.centralauth.secrets;

import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** AES-256-GCM: round trip, a new IV each time, and tampering or the wrong key is detected. */
class SecretBoxTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);              // all zeros: tests only
    private static final String OTHER_KEY = Base64.getEncoder().encodeToString(new byte[] {
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32});

    private final SecretBox box = new SecretBox(KEY);

    @Test
    void encryptsAndDecrypts() {
        String stored = box.encrypt("google-client-secret", "GOCSPX-abc");

        assertThat(stored).startsWith("v1:").doesNotContain("GOCSPX");
        assertThat(box.decrypt("google-client-secret", stored)).isEqualTo("GOCSPX-abc");
    }

    @Test
    void sameValueEncryptsDifferentlyEachTime() {
        assertThat(box.encrypt("n", "same")).isNotEqualTo(box.encrypt("n", "same"));   // random IV
    }

    @Test
    void aValueCannotBeMovedToAnotherSecret() {
        String stored = box.encrypt("google-client-secret", "GOCSPX-abc");

        assertThatThrownBy(() -> box.decrypt("monitoring-password", stored)).hasMessageContaining("can't be decrypted");
    }

    @Test
    void wrongKeyOrChangedBytesAreDetected() {
        String stored = box.encrypt("n", "value");
        char last = stored.charAt(stored.length() - 3);
        String tampered = stored.substring(0, stored.length() - 3) + (last == 'A' ? 'B' : 'A') + stored.substring(stored.length() - 2);

        assertThatThrownBy(() -> new SecretBox(OTHER_KEY).decrypt("n", stored)).hasMessageContaining("wrong SETTINGS_ENCRYPTION_KEY");
        assertThatThrownBy(() -> box.decrypt("n", tampered)).hasMessageContaining("can't be decrypted");
    }

    @Test
    void keyMustBe32Bytes() {
        assertThatThrownBy(() -> new SecretBox(Base64.getEncoder().encodeToString(new byte[16])))
                .hasMessageContaining("must be 32 bytes");
        assertThat(new SecretBox("").isAvailable()).isFalse();
    }
}
