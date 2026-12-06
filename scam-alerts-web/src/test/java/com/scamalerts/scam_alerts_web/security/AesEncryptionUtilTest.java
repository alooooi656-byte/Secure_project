package com.scamalerts.scam_alerts_web.security;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AesEncryptionUtilTest {

    @Test
    void encryptAndDecryptRoundTripWithRandomIvAndIntegrityCheck() {
        byte[] randomKey = new byte[32];
        new SecureRandom().nextBytes(randomKey);
        AesEncryptionUtil util = new AesEncryptionUtil(Base64.getEncoder().encodeToString(randomKey));
        util.init();

        String sensitiveIban = "SA0380000000608010167519";
        String cipher1 = util.encrypt(sensitiveIban);
        String cipher2 = util.encrypt(sensitiveIban);

        assertNotNull(cipher1);
        assertNotEquals(sensitiveIban, cipher1);
        // Random IV guarantees distinct ciphertexts for identical plaintexts
        assertNotEquals(cipher1, cipher2);

        assertEquals(sensitiveIban, util.decrypt(cipher1));
        assertEquals(sensitiveIban, util.decrypt(cipher2));

        // Tampering with ciphertext must fail GCM authentication tag verification
        String tampered = cipher1.substring(0, cipher1.length() - 2) + "AA";
        assertThrows(IllegalStateException.class, () -> util.decrypt(tampered));
    }
}
