package com.scamalerts.scam_alerts_web.security;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Application-layer AES-GCM encryption utility using AES/GCM/NoPadding and a random 96-bit IV.
 */
@Component
public class AesEncryptionUtil {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final String configuredSecret;
    private final SecureRandom secureRandom = new SecureRandom();
    private SecretKey secretKey;

    public AesEncryptionUtil(@Value("${app.security.aes-secret-key}") String configuredSecret) {
        this.configuredSecret = configuredSecret;
    }

    @PostConstruct
    void init() {
        if (configuredSecret == null || configuredSecret.isBlank()) {
            throw new IllegalStateException("app.security.aes-secret-key must not be blank");
        }
        byte[] rawKey = configuredSecret.getBytes(StandardCharsets.UTF_8);
        byte[] aesKeyBytes;
        if (rawKey.length == 16 || rawKey.length == 24 || rawKey.length == 32) {
            aesKeyBytes = rawKey;
        } else {
            // اشتقاق مفتاح بطول 256 بت (32 بايت) باستخدام SHA-256 إذا لم يكن طول النص السري مطابقاً تماماً لأحجام AES القياسية
            aesKeyBytes = sha256(rawKey);
        }
        this.secretKey = new SecretKeySpec(aesKeyBytes, "AES");
    }

    /**
     * Encrypts plaintext in the Java application layer using AES-256-GCM with a fresh random IV.
     */
    public String encrypt(String plaintext) {
        if (plaintext == null) {
            return null;
        }
        try {
            // توليد متجه تهيئة عشوائي (IV) بطول 12 بايت لكل عملية تشفير لمنع تكرار النص المشفر لنفس البيانات
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            // تهيئة خوارزمية AES/GCM/NoPadding لضمان السرية وسلامة البيانات ومنع التلاعب بها
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);

            byte[] cipherText = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + cipherText.length);
            buffer.put(iv);
            buffer.put(cipherText);

            return Base64.getEncoder().encodeToString(buffer.array());
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encrypt sensitive data", ex);
        }
    }

    /**
     * Decrypts a Base64-encoded AES-GCM payload in the Java application layer.
     */
    public String decrypt(String encryptedBase64) {
        if (encryptedBase64 == null) {
            return null;
        }
        try {
            // فك ترميز Base64 واستخراج متجه التهيئة (IV) من أول 12 بايت متبوعاً بالنص المشفر ووسم المصادقة
            byte[] decoded = Base64.getDecoder().decode(encryptedBase64);
            if (decoded.length <= IV_LENGTH_BYTES) {
                throw new IllegalArgumentException("Encrypted payload is malformed");
            }

            byte[] iv = Arrays.copyOfRange(decoded, 0, IV_LENGTH_BYTES);
            byte[] cipherText = Arrays.copyOfRange(decoded, IV_LENGTH_BYTES, decoded.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);

            byte[] plainBytes = cipher.doFinal(cipherText);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to decrypt sensitive data", ex);
        }
    }

    private byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is not available", ex);
        }
    }
}
