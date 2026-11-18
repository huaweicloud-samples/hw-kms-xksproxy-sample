/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.crypto;

import com.huawei.kms.xksproxy.adapter.XksVendorException;
import org.apache.commons.codec.binary.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * Sample implementation of {@link WrappingKeyService} that protects key material using a
 * hardcoded RSA 2048 key pair.
 * <p>
 * Production environments should replace this with a custom implementation, for example one
 * that obtains the wrapping key dynamically from KMS or an HSM.
 */
@Component
public class SimpleWrappingKeyService implements WrappingKeyService {
    private static final Logger LOGGER = LoggerFactory.getLogger(SimpleWrappingKeyService.class);

    private static final String PRIVATE_KEY_BASE64 = "";

    // X.509 SubjectPublicKeyInfo (Base64) derived from the private key above
    private static final String PUBLIC_KEY_BASE64 = "";

    private final PrivateKey privateKey;
    private final String publicKeyBase64;

    public SimpleWrappingKeyService() {
        try {
            byte[] keyBytes = Base64.decodeBase64(PRIVATE_KEY_BASE64);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            this.privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
            this.publicKeyBase64 = PUBLIC_KEY_BASE64;
            LOGGER.info("SimpleWrappingKeyService initialized with RSA 2048 key pair");
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize SimpleWrappingKeyService", e);
        }
    }

    @Override
    public String getPublicKeyBase64() {
        return publicKeyBase64;
    }

    @Override
    public byte[] unwrap(byte[] ciphertext) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec oaepSpec = new OAEPParameterSpec("SHA-256", "MGF1",
                    MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepSpec);
            return cipher.doFinal(ciphertext);
        } catch (Exception e) {
            throw new XksVendorException("InternalException", "unwrap key failed");
        }
    }
}
