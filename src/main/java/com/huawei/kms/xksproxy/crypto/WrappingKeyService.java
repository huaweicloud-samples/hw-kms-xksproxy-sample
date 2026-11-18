/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.crypto;

/**
 * Wrapping key service used to protect key material during the key material import flow.
 * <p>
 * The default implementation {@link SimpleWrappingKeyService} uses a hardcoded RSA key pair.
 * Users can implement this interface to plug in their own key management solution.
 */
public interface WrappingKeyService {

    /**
     * Returns the RSA public key (Base64-encoded X.509 SubjectPublicKeyInfo).
     *
     * @return Base64-encoded public key string
     */
    String getPublicKeyBase64();

    /**
     * Decrypts (unwraps) the given ciphertext using RSA-OAEP-SHA256.
     *
     * @param ciphertext key material encrypted with RSA
     * @return decrypted plaintext key material
     */
    byte[] unwrap(byte[] ciphertext);
}
