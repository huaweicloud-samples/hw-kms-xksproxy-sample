/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.service;

import com.huawei.kms.xksproxy.adapter.XksVendorAdapter;
import com.huawei.kms.xksproxy.adapter.XksVendorException;
import com.huawei.kms.xksproxy.crypto.WrappingKeyService;
import com.huawei.kms.xksproxy.model.XksDecryptRequest;
import com.huawei.kms.xksproxy.model.XksDecryptResponse;
import com.huawei.kms.xksproxy.model.XksEncryptRequest;
import com.huawei.kms.xksproxy.model.XksEncryptResponse;
import com.huawei.kms.xksproxy.model.XksHealthResponse;
import com.huawei.kms.xksproxy.model.XksImportRequest;
import com.huawei.kms.xksproxy.model.XksImportResponse;
import com.huawei.kms.xksproxy.model.XksKeyMetadataResponse;
import com.huawei.kms.xksproxy.model.XksWrappingKeyResponse;
import org.apache.commons.codec.binary.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class XksProxyService {
    private static final Logger LOGGER = LoggerFactory.getLogger(XksProxyService.class);

    private static final int MAX_PLAINTEXT_BYTES = 4300;
    private static final int MAX_AAD_BYTES = 1024;
    private static final int MAX_CIPHERTEXT_METADATA_BYTES = 20;
    private static final int GCM_IV_LENGTH_12 = 12;
    private static final int GCM_IV_LENGTH_16 = 16;
    private static final int GCM_AUTH_TAG_LENGTH = 16;

    private final XksVendorAdapter vendorAdapter;
    private final WrappingKeyService wrappingKeyService;

    public XksProxyService(XksVendorAdapter vendorAdapter, WrappingKeyService wrappingKeyService) {
        this.vendorAdapter = vendorAdapter;
        this.wrappingKeyService = wrappingKeyService;
        LOGGER.info("XksProxyService initialized with {}", vendorAdapter.getClass().getSimpleName());
    }

    public XksKeyMetadataResponse getKeyMetadata(String externalKeyId) {
        XksKeyMetadataResponse response = vendorAdapter.getKeyMetadata(externalKeyId);
        LOGGER.info("getKeyMetadata success, externalKeyId={}", externalKeyId);
        return response;
    }

    public XksEncryptResponse encrypt(String externalKeyId, XksEncryptRequest request) {
        // encryptionAlgorithm must be AES_GCM
        validateEncryptionAlgorithm(request.getEncryptionAlgorithm());

        // plaintext is required
        if (request.getPlaintext() == null || request.getPlaintext().isEmpty()) {
            LOGGER.debug("encrypt validation failed: plaintext is required, externalKeyId={}", externalKeyId);
            throw new XksVendorException("ValidationException", "plaintext is required");
        }
        byte[] plaintext = decodeBase64(request.getPlaintext(), "plaintext");
        if (plaintext.length > MAX_PLAINTEXT_BYTES) {
            LOGGER.debug("encrypt validation failed: plaintext exceeds {} bytes, externalKeyId={}",
                    MAX_PLAINTEXT_BYTES, externalKeyId);
            throw new XksVendorException("ValidationException",
                    "plaintext must not exceed " + MAX_PLAINTEXT_BYTES + " bytes");
        }

        // Validate AAD length
        byte[] aad = null;
        if (request.getAdditionalAuthenticatedData() != null) {
            aad = decodeBase64(request.getAdditionalAuthenticatedData(), "additionalAuthenticatedData");
            if (aad.length > MAX_AAD_BYTES) {
                LOGGER.debug("encrypt validation failed: AAD exceeds {} bytes, externalKeyId={}",
                        MAX_AAD_BYTES, externalKeyId);
                throw new XksVendorException("ValidationException",
                        "additionalAuthenticatedData must not exceed " + MAX_AAD_BYTES + " bytes");
            }
        }

        // Validate the CDIV algorithm; if specified it must be SHA_256
        if (request.getCiphertextDataIntegrityValueAlgorithm() != null
                && !request.getCiphertextDataIntegrityValueAlgorithm().isEmpty()
                && !"SHA_256".equals(request.getCiphertextDataIntegrityValueAlgorithm())) {
            LOGGER.debug("encrypt validation failed: CDIV algorithm must be SHA_256, externalKeyId={}",
                    externalKeyId);
            throw new XksVendorException("ValidationException",
                    "ciphertextDataIntegrityValueAlgorithm must be SHA_256");
        }

        XksEncryptResponse response = vendorAdapter.encrypt(externalKeyId, plaintext, aad,
                request.getCiphertextDataIntegrityValueAlgorithm());
        LOGGER.info("encrypt success, externalKeyId={}, plaintextLength={}", externalKeyId, plaintext.length);
        return response;
    }

    public XksDecryptResponse decrypt(String externalKeyId, XksDecryptRequest request) {
        // encryptionAlgorithm must be AES_GCM
        validateEncryptionAlgorithm(request.getEncryptionAlgorithm());

        // ciphertext is required
        if (request.getCiphertext() == null || request.getCiphertext().isEmpty()) {
            throw new XksVendorException("ValidationException", "ciphertext is required");
        }
        byte[] ciphertext = decodeBase64(request.getCiphertext(), "ciphertext");

        // initializationVector is required and must be 12 or 16 bytes
        if (request.getInitializationVector() == null || request.getInitializationVector().isEmpty()) {
            throw new XksVendorException("ValidationException", "initializationVector is required");
        }
        byte[] iv = decodeBase64(request.getInitializationVector(), "initializationVector");
        if (iv.length != GCM_IV_LENGTH_12 && iv.length != GCM_IV_LENGTH_16) {
            throw new XksVendorException("ValidationException",
                    "initializationVector must be 12 or 16 bytes");
        }

        // authenticationTag is required and must be 16 bytes
        if (request.getAuthenticationTag() == null || request.getAuthenticationTag().isEmpty()) {
            throw new XksVendorException("ValidationException", "authenticationTag is required");
        }
        byte[] authTag = decodeBase64(request.getAuthenticationTag(), "authenticationTag");
        if (authTag.length != GCM_AUTH_TAG_LENGTH) {
            throw new XksVendorException("ValidationException",
                    "authenticationTag must be 16 bytes");
        }

        // Validate AAD length
        byte[] aad = null;
        if (request.getAdditionalAuthenticatedData() != null) {
            aad = decodeBase64(request.getAdditionalAuthenticatedData(), "additionalAuthenticatedData");
            if (aad.length > MAX_AAD_BYTES) {
                throw new XksVendorException("ValidationException",
                        "additionalAuthenticatedData must not exceed " + MAX_AAD_BYTES + " bytes");
            }
        }

        // Validate ciphertextMetadata length; must not exceed 20 bytes
        byte[] metadata = null;
        if (request.getCiphertextMetadata() != null) {
            metadata = decodeBase64(request.getCiphertextMetadata(), "ciphertextMetadata");
            if (metadata.length > MAX_CIPHERTEXT_METADATA_BYTES) {
                throw new XksVendorException("ValidationException",
                        "ciphertextMetadata must not exceed " + MAX_CIPHERTEXT_METADATA_BYTES + " bytes");
            }
        }

        byte[] plaintext = vendorAdapter.decrypt(externalKeyId, ciphertext, iv, authTag, aad, metadata);
        XksDecryptResponse response = new XksDecryptResponse();
        response.setPlaintext(Base64.encodeBase64String(plaintext));
        LOGGER.info("decrypt success, externalKeyId={}, plaintextLength={}", externalKeyId, plaintext.length);
        return response;
    }

    public XksHealthResponse getHealthStatus() {
        XksHealthResponse response = vendorAdapter.getHealthStatus();
        LOGGER.info("getHealthStatus success, status={}", response.getStatus());
        return response;
    }

    public XksWrappingKeyResponse getWrappingKey() {
        XksWrappingKeyResponse response = new XksWrappingKeyResponse();
        response.setPublicKey(wrappingKeyService.getPublicKeyBase64());
        LOGGER.info("getWrappingKey success");
        return response;
    }

    public XksImportResponse importKeyMaterials(XksImportRequest request) {

        // keyMaterial is required
        if (request.getKeyMaterial() == null || request.getKeyMaterial().isEmpty()) {
            LOGGER.debug("importKeyMaterials validation failed: keyMaterial is required");
            throw new XksVendorException("ValidationException", "keyMaterial is required");
        }
        byte[] encryptedKeyMaterial = decodeBase64(request.getKeyMaterial(), "keyMaterial");
        byte[] keyMaterial = wrappingKeyService.unwrap(encryptedKeyMaterial);
        try {
            XksImportResponse response = vendorAdapter.importKeyMaterials(keyMaterial, request.getKeySpec());
            LOGGER.info("importKeyMaterials success: externalKeyId={}", response.getExternalKeyId());
            return response;
        } finally {
            java.util.Arrays.fill(keyMaterial, (byte) 0);
        }
    }

    private void validateEncryptionAlgorithm(String encryptionAlgorithm) {
        if (encryptionAlgorithm == null || encryptionAlgorithm.isEmpty()) {
            LOGGER.debug("validation failed: encryptionAlgorithm is required");
            throw new XksVendorException("ValidationException", "encryptionAlgorithm is required");
        }
        if (!"AES_GCM".equals(encryptionAlgorithm)) {
            LOGGER.debug("validation failed: encryptionAlgorithm must be AES_GCM, actual={}", encryptionAlgorithm);
            throw new XksVendorException("ValidationException", "encryptionAlgorithm must be AES_GCM");
        }
    }

    private byte[] decodeBase64(String value, String fieldName) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        if (!Base64.isBase64(value)) {
            LOGGER.debug("validation failed: {} is not valid base64", fieldName);
            throw new XksVendorException("ValidationException", fieldName + " is not valid base64");
        }
        return Base64.decodeBase64(value);
    }
}
