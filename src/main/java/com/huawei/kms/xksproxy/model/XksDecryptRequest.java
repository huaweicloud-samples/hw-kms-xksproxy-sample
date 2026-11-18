/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksDecryptRequest {
    private String ciphertext;
    private String initializationVector;
    private String authenticationTag;
    private String encryptionAlgorithm;
    private String additionalAuthenticatedData;
    private String ciphertextMetadata;
    private XksRequestMetadata requestMetadata;

    public String getCiphertext() {
        return ciphertext;
    }

    public void setCiphertext(String ciphertext) {
        this.ciphertext = ciphertext;
    }

    public String getInitializationVector() {
        return initializationVector;
    }

    public void setInitializationVector(String initializationVector) {
        this.initializationVector = initializationVector;
    }

    public String getAuthenticationTag() {
        return authenticationTag;
    }

    public void setAuthenticationTag(String authenticationTag) {
        this.authenticationTag = authenticationTag;
    }

    public String getEncryptionAlgorithm() {
        return encryptionAlgorithm;
    }

    public void setEncryptionAlgorithm(String encryptionAlgorithm) {
        this.encryptionAlgorithm = encryptionAlgorithm;
    }

    public String getAdditionalAuthenticatedData() {
        return additionalAuthenticatedData;
    }

    public void setAdditionalAuthenticatedData(String additionalAuthenticatedData) {
        this.additionalAuthenticatedData = additionalAuthenticatedData;
    }

    public String getCiphertextMetadata() {
        return ciphertextMetadata;
    }

    public void setCiphertextMetadata(String ciphertextMetadata) {
        this.ciphertextMetadata = ciphertextMetadata;
    }

    public XksRequestMetadata getRequestMetadata() {
        return requestMetadata;
    }

    public void setRequestMetadata(XksRequestMetadata requestMetadata) {
        this.requestMetadata = requestMetadata;
    }
}
