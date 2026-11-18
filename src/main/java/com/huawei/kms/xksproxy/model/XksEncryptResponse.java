/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksEncryptResponse {
    private String ciphertext;
    private String initializationVector;
    private String authenticationTag;
    private String ciphertextMetadata;
    private String ciphertextDataIntegrityValue;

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

    public String getCiphertextMetadata() {
        return ciphertextMetadata;
    }

    public void setCiphertextMetadata(String ciphertextMetadata) {
        this.ciphertextMetadata = ciphertextMetadata;
    }

    public String getCiphertextDataIntegrityValue() {
        return ciphertextDataIntegrityValue;
    }

    public void setCiphertextDataIntegrityValue(String ciphertextDataIntegrityValue) {
        this.ciphertextDataIntegrityValue = ciphertextDataIntegrityValue;
    }
}
