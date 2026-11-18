/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksEncryptRequest {
    private String plaintext;
    private String encryptionAlgorithm;
    private String additionalAuthenticatedData;
    private String ciphertextDataIntegrityValueAlgorithm;
    private XksRequestMetadata requestMetadata;

    public String getPlaintext() {
        return plaintext;
    }

    public void setPlaintext(String plaintext) {
        this.plaintext = plaintext;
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

    public String getCiphertextDataIntegrityValueAlgorithm() {
        return ciphertextDataIntegrityValueAlgorithm;
    }

    public void setCiphertextDataIntegrityValueAlgorithm(String ciphertextDataIntegrityValueAlgorithm) {
        this.ciphertextDataIntegrityValueAlgorithm = ciphertextDataIntegrityValueAlgorithm;
    }

    public XksRequestMetadata getRequestMetadata() {
        return requestMetadata;
    }

    public void setRequestMetadata(XksRequestMetadata requestMetadata) {
        this.requestMetadata = requestMetadata;
    }
}
