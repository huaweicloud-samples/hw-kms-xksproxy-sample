/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksRequestMetadata {
    private String principalUrn;
    private String userId;
    private String keyId;
    private String kmsOperation;
    private String sourceVpc;
    private String sourceVpce;
    private String requestId;

    public String getPrincipalUrn() {
        return principalUrn;
    }

    public void setPrincipalUrn(String principalUrn) {
        this.principalUrn = principalUrn;
    }

    public String getKeyId() {
        return keyId;
    }

    public void setKeyId(String keyId) {
        this.keyId = keyId;
    }

    public String getKmsOperation() {
        return kmsOperation;
    }

    public void setKmsOperation(String kmsOperation) {
        this.kmsOperation = kmsOperation;
    }

    public String getRequestId() {
        return requestId;
    }

    public void setRequestId(String requestId) {
        this.requestId = requestId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getSourceVpc() {
        return sourceVpc;
    }

    public void setSourceVpc(String sourceVpc) {
        this.sourceVpc = sourceVpc;
    }

    public String getSourceVpce() {
        return sourceVpce;
    }

    public void setSourceVpce(String sourceVpce) {
        this.sourceVpce = sourceVpce;
    }
}
