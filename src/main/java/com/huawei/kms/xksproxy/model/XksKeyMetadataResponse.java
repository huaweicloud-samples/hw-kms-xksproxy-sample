/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksKeyMetadataResponse {
    private String keySpec;
    private String[] keyUsage;
    private String keyStatus;

    public String getKeySpec() {
        return keySpec;
    }

    public void setKeySpec(String keySpec) {
        this.keySpec = keySpec;
    }

    public String[] getKeyUsage() {
        return keyUsage;
    }

    public void setKeyUsage(String[] keyUsage) {
        this.keyUsage = keyUsage;
    }

    public String getKeyStatus() {
        return keyStatus;
    }

    public void setKeyStatus(String keyStatus) {
        this.keyStatus = keyStatus;
    }
}
