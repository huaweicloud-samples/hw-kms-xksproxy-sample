/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksImportResponse {
    private String externalKeyId;
    private String keyStatus;

    public String getExternalKeyId() {
        return externalKeyId;
    }

    public void setExternalKeyId(String externalKeyId) {
        this.externalKeyId = externalKeyId;
    }

    public String getKeyStatus() {
        return keyStatus;
    }

    public void setKeyStatus(String keyStatus) {
        this.keyStatus = keyStatus;
    }
}
