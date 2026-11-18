/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksImportRequest {
    private String keyMaterial;
    private String keySpec;
    private String[] keyUsage;
    private XksRequestMetadata requestMetadata;

    public String getKeyMaterial() {
        return keyMaterial;
    }

    public void setKeyMaterial(String keyMaterial) {
        this.keyMaterial = keyMaterial;
    }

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

    public XksRequestMetadata getRequestMetadata() {
        return requestMetadata;
    }

    public void setRequestMetadata(XksRequestMetadata requestMetadata) {
        this.requestMetadata = requestMetadata;
    }
}
