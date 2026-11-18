/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

public class XksKeyMetadataRequest {
    private XksRequestMetadata requestMetadata;

    public XksRequestMetadata getRequestMetadata() {
        return requestMetadata;
    }

    public void setRequestMetadata(XksRequestMetadata requestMetadata) {
        this.requestMetadata = requestMetadata;
    }
}
