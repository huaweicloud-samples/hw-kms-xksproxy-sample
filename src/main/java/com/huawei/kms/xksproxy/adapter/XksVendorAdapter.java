/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.adapter;

import com.huawei.kms.xksproxy.model.XksEncryptResponse;
import com.huawei.kms.xksproxy.model.XksHealthResponse;
import com.huawei.kms.xksproxy.model.XksImportResponse;
import com.huawei.kms.xksproxy.model.XksKeyMetadataResponse;

public interface XksVendorAdapter {
    XksKeyMetadataResponse getKeyMetadata(String externalKeyId);

    XksEncryptResponse encrypt(String externalKeyId, byte[] plaintext, byte[] aad, String cdivAlgorithm);

    byte[] decrypt(String externalKeyId, byte[] ciphertext, byte[] iv, byte[] authTag, byte[] aad, byte[] metadata);

    XksHealthResponse getHealthStatus();

    XksImportResponse importKeyMaterials(byte[] keyMaterial, String keySpec);
}
