/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.security;

import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * AK/SK credential store.
 * <p>
 * Holds a {@code Map<accessKeyId, secretAccessKey>} internally and replaces it as a whole via
 * {@link #reload(Map)} (copy-on-write) to support hot reload. The read path is a lock-free
 * volatile read, suitable for high-frequency calls such as signature verification.
 */
@Component
public class CredentialStore {

    private volatile Map<String, String> credentials = Map.of();

    /**
     * Looks up the secret access key for the given access key id.
     *
     * @param accessKeyId AK carried in the request Authorization header
     * @return corresponding SK; null if the AK is unknown
     */
    public String lookupSecret(String accessKeyId) {
        if (accessKeyId == null) {
            return null;
        }
        return credentials.get(accessKeyId);
    }

    /**
     * Atomically replaces all credentials (copy-on-write).
     *
     * @param newCredentials new AK/SK mapping
     */
    public void reload(Map<String, String> newCredentials) {
        this.credentials = Map.copyOf(newCredentials);
    }

    /**
     * @return current number of credential entries
     */
    public int size() {
        return credentials.size();
    }
}
