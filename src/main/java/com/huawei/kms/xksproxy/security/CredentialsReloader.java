/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.security;

import com.huawei.kms.xksproxy.adapter.XksVendorException;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Signature credential hot reloader.
 * <p>
 * Credentials are stored in a standalone configuration file (one {@code ak=sk} per line),
 * loaded once at startup, and then reloaded when the file mtime changes as polled by
 * {@link Scheduled}; the {@link CredentialStore} is replaced atomically.
 * If reload fails, the old credentials are kept and never cleared.
 */
@Component
public class CredentialsReloader {

    private static final Logger LOGGER = LoggerFactory.getLogger(CredentialsReloader.class);

    private final CredentialStore credentialStore;
    private final String credentialsFile;
    private volatile long lastMtime = 0L;

    public CredentialsReloader(CredentialStore credentialStore,
                               @Value("${xks-proxy.credentials-file:}") String credentialsFile) {
        this.credentialStore = credentialStore;
        this.credentialsFile = credentialsFile;
    }

    /**
     * Loads the credentials file into the store at startup; a missing or empty credentials file
     * prevents startup (fail-fast).
     */
    @PostConstruct
    public void init() {
        if (credentialsFile == null || credentialsFile.isEmpty()) {
            throw new XksVendorException("InternalException", "xks-proxy.credentials-file must be configured");
        }
        Path path = Paths.get(credentialsFile);
        if (!Files.exists(path)) {
            throw new XksVendorException("InternalException", "Credentials file not found: " + credentialsFile);
        }
        reloadFromFile(path, true);
    }

    /**
     * Periodically polls the credentials file mtime and hot-reloads on change.
     */
    @Scheduled(fixedDelayString = "${xks-proxy.credentials-reload-interval-ms:30000}")
    public void reloadIfChanged() {
        if (credentialsFile == null || credentialsFile.isEmpty()) {
            return;
        }
        Path path = Paths.get(credentialsFile);
        if (!Files.exists(path)) {
            LOGGER.warn("Credentials file not found: {}", credentialsFile);
            return;
        }
        long mtime;
        try {
            mtime = Files.getLastModifiedTime(path).toMillis();
        } catch (IOException e) {
            LOGGER.error("Read credentials file mtime failed: {}", e.getMessage());
            return;
        }
        if (mtime == lastMtime) {
            return;
        }
        reloadFromFile(path, false);
    }

    /**
     * Reads the credentials file and atomically replaces the store.
     *
     * @param path   credentials file
     * @param isInit whether this is the startup load (determines whether empty credentials throw)
     */
    private void reloadFromFile(Path path, boolean isInit) {
        Map<String, String> loaded;
        try {
            loaded = loadFile(path);
        } catch (IOException e) {
            LOGGER.error("Load credentials file failed, keep old credentials. path: {}, reason: {}",
                    credentialsFile, e.getMessage());
            return;
        }
        if (loaded == null || loaded.isEmpty()) {
            if (isInit) {
                throw new XksVendorException("InternalException", "No valid credentials loaded from file:" + credentialsFile);
            }
            LOGGER.error("Credentials file contains no valid entry, keep old credentials. path: {}", credentialsFile);
            return;
        }
        credentialStore.reload(loaded);
        lastMtime = mtimeOf(path);
        LOGGER.info("Credentials reloaded from file: {}, count: {}", credentialsFile, loaded.size());
    }

    private long mtimeOf(Path path) {
        try {
            return Files.getLastModifiedTime(path).toMillis();
        } catch (IOException e) {
            return 0L;
        }
    }

    /**
     * Parses the credentials file: one {@code ak=sk} per line, skipping blank lines and
     * {@code #}/{@code !} comment lines. Invalid lines are skipped with a WARN; if all lines
     * are invalid, an empty map is returned.
     *
     * @param path credentials file path
     * @return AK/SK mapping
     * @throws IOException if the file does not exist or cannot be read
     */
    Map<String, String> loadFile(Path path) throws IOException {
        Map<String, String> result = new HashMap<>();
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(path);
             InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        for (String key : properties.stringPropertyNames()) {
            String ak = key.trim();
            String sk = properties.getProperty(key).trim();
            if (ak.isEmpty() || sk.isEmpty()) {
                LOGGER.warn("Skip invalid credentials entry, ak or sk is empty");
                continue;
            }
            result.put(ak, sk);
        }
        return result;
    }
}
