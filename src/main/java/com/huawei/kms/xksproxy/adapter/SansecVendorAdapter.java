/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.adapter;

import com.huawei.kms.common.util.json.JsonUtil;
import com.huawei.kms.xksproxy.model.XksEncryptResponse;
import com.huawei.kms.xksproxy.model.XksHealthResponse;
import com.huawei.kms.xksproxy.model.XksImportResponse;
import com.huawei.kms.xksproxy.model.XksKeyMetadataResponse;
import com.sansec.crypto.RuntimeCryptoException;
import com.sansec.jcajce.provider.keystore.swkshsm.HSMKeyStore;
import com.sansec.jce.provider.SwxaProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableEntryException;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;


/**
 * Vendor adapter implementation for accessing an HSM.
 * <p>
 * This sample is based on the Sansec SJJ1212 HSM. If you are using an HSM of another model or
 * from another vendor, you need to implement {@link XksVendorAdapter} yourself.
 */
@Component
public class SansecVendorAdapter implements XksVendorAdapter {
    private static final Logger LOGGER = LoggerFactory.getLogger(SansecVendorAdapter.class);

    private static final String AES_GCM_NO_PADDING = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String KEY_ALIAS_PREFIX = "SYMM";
    private static final int MAX_SYMMETRIC_KEYS = 10000;
    private static final Object IMPORT_LOCK = new Object();
    private static final String HSM_SECTION_HEADER = "[HSM1]";
    private static final String HSM_IP_KEY = "ip";

    private final KeyStore keystore;

    public SansecVendorAdapter(
            @Value("${xks-proxy.vendor.sansec.config-path}") String configPath,
            @Value("${xks-proxy.vendor.sansec.pin}") String pin,
            @Value("${xks-proxy.vendor.sansec.keystore-pass}") String keystorePass,
            @Value("${xks-proxy.vendor.sansec.truststore-pass}") String truststorePass) {
        try {
            SwxaProvider provider = new SwxaProvider(configPath, pin, keystorePass, truststorePass);
            Security.addProvider(provider);
            String hsmIp = resolveHsmIp(configPath);
            keystore = KeyStore.getInstance("HSM", SwxaProvider.PROVIDER_NAME);
            keystore.load(new HSMKeyStore.HSMLoadStoreParameter(hsmIp));
            LOGGER.info("Sansec HSM initialized, configPath: {}, hsmIp: {}", configPath, hsmIp);
        } catch (Exception e) {
            LOGGER.error("Sansec HSM init failed, configPath: {}, reason: {}", configPath, e.getMessage());
            throw new XksVendorException("InternalException", "Sansec HSM init failed");
        }
    }

    /**
     * Reads the HSM IP from the [HSM1] section of the Sansec configuration file (swsds.ini)
     * for use by KeyStore.load.
     * <p>
     * Configuration format: an {@code ip=xxx} line under the {@code [HSM1]} section. The IP is
     * managed exclusively through the configuration file.
     *
     * @param configPath path to the swsds.ini file
     * @return HSM IP address
     * @throws IOException if the configuration file is missing or unreadable, or the [HSM1] section has no ip
     */
    private String resolveHsmIp(String configPath) throws IOException {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new java.io.FileInputStream(configPath), StandardCharsets.UTF_8))) {
            boolean inHsmSection = false;
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith(";")) {
                    continue;
                }
                if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                    inHsmSection = HSM_SECTION_HEADER.equalsIgnoreCase(trimmed);
                    continue;
                }
                if (inHsmSection) {
                    int idx = trimmed.indexOf('=');
                    if (idx > 0 && HSM_IP_KEY.equalsIgnoreCase(trimmed.substring(0, idx).trim())) {
                        String ip = trimmed.substring(idx + 1).trim();
                        if (!ip.isEmpty()) {
                            return ip;
                        }
                    }
                }
            }
        }
        throw new IOException("HSM IP not found in config file: " + configPath + " (expect [" + HSM_SECTION_HEADER
                + "] section with " + HSM_IP_KEY + "=xxx)");
    }

    @Override
    public XksKeyMetadataResponse getKeyMetadata(String externalKeyId) {
        try {
            validateExternalKeyId(externalKeyId);
            try {
                HSMKeyStore.ExportKeyEntry entry = (HSMKeyStore.ExportKeyEntry) keystore.getEntry(externalKeyId, null);
                LOGGER.info("Get key metadata, externalKeyId: {}, entry: {}", externalKeyId, JsonUtil.bean2json(entry));
                XksKeyMetadataResponse response = new XksKeyMetadataResponse();
                response.setKeyUsage(new String[]{"ENCRYPT", "DECRYPT"});
                String status = "DISABLED";
                if (entry.getSecretKey() != null && !entry.getSecretKey().isDestroyed()) {
                    status = "ENABLED";
                }
                response.setKeyStatus(status);
                return response;
            } catch (KeyStoreException e) {
                if (e.getMessage().contains("not existing")) {
                    LOGGER.error("externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                    throw new XksVendorException("KeyNotFoundException", "Key not found, externalKeyId: " + externalKeyId);
                }
                throw e;
            }
        } catch (XksVendorException e) {
            throw e;
        } catch (Exception e) {
            LOGGER.error("Get key metadata failed, externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
            throw new XksVendorException("InternalException", "HSM is unavailable");
        }
    }

    @Override
    public XksEncryptResponse encrypt(String externalKeyId, byte[] plaintext, byte[] aad, String cdivAlgorithm) {
        try {
            validateExternalKeyId(externalKeyId);
            try {
                HSMKeyStore.ExportKeyEntry entry = (HSMKeyStore.ExportKeyEntry) keystore.getEntry(externalKeyId, null);
                SecretKey secretKey = entry.getSecretKey();
                byte[] iv = new byte[GCM_IV_LENGTH];
                SECURE_RANDOM.nextBytes(iv);

                // AES-GCM encryption
                Cipher cipher = Cipher.getInstance(AES_GCM_NO_PADDING, SwxaProvider.PROVIDER_NAME);
                GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
                cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);
                if (aad != null) {
                    cipher.updateAAD(aad);
                }
                byte[] encrypted = cipher.doFinal(plaintext);

                // GCM output is ciphertext||authTag, split them
                int tagLen = GCM_TAG_LENGTH / 8;
                int cipherLen = encrypted.length - tagLen;
                byte[] ciphertextOnly = new byte[cipherLen];
                byte[] authTag = new byte[tagLen];
                System.arraycopy(encrypted, 0, ciphertextOnly, 0, cipherLen);
                System.arraycopy(encrypted, cipherLen, authTag, 0, tagLen);

                XksEncryptResponse response = new XksEncryptResponse();
                response.setCiphertext(Base64.getEncoder().encodeToString(ciphertextOnly));
                response.setInitializationVector(Base64.getEncoder().encodeToString(iv));
                response.setAuthenticationTag(Base64.getEncoder().encodeToString(authTag));

                // Compute the ciphertext data integrity value (CDIV) requested by KMS
                if (cdivAlgorithm != null && !cdivAlgorithm.isEmpty()) {
                    String cdiv = computeCdiv(cdivAlgorithm, aad, iv, ciphertextOnly, authTag);
                    response.setCiphertextDataIntegrityValue(cdiv);
                }

                LOGGER.debug("Encrypt success, externalKeyId: {}, plaintextLen: {}, cdivAlgorithm: {}",
                        externalKeyId, plaintext.length, cdivAlgorithm);
                return response;
            } catch (KeyStoreException e) {
                if (e.getMessage().contains("not existing")) {
                    LOGGER.error("externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                    throw new XksVendorException("KeyNotFoundException", "Key not found, externalKeyId: " + externalKeyId);
                }
                throw e;
            } catch (InvalidAlgorithmParameterException | UnrecoverableEntryException | NoSuchPaddingException |
                     IllegalBlockSizeException | NoSuchAlgorithmException | BadPaddingException |
                     NoSuchProviderException | InvalidKeyException e) {
                LOGGER.error("Some parameters is invalid. externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                throw new XksVendorException("InvalidStateException", "Key state is invalid");
            }
        } catch (XksVendorException e) {
            throw e;
        } catch (Exception e) {
            LOGGER.error("Encrypt failed, HSM is unavailable. externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
            throw new XksVendorException("InternalException", "HSM is unavailable");
        }
    }

    @Override
    public byte[] decrypt(String externalKeyId, byte[] ciphertext, byte[] iv, byte[] authTag, byte[] aad, byte[] metadata) {
        try {
            validateExternalKeyId(externalKeyId);
            try {
                HSMKeyStore.ExportKeyEntry entry = (HSMKeyStore.ExportKeyEntry) keystore.getEntry(externalKeyId, null);
                SecretKey secretKey = entry.getSecretKey();

                // GCM decryption requires ciphertext and authTag to be concatenated
                byte[] combined = new byte[ciphertext.length + authTag.length];
                System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
                System.arraycopy(authTag, 0, combined, ciphertext.length, authTag.length);

                Cipher cipher = Cipher.getInstance(AES_GCM_NO_PADDING, SwxaProvider.PROVIDER_NAME);
                GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
                cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);
                if (aad != null) {
                    cipher.updateAAD(aad);
                }
                byte[] plaintext = cipher.doFinal(combined);
                LOGGER.debug("Decrypt success, externalKeyId: {}, ciphertextLen: {}", externalKeyId, ciphertext.length);
                return plaintext;
            } catch (KeyStoreException e) {
                if (e.getMessage().contains("not existing")) {
                    LOGGER.error("externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                    throw new XksVendorException("KeyNotFoundException", "Key not found, externalKeyId: " + externalKeyId);
                }
                throw e;
            } catch (InvalidAlgorithmParameterException | UnrecoverableEntryException | NoSuchPaddingException |
                     IllegalBlockSizeException | NoSuchAlgorithmException | BadPaddingException |
                     NoSuchProviderException | InvalidKeyException e) {
                LOGGER.error("Decrypt parameters is invalid. externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                throw new XksVendorException("InvalidStateException", "Key state is invalid");
            } catch (RuntimeCryptoException e) {
                LOGGER.error("Decrypt parameters is invalid. externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
                throw new XksVendorException("InvalidCiphertextException", "parameter is invalid");
            }
        } catch (XksVendorException e) {
            throw e;
        } catch (Exception e) {
            LOGGER.error("Decrypt failed, HSM is unavailable. externalKeyId: {}, reason: {}", externalKeyId, e.getMessage());
            throw new XksVendorException("InternalException", "HSM is unavailable");
        }
    }

    @Override
    public XksHealthResponse getHealthStatus() {
        XksHealthResponse response = new XksHealthResponse();
        response.setXksProxyFleetSize(1);
        response.setXksProxyVendor("Sansec");
        response.setXksProxyModel("SwxaJCE");
        response.setEkmVendor("Sansec");
        try {
            // Query the HSM connection status
            SwxaProvider.ProviderStatus providerStatus = SwxaProvider.getProviderStatus();
            Map<String, String> hsmStatus = providerStatus.getHsmStatus();
            response.setStatus(providerStatus.getStatus());
            List<XksHealthResponse.EkmFleetDetail> details = new ArrayList<>();
            hsmStatus.forEach((hsmId, state) -> {
                XksHealthResponse.EkmFleetDetail detail = new XksHealthResponse.EkmFleetDetail();
                detail.setId(hsmId);
                detail.setModel("Sansec");
                detail.setHealthStatus(state);
                details.add(detail);
            });
            response.setEkmFleetDetails(details);
            LOGGER.debug("Health check done, hsmCount: {}", hsmStatus.size());
        } catch (Exception e) {
            LOGGER.error("Health check failed, reason: {}", e.getMessage());
            throw new XksVendorException("InternalException", "HSM health check failed");
        }
        return response;
    }

    @Override
    public XksImportResponse importKeyMaterials(byte[] keyMaterial, String keySpec) {
        synchronized (IMPORT_LOCK) {
            try {
                Enumeration<String> aliases = keystore.aliases();
                List<String> aliasList = Collections.list(aliases);
                int maxNum = aliasList.stream()
                        .filter(a -> a.startsWith(KEY_ALIAS_PREFIX))
                        .map(a -> a.substring(KEY_ALIAS_PREFIX.length()))
                        .filter(n -> n.matches("\\d+"))
                        .mapToInt(Integer::parseInt)
                        .max()
                        .orElse(0);
                if (maxNum >= MAX_SYMMETRIC_KEYS) {
                    throw new XksVendorException("LimitExceededException",
                            "Symmetric key count has reached the maximum limit of " + MAX_SYMMETRIC_KEYS);
                }
                String newAlias = KEY_ALIAS_PREFIX + (maxNum + 1);
                LOGGER.info("Import key, existing SYMM count: {}, newAlias: {}", maxNum, newAlias);
                keystore.setEntry(newAlias, new HSMKeyStore.ImportKeyEntry(false, false, keyMaterial), null);
                LOGGER.info("Import key success, newAlias: {}, keySpec: {}", newAlias, keySpec);
                XksImportResponse response = new XksImportResponse();
                response.setExternalKeyId(newAlias);
                response.setKeyStatus("ENABLED");
                return response;
            } catch (KeyStoreException e) {
                LOGGER.error("Import key failed, reason: {}", e.getMessage());
                throw new XksVendorException("InvalidStateException", "Import key failed");
            } catch (Exception e) {
                LOGGER.error("Import key failed, keySpec: {}, reason: {}", keySpec, e.getMessage());
                throw new XksVendorException("InternalException", "Import key failed");
            }
        }
    }

    private void validateExternalKeyId(String externalKeyId) {
        if (externalKeyId == null || externalKeyId.isEmpty()) {
            LOGGER.debug("validateExternalKeyId failed: externalKeyId is required");
            throw new XksVendorException("ValidationException", "externalKeyId is required");
        }
        if (!externalKeyId.startsWith("SYMM")) {
            LOGGER.debug("validateExternalKeyId failed: externalKeyId must start with SYMM, actual={}", externalKeyId);
            throw new XksVendorException("ValidationException", "externalKeyId must start with SYMM");
        }
    }

    /**
     * Computes the ciphertext data integrity value (CDIV).
     * Per the XKS specification: CDIV = Hash(AAD || IV || Ciphertext || AuthTag).
     * When ciphertextDataIntegrityValueAlgorithm is specified in the request, CDIV must be
     * returned; KMS computes and compares it independently.
     */
    private String computeCdiv(String algorithm, byte[] aad, byte[] iv, byte[] ciphertext, byte[] authTag) {
        // The XKS specification uses SHA_256; Java MessageDigest expects SHA-256
        String jceAlgorithm = algorithm.replace("_", "-");
        try {
            MessageDigest digest = MessageDigest.getInstance(jceAlgorithm);
            if (aad != null) {
                digest.update(aad);
            }
            digest.update(iv);
            digest.update(ciphertext);
            digest.update(authTag);
            return Base64.getEncoder().encodeToString(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            LOGGER.error("Unsupported CDIV algorithm: {}", algorithm);
            throw new XksVendorException("InternalException", "Unsupported CDIV algorithm");
        }
    }
}
