/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.huawei.kms.xksproxy.adapter.XksVendorException;
import com.huawei.kms.xksproxy.model.XksRequestMetadata;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class XksRequestProcessor {
    private static final Logger LOGGER = LoggerFactory.getLogger(XksRequestProcessor.class);
    private static final Logger AUDIT_LOGGER = LoggerFactory.getLogger("com.huawei.kms.xksproxy.security.XksRequestProcessor.audit");

    private final HwsSignatureVerifier verifier;
    private final CredentialStore credentialStore;
    private final ObjectMapper objectMapper;

    public XksRequestProcessor(@Value("${xks-proxy.signature-max-skew-minutes:15}") int maxSkewMinutes,
                               CredentialStore credentialStore,
                               ObjectMapper objectMapper) {
        this.verifier = new HwsSignatureVerifier(maxSkewMinutes);
        this.credentialStore = credentialStore;
        this.objectMapper = objectMapper;
    }

    /**
     * Signature verification + deserialization + audit logging.
     * 1. Extract signature-related headers from HttpServletRequest and verify the HMAC-SHA256 signature
     * 2. After successful verification, deserialize rawBody into the target type with Jackson
     * 3. Write the audit log (including requestMetadata and the authentication result)
     */
    public <T> T process(String rawBody, HttpServletRequest httpRequest, Class<T> type) {
        String method = httpRequest.getMethod();
        String uri = httpRequest.getRequestURI();
        String host = httpRequest.getHeader("host");
        if (host == null) {
            host = httpRequest.getServerName();
        }
        String sdkDate = httpRequest.getHeader("x-sdk-date");
        String authorization = httpRequest.getHeader("Authorization");
        String body = rawBody != null ? rawBody : "";

        // Verify: parse AK from the Authorization header -> look up SK in the credential store -> verify with that AK/SK pair
        boolean verified = verifySignature(method, uri, host, sdkDate, body, authorization);

        // Deserialize
        T request;
        try {
            request = objectMapper.readValue(body.isEmpty() ? "{}" : body, type);
        } catch (Exception e) {
            LOGGER.warn("Invalid request body, uri={}, method={}, error={}", uri, method, e.getMessage());
            throw new XksVendorException("ValidationException", "Invalid request body");
        }

        // Extract requestMetadata for auditing
        XksRequestMetadata metadata = extractMetadata(request);

        // When the request body carries requestId, put it into MDC so subsequent business logs
        // for this request (%X{requestId}) are correlated.
        // Always put: when requestId is absent, write an empty value to overwrite the old one and
        // avoid cross-request leakage from Tomcat thread reuse
        String requestId = metadata != null && metadata.getRequestId() != null ? metadata.getRequestId() : "";
        MDC.put("requestId", requestId);

        // Audit log: always written regardless of verification result; missing metadata fields are printed as empty strings
        String principalUrn = metadata != null && metadata.getPrincipalUrn() != null ? metadata.getPrincipalUrn() : "";
        String userId = metadata != null && metadata.getUserId() != null ? metadata.getUserId() : "";
        String keyId = metadata != null && metadata.getKeyId() != null ? metadata.getKeyId() : "";
        String operation = metadata != null && metadata.getKmsOperation() != null ? metadata.getKmsOperation() : "";
        String sourceVpc = metadata != null && metadata.getSourceVpc() != null ? metadata.getSourceVpc() : "";
        String sourceVpce = metadata != null && metadata.getSourceVpce() != null ? metadata.getSourceVpce() : "";
        String authResult = verified ? "SUCCESS" : "FAILED";

        AUDIT_LOGGER.info("uri={}, principalUrn={}, userId={}, keyId={}, operation={}, sourceVpc={}, sourceVpce={}, requestId={}, authResult={}",
                uri, principalUrn, userId, keyId, operation, sourceVpc, sourceVpce, requestId, authResult);

        if (!verified) {
            LOGGER.warn("Signature verification failed, uri={}, method={}, reason: invalid AK/SK or signature",
                    uri, method);
            throw new XksVendorException("AuthenticationFailedException", "AK/SK signature verification failed");
        }
        return request;
    }

    /**
     * Verifies the signature: parse AK from the Authorization header, look up the SK for that AK
     * in the credential store, and compare the signature once using only that credential pair.
     *
     * @return whether verification passed
     */
    private boolean verifySignature(String method, String uri, String host, String sdkDate,
                                    String body, String authorization) {
        if (authorization == null) {
            LOGGER.debug("Signature verification rejected: missing Authorization header, uri={}", uri);
            return false;
        }
        String accessKeyId = extractAccessKeyId(authorization);
        if (accessKeyId == null) {
            LOGGER.debug("Signature verification rejected: cannot extract accessKeyId from Authorization, uri={}", uri);
            return false;
        }
        String secretAccessKey = credentialStore.lookupSecret(accessKeyId);
        if (secretAccessKey == null || secretAccessKey.isEmpty()) {
            LOGGER.debug("Signature verification rejected: unknown accessKeyId={}, uri={}", accessKeyId, uri);
            return false;
        }
        return verifier.verify(method, uri, host, sdkDate, body, authorization, accessKeyId, secretAccessKey);
    }

    /**
     * Extracts the access key id from the Authorization header.
     * <p>
     * Format: {@code SDK-HMAC-SHA256 Access={ak}, SignedHeaders=host;x-sdk-date, Signature={sig}}
     *
     * @param authorization Authorization header
     * @return AK; null if the format does not match
     */
    private String extractAccessKeyId(String authorization) {
        int accessIdx = authorization.indexOf("Access=");
        if (accessIdx < 0) {
            return null;
        }
        int start = accessIdx + "Access=".length();
        int end = authorization.indexOf(',', start);
        if (end < 0) {
            end = authorization.length();
        }
        String ak = authorization.substring(start, end).trim();
        return ak.isEmpty() ? null : ak;
    }

    private XksRequestMetadata extractMetadata(Object request) {
        try {
            var method = request.getClass().getMethod("getRequestMetadata");
            return (XksRequestMetadata) method.invoke(request);
        } catch (Exception e) {
            return null;
        }
    }
}
