/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.security;

import com.huawei.kms.xksproxy.adapter.XksVendorException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.Locale;

public class HwsSignatureVerifier {
    private static final String ALGORITHM = "SDK-HMAC-SHA256";

    private static final String HMAC_SHA256 = "HmacSHA256";

    private static final String SIGNED_HEADERS = "host;x-sdk-date";

    private static final String LF = "\n";

    private static final HexFormat HEX_FORMAT = HexFormat.of();

    private final int maxSkewMinutes;

    public HwsSignatureVerifier(int maxSkewMinutes) {
        this.maxSkewMinutes = maxSkewMinutes;
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance(HMAC_SHA256);
        mac.init(new SecretKeySpec(key, HMAC_SHA256));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(String data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HEX_FORMAT.formatHex(digest.digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new XksVendorException("InternalException", "sha256 failed");
        }
    }

    /**
     * Verifies the HMAC-SHA256 signature.
     * 1. Build CanonicalRequest (method + uri + queryString + canonicalHeaders + signedHeaders + payloadHash)
     * 2. Build StringToSign (algorithm + dateTime + hashedCanonicalRequest)
     * 3. Compute the signature and compare it with the Authorization header
     *
     * @param accessKeyId    AK carried by the request (resolved by the caller from the
     *                       Authorization header and looked up in the credential store)
     * @param secretAccessKey SK corresponding to accessKeyId
     */
    public boolean verify(String method, String uri, String host, String sdkDate, String requestBody,
                          String authorization, String accessKeyId, String secretAccessKey) {
        if (sdkDate == null || authorization == null || uri == null) {
            return false;
        }
        if (!isTimestampValid(sdkDate)) {
            return false;
        }

        try {
            String payloadHash = sha256Hex(requestBody != null ? requestBody : "");

            // Build canonical headers; must match the signing side
            String canonicalHeaders = "host:" + host + LF + "x-sdk-date:" + sdkDate + LF;

            // Build CanonicalRequest (URI normalization matches the signing side: strip query, append /)
            String canonicalUri = new URI(uri).getPath();
            canonicalUri = canonicalUri.endsWith("/") ? canonicalUri : canonicalUri + "/";
            String canonicalRequest = new StringBuilder()
                    .append(method).append(LF)
                    .append(canonicalUri).append(LF)
                    .append(LF)
                    .append(canonicalHeaders).append(LF)
                    .append(SIGNED_HEADERS).append(LF)
                    .append(payloadHash)
                    .toString();

            // Build StringToSign
            String stringToSign = ALGORITHM + LF + sdkDate + LF + sha256Hex(canonicalRequest);

            // Compute signature
            String computedSignature = HEX_FORMAT.formatHex(
                    hmacSha256(secretAccessKey.getBytes(StandardCharsets.UTF_8), stringToSign));

            // Compare with the Authorization header
            String expectedAuthPrefix = ALGORITHM + " Access=" + accessKeyId + ", SignedHeaders=" + SIGNED_HEADERS + ", Signature=";
            if (!authorization.startsWith(expectedAuthPrefix)) {
                return false;
            }
            String providedSignature = authorization.substring(expectedAuthPrefix.length());
            return computedSignature.equalsIgnoreCase(providedSignature);
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isTimestampValid(String sdkDate) {
        try {
            Instant requestTime = LocalDateTime.parse(sdkDate, DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'", Locale.ROOT)).toInstant(ZoneOffset.UTC);
            Instant now = Instant.now();
            long diffMinutes = Math.abs(now.getEpochSecond() - requestTime.getEpochSecond()) / 60;
            return diffMinutes <= maxSkewMinutes;
        } catch (Exception e) {
            return false;
        }
    }
}
