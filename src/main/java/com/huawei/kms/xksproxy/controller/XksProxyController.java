/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.controller;

import com.huawei.kms.xksproxy.adapter.XksVendorException;
import com.huawei.kms.xksproxy.model.XksDecryptRequest;
import com.huawei.kms.xksproxy.model.XksDecryptResponse;
import com.huawei.kms.xksproxy.model.XksEncryptRequest;
import com.huawei.kms.xksproxy.model.XksEncryptResponse;
import com.huawei.kms.xksproxy.model.XksErrorResponse;
import com.huawei.kms.xksproxy.model.XksHealthRequest;
import com.huawei.kms.xksproxy.model.XksHealthResponse;
import com.huawei.kms.xksproxy.model.XksImportRequest;
import com.huawei.kms.xksproxy.model.XksImportResponse;
import com.huawei.kms.xksproxy.model.XksKeyMetadataRequest;
import com.huawei.kms.xksproxy.model.XksKeyMetadataResponse;
import com.huawei.kms.xksproxy.model.XksWrappingKeyRequest;
import com.huawei.kms.xksproxy.model.XksWrappingKeyResponse;
import com.huawei.kms.xksproxy.security.XksRequestProcessor;
import com.huawei.kms.xksproxy.service.XksProxyService;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class XksProxyController {
    private static final Logger LOGGER = LoggerFactory.getLogger(XksProxyController.class);

    private final XksProxyService xksProxyService;
    private final XksRequestProcessor requestProcessor;

    public XksProxyController(XksProxyService xksProxyService, XksRequestProcessor requestProcessor) {
        this.xksProxyService = xksProxyService;
        this.requestProcessor = requestProcessor;
    }

    @PostMapping(value = "/kms/xks/v1/{externalKeyId}/metadata", produces = "application/json")
    public ResponseEntity<?> getKeyMetadata(@PathVariable("externalKeyId") String externalKeyId,
                                            @RequestBody String rawBody,
                                            HttpServletRequest httpRequest) {
        try {
            requestProcessor.process(rawBody, httpRequest, XksKeyMetadataRequest.class);
            XksKeyMetadataResponse response = xksProxyService.getKeyMetadata(externalKeyId);
            LOGGER.info("getKeyMetadata success, externalKeyId={}", externalKeyId);
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("getKeyMetadata", externalKeyId, e);
        }
    }

    @PostMapping(value = "/kms/xks/v1/{externalKeyId}/encrypt", produces = "application/json")
    public ResponseEntity<?> encrypt(@PathVariable("externalKeyId") String externalKeyId,
                                     @RequestBody String rawBody,
                                     HttpServletRequest httpRequest) {
        try {
            XksEncryptRequest request = requestProcessor.process(rawBody, httpRequest, XksEncryptRequest.class);
            XksEncryptResponse response = xksProxyService.encrypt(externalKeyId, request);
            LOGGER.info("encrypt success, externalKeyId={}", externalKeyId);
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("encrypt", externalKeyId, e);
        }
    }

    @PostMapping(value = "/kms/xks/v1/{externalKeyId}/decrypt", produces = "application/json")
    public ResponseEntity<?> decrypt(@PathVariable("externalKeyId") String externalKeyId,
                                     @RequestBody String rawBody,
                                     HttpServletRequest httpRequest) {
        try {
            XksDecryptRequest request = requestProcessor.process(rawBody, httpRequest, XksDecryptRequest.class);
            XksDecryptResponse response = xksProxyService.decrypt(externalKeyId, request);
            LOGGER.info("decrypt success, externalKeyId={}", externalKeyId);
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("decrypt", externalKeyId, e);
        }
    }

    @PostMapping(value = "/kms/xks/v1/health", produces = "application/json")
    public ResponseEntity<?> getHealthStatus(@RequestBody(required = false) String rawBody,
                                             HttpServletRequest httpRequest) {
        try {
            requestProcessor.process(rawBody, httpRequest, XksHealthRequest.class);
            XksHealthResponse response = xksProxyService.getHealthStatus();
            LOGGER.info("getHealthStatus success, status={}", response.getStatus());
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("getHealthStatus", null, e);
        }
    }

    @PostMapping(value = "/kms/xks/v1/import", produces = "application/json")
    public ResponseEntity<?> importKeyMaterials(@RequestBody String rawBody,
                                                HttpServletRequest httpRequest) {
        try {
            XksImportRequest request = requestProcessor.process(rawBody, httpRequest, XksImportRequest.class);
            XksImportResponse response = xksProxyService.importKeyMaterials(request);
            LOGGER.info("importKeyMaterials success, externalKeyId={}", response.getExternalKeyId());
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("importKeyMaterials", null, e);
        }
    }

    @PostMapping(value = "/kms/xks/v1/wrapping-key", produces = "application/json")
    public ResponseEntity<?> getWrappingKey(@RequestBody String rawBody,
                                             HttpServletRequest httpRequest) {
        try {
            requestProcessor.process(rawBody, httpRequest, XksWrappingKeyRequest.class);
            XksWrappingKeyResponse response = xksProxyService.getWrappingKey();
            LOGGER.info("getWrappingKey success");
            return ResponseEntity.ok(response);
        } catch (XksVendorException e) {
            return buildErrorResponse("getWrappingKey", null, e);
        }
    }

    private ResponseEntity<XksErrorResponse> buildErrorResponse(String operation, String externalKeyId,
                                                                XksVendorException e) {
        LOGGER.error("XKS {} failed, externalKeyId={}, errorName={}, message={}", operation, externalKeyId,
                e.getErrorName(), e.getMessage());
        HttpStatus status = mapErrorName(e.getErrorName());
        return ResponseEntity.status(status).body(new XksErrorResponse(e.getErrorName(), e.getMessage()));
    }

    private HttpStatus mapErrorName(String errorName) {
        return switch (errorName) {
            case "AuthenticationFailedException" -> HttpStatus.UNAUTHORIZED;
            case "KeyNotFoundException", "InvalidStateException",
                 "ValidationException", "InvalidCiphertextException",
                 "LimitExceededException" -> HttpStatus.BAD_REQUEST;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }
}
