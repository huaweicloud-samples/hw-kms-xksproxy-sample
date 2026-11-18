# hw-kms-xksproxy-sample

> 基于 `hw-kms-xksproxy-api-spec` 规范实现的 XKS Proxy 演示程序。

## 概述

XKS Proxy是华为 KMS 与外部加密机之间的代理组件。KMS 通过 HTTPS 调用本代理，代理完成签名验证、参数校验、审计与字段归一化后，将请求转发给底层加密机，从而屏蔽不同厂商加密机的 API 差异。

本工程是 `hw-kms-xksproxy-api-spec` 的 **Sample 实现**，用于演示规范定义的全部 6 个 API。 规范可以参考：https://github.com/huaweicloud-samples/hw-kms-xksproxy-api-spec

> **注意**：本工程为演示代码，不能直接用于生产环境。部署前请根据实际加密机、网络、证书与密钥管理方案完成配置和扩展，并参考文末的安全注意事项。

## 目录结构

```
xks-proxy/
├── pom.xml
├── src/main/java/com/huawei/kms/xksproxy/
│   ├── XksProxyApplication.java   # Spring Boot 启动类
│   ├── adapter/                   # 加密机适配 SPI 与 Sansec 示例实现
│   ├── controller/                # 6 个 REST 接口
│   ├── crypto/                    # 密钥导入的包装密钥服务
│   ├── model/                     # 请求/响应 DTO
│   ├── security/                  # HMAC-SHA256 验签、凭据热加载、审计日志
│   └── service/                   # 参数校验与业务编排
├── src/main/resources/
│   ├── application.properties     # 服务、凭据、加密机连接配置
│   ├── credentials.properties     # KMS 访问凭据（AK/SK）
│   ├── log4j2.xml                 # 日志配置
```

## 配置说明

### 1. 加密机配置（必须）

本工程以三未信安 SJJ1212 为例，通过 `SansecVendorAdapter` 访问加密机。相关配置分为两部分：

**（1）加密机连接参数**（`application.properties`）：

| 参数 | 必填 | 说明             |
|------|------|----------------|
| `xks-proxy.vendor.sansec.config-path` | 是 | HSM配置文件的路径     |
| `xks-proxy.vendor.sansec.pin` | 是 | HSM 设备 PIN 码   |
| `xks-proxy.vendor.sansec.keystore-pass` | 是 | Provider 密钥库口令 |
| `xks-proxy.vendor.sansec.truststore-pass` | 是 | Provider 信任库口令 |


**使用其他型号/厂商加密机时：**

`SansecVendorAdapter` 只是参考实现。如果使用其他型号或厂商的加密机，需要自行定义配置参数key和value，并自行实现 `XksVendorAdapter` 接口：

```java
public interface XksVendorAdapter {
    XksKeyMetadataResponse getKeyMetadata(String externalKeyId);
    XksEncryptResponse encrypt(String externalKeyId, byte[] plaintext, byte[] aad, String cdivAlgorithm);
    byte[] decrypt(String externalKeyId, byte[] ciphertext, byte[] iv, byte[] authTag, byte[] aad, byte[] metadata);
    XksHealthResponse getHealthStatus();
    XksImportResponse importKeyMaterials(byte[] keyMaterial, String keySpec);
}
```

实现时注意：

- 通过抛出 `XksVendorException(errorName, message)` 返回规范定义的错误名（如 `KeyNotFoundException`、`InvalidStateException`、`LimitExceededException`），代理会据此映射 HTTP 状态码。

### 2. 访问凭据配置（必须）

KMS 与 XKS Proxy 之间使用 HMAC-SHA256 签名。凭据存放在独立的 `credentials.properties` 中，每行一组 `ak=sk`：

```properties
# 每行一组 AK/SK，可配置多组；空行及 # / ! 开头的注释行会被忽略
AK=SK
```

| 参数 | 必填 | 说明 |
|------|------|------|
| `xks-proxy.credentials-file` | 是 | 凭据文件路径 |
| `xks-proxy.credentials-reload-interval-ms` | 否 | 凭据热更新轮询间隔（毫秒），默认 `30000` |
| `xks-proxy.signature-max-skew-minutes` | 否 | `x-sdk-date` 允许的最大时钟偏差（分钟），默认 `15` |

注意事项：

- 修改凭据文件后，代理会在轮询间隔内自动热加载，无需重启。
- 凭据文件包含敏感信息，请设置 `chmod 600` 并限制访问用户。
- KMS 侧创建 XKS 密钥库时填写的访问凭证 ID/Key 必须与此处完全一致，否则验签失败（HTTP 401）。

### 3. Web 服务配置

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `server.port` | `8443` | 服务监听端口 |
| `server.ssl.enabled` | `false` | 是否启用 HTTPS。生产环境必须为 `true` |
| `server.ssl.key-store` | `classpath:keystore.p12` | TLS 证书库路径 |
| `server.ssl.key-store-type` | `PKCS12` | 证书库类型 |
| `server.ssl.key-store-password` | 空 | 证书库口令 |
| `server.ssl.key-alias` | `xks-proxy` | 证书别名 |

> 仓库中不包含 `keystore.p12`，请使用自己的服务端证书。生产环境必须启用 HTTPS，并确保 KMS 可通过 VPCEP 私网访问代理端口。

### 4. 日志配置

日志由 `src/main/resources/log4j2.xml` 定义，通过 `logging.config` 指定：

```properties
logging.config=classpath:log4j2.xml
```

明文、密钥材料等敏感数据不会被写入日志；请勿在自定义适配器中记录此类数据。

### 5. WrappingKeyService（安全密钥导入，必须自行实现）

为保证密钥材料在传输过程中的安全，导入流程如下：

1. KMS 调用 `WrappingKey` 获取代理的 RSA 公钥；
2. KMS 使用 **RSA-OAEP-SHA256** 加密待导入的密钥材料；
3. KMS 调用 `Import` 提交密文，代理使用私钥解包装后导入加密机。

默认实现 `SimpleWrappingKeyService` 仅为示例，其内置密钥为空占位值，**应用会在启动时初始化失败**。请根据实际密钥管理方案自行实现 `WrappingKeyService`：

```java
public interface WrappingKeyService {
    /** 返回 Base64 编码的 RSA 公钥（X.509 SubjectPublicKeyInfo） */
    String getPublicKeyBase64();

    /** 使用 RSA-OAEP-SHA256 解包装密钥材料密文 */
    byte[] unwrap(byte[] ciphertext);
}
```

实现建议：

- 私钥应存放在 KMS、HSM 或专用密钥管理服务中，不要硬编码在代码或配置文件中。
- 替换默认实现时，请替换 `SimpleWrappingKeyService`，或将自定义实现标记为 `@Primary`。
- 解包装后的明文密钥材料在使用完毕后应及时清零，避免长期驻留内存。


## 安全注意事项

- 生产环境必须启用 HTTPS，并妥善保护 TLS 证书与私钥。
- 凭据文件、加密机 PIN、证书口令等敏感信息应通过外部配置或环境变量注入，避免提交到代码仓库。
- 定期轮换 AK/SK：先在凭据文件中加入新凭据，KMS 切换后再删除旧凭据，全程无需重启。
- 加密机不可用时，代理会返回 `InternalException`，KMS 会按重试策略重试；请确保加密机的高可用与网络连通性。
- 本 Sample 未包含生产级的高可用、限流、监控与密钥托管能力，请按实际业务需求补齐。
