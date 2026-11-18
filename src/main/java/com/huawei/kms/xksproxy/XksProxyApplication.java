/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 */

package com.huawei.kms.xksproxy;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(scanBasePackages = {"com.huawei.kms.xksproxy"})
@EnableScheduling
public class XksProxyApplication {
    public static void main(String[] args) {
        SpringApplication.run(XksProxyApplication.class, args);
    }
}
