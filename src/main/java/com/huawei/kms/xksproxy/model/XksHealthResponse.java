/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

package com.huawei.kms.xksproxy.model;

import java.util.List;

public class XksHealthResponse {
    private String status;
    private int xksProxyFleetSize;
    private String xksProxyVendor;
    private String xksProxyModel;
    private String ekmVendor;
    private List<EkmFleetDetail> ekmFleetDetails;

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public int getXksProxyFleetSize() {
        return xksProxyFleetSize;
    }

    public void setXksProxyFleetSize(int xksProxyFleetSize) {
        this.xksProxyFleetSize = xksProxyFleetSize;
    }

    public String getXksProxyVendor() {
        return xksProxyVendor;
    }

    public void setXksProxyVendor(String xksProxyVendor) {
        this.xksProxyVendor = xksProxyVendor;
    }

    public String getXksProxyModel() {
        return xksProxyModel;
    }

    public void setXksProxyModel(String xksProxyModel) {
        this.xksProxyModel = xksProxyModel;
    }

    public String getEkmVendor() {
        return ekmVendor;
    }

    public void setEkmVendor(String ekmVendor) {
        this.ekmVendor = ekmVendor;
    }

    public List<EkmFleetDetail> getEkmFleetDetails() {
        return ekmFleetDetails;
    }

    public void setEkmFleetDetails(List<EkmFleetDetail> ekmFleetDetails) {
        this.ekmFleetDetails = ekmFleetDetails;
    }

    public static class EkmFleetDetail {
        private String id;
        private String model;
        private String healthStatus;

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public String getModel() {
            return model;
        }

        public void setModel(String model) {
            this.model = model;
        }

        public String getHealthStatus() {
            return healthStatus;
        }

        public void setHealthStatus(String healthStatus) {
            this.healthStatus = healthStatus;
        }
    }
}
