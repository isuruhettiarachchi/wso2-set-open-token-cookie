package org.wso2.support.sample.adaptive.function.internal;

import org.wso2.carbon.identity.application.authentication.framework.JsFunctionRegistry;

public final class ServiceHolder {
    private static final ServiceHolder instance = new ServiceHolder();
    private JsFunctionRegistry jsFunctionRegistry;

    private ServiceHolder() { }
    public static ServiceHolder getInstance() { return instance; }
    public JsFunctionRegistry getJsFunctionRegistry() { return jsFunctionRegistry; }
    public void setJsFunctionRegistry(final JsFunctionRegistry jsFunctionRegistry) {
        this.jsFunctionRegistry = jsFunctionRegistry;
    }
}
