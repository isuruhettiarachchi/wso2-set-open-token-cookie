package org.wso2.support.sample.adaptive.function;

import org.wso2.carbon.identity.application.authentication.framework.config.model.graph.js.JsServletResponse;

@FunctionalInterface
public interface SetOpenTokenCookieFunction {
    void setOpenTokenCookie(final JsServletResponse response, final String name, final Object... params);
}
