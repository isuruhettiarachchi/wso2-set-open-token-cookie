package org.wso2.support.sample.adaptive.function.internal;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.*;
import org.wso2.carbon.identity.application.authentication.framework.JsFunctionRegistry;
import org.wso2.carbon.identity.core.util.IdentityCoreInitializedEvent;
import org.wso2.support.sample.adaptive.function.SetOpenTokenCookieFunctionImpl;

@Component(name = "custom.adaptive.script.opentoken.bundle", immediate = true)
public class BundleComponent {
    private static final Log log = LogFactory.getLog(BundleComponent.class);

    @Activate
    protected void activate(final ComponentContext context) {
        try {
            final JsFunctionRegistry jsFunctionRegistry = ServiceHolder.getInstance().getJsFunctionRegistry();
            jsFunctionRegistry.register(JsFunctionRegistry.Subsystem.SEQUENCE_HANDLER,
                "setOpenTokenCookie", new SetOpenTokenCookieFunctionImpl());
        } catch (final Error e) {
            log.error("Unexpected error occurred while activating OpenToken cookie bundle.", e);
        }
        log.info("OpenToken cookie bundle activated.");
    }

    @Deactivate
    protected void deactivate(final ComponentContext ignored) {
        JsFunctionRegistry jsFunctionRegistry = ServiceHolder.getInstance().getJsFunctionRegistry();
        if (jsFunctionRegistry != null) {
            jsFunctionRegistry.deRegister(JsFunctionRegistry.Subsystem.SEQUENCE_HANDLER, "setOpenTokenCookie");
        }
        log.info("OpenToken cookie bundle deactivated.");
    }

    @Reference(name = "identityCoreInitializedEventService",
            service = IdentityCoreInitializedEvent.class,
            cardinality = ReferenceCardinality.MANDATORY,
            policy = ReferencePolicy.DYNAMIC,
            unbind = "unsetIdentityCoreInitializedEventService")
    protected void setIdentityCoreInitializedEventService(final IdentityCoreInitializedEvent ignored) { }
    protected void unsetIdentityCoreInitializedEventService(final IdentityCoreInitializedEvent ignored) { }

    @Reference(service = JsFunctionRegistry.class,
            cardinality = ReferenceCardinality.MANDATORY,
            policy = ReferencePolicy.DYNAMIC,
            unbind = "unsetJsFunctionRegistry")
    public void setJsFunctionRegistry(final JsFunctionRegistry jsFunctionRegistry) {
        ServiceHolder.getInstance().setJsFunctionRegistry(jsFunctionRegistry);
    }
    public void unsetJsFunctionRegistry(final JsFunctionRegistry ignored) {
        ServiceHolder.getInstance().setJsFunctionRegistry(null);
    }
}
