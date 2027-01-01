/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import modelengine.fitframework.log.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.URLClassLoader;
import java.util.ResourceBundle;
import java.util.concurrent.Callable;

/**
 * Cleans up JVM-global strong references and open JAR handles owned by a stopped plugin's
 * {@link URLClassLoader}, preventing file-descriptor and Metaspace leaks across hot reloads.
 *
 * @since 2027-01-01
 */
final class PluginClassLoaderCleaner {
    private static final Logger LOG = Logger.get(PluginClassLoaderCleaner.class);

    private PluginClassLoaderCleaner() {}

    static int cleanup(PluginClassLoader classLoader, String pluginName) {
        if (classLoader == null) {
            return 0;
        }
        int deregisteredDrivers = deregisterJdbcDrivers(classLoader, pluginName);
        clearResourceBundleCache(classLoader);
        flushIntrospectorCaches();
        try {
            classLoader.close();
            LOG.debug("Closed PluginClassLoader for plugin '{}' (deregistered {} JDBC driver(s)).",
                    pluginName, deregisteredDrivers);
        } catch (IOException ex) {
            LOG.warn("Failed to close PluginClassLoader for plugin '{}': {}", pluginName, ex.getMessage());
        }
        return deregisteredDrivers;
    }

    /**
     * Defines {@link PluginJdbcDriverCleaner} inside the stopping {@code PluginClassLoader} so
     * JDK's {@code @CallerSensitive} {@code DriverManager.getDrivers()} exposes drivers owned
     * by this child ClassLoader and deregisters them cleanly.
     */
    @SuppressWarnings("unchecked")
    static int deregisterJdbcDrivers(PluginClassLoader classLoader, String pluginName) {
        try (InputStream in = PluginClassLoaderCleaner.class.getResourceAsStream("PluginJdbcDriverCleaner.class")) {
            if (in == null) {
                return 0;
            }
            byte[] bytes = in.readAllBytes();
            Class<?> helperClass = classLoader.defineInternalHelper(
                    PluginJdbcDriverCleaner.class.getName(), bytes);
            Object instance = helperClass.getDeclaredConstructor().newInstance();
            int removed = ((Callable<Integer>) instance).call();
            if (removed > 0) {
                classLoader.recordDeregisteredDrivers(removed);
                LOG.debug("Deregistered {} JDBC driver(s) for unloaded plugin '{}'.", removed, pluginName);
            }
            return removed;
        } catch (Throwable ex) {
            LOG.debug("Skipping JDBC driver cleanup for plugin '{}': {}", pluginName, ex.getMessage());
            return 0;
        }
    }

    private static void clearResourceBundleCache(ClassLoader classLoader) {
        try {
            ResourceBundle.clearCache(classLoader);
        } catch (Throwable ignored) {
        }
    }

    private static void flushIntrospectorCaches() {
        try {
            Class<?> introspector = Class.forName("java.beans.Introspector");
            Method flush = introspector.getMethod("flushCaches");
            flush.invoke(null);
        } catch (Throwable ignored) {
            // java.desktop module may not be present in headless/minimal JREs
        }
    }
}
