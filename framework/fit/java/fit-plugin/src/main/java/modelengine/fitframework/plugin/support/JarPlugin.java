/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import static modelengine.fitframework.inspection.Validation.notNull;

import modelengine.fitframework.conf.Config;
import modelengine.fitframework.plugin.Plugin;
import modelengine.fitframework.plugin.PluginCategory;
import modelengine.fitframework.plugin.PluginMetadata;
import modelengine.fitframework.plugin.sandbox.PluginSandboxPolicy;
import modelengine.fitframework.protocol.jar.Jar;
import modelengine.fitframework.runtime.FitRuntime;
import modelengine.fitframework.util.StringUtils;

import java.util.List;

/**
 * 为插件提供 JAR 格式的实现。
 *
 * <p>On {@link #stop()} / {@link #dispose()}, closes the owned {@link PluginClassLoader} and
 * cleans up JDBC drivers, {@code ResourceBundle} caches, and JavaBean {@code Introspector} caches
 * to prevent file-descriptor and Metaspace leaks across hot reloads.
 *
 * @author 梁济时
 * @since 2023-01-29
 */
public final class JarPlugin extends AbstractPlugin implements Plugin {
    private static final String FIT_ROOT_DIRECTORY_NAME = "FIT-INF/";
    private static final String SHARED_DIRECTORY_NAME = FIT_ROOT_DIRECTORY_NAME + "shared";
    private static final String LIB_DIRECTORY_NAME = FIT_ROOT_DIRECTORY_NAME + "lib";
    private static final String THIRD_PARTY_DIRECTORY_NAME = FIT_ROOT_DIRECTORY_NAME + "third-party";

    private static final String CONFIG_CHILD_FIRST = "fit.plugin.isolation.child-first";
    private static final String CONFIG_PARENT_FIRST_PACKAGES = "fit.plugin.isolation.parent-first-packages";
    private static final String CONFIG_SANDBOX_MODE = "fit.plugin.sandbox.mode";
    private static final String CONFIG_SANDBOX_ALLOW_FS = "fit.plugin.sandbox.allow-filesystem";
    private static final String CONFIG_SANDBOX_ALLOW_ENV = "fit.plugin.sandbox.allow-env";

    private final Jar jar;
    private final PluginMetadata metadata;
    private final Plugin parent;
    private final PluginClassLoader pluginClassLoader;

    JarPlugin(Plugin parent, PluginMetadata metadata, Jar jar) {
        this(parent, metadata, jar, resolveIsolationConfig(parent, metadata));
    }

    JarPlugin(Plugin parent, PluginMetadata metadata, Jar jar, PluginIsolationConfig isolationConfig) {
        this.metadata = notNull(metadata, "The metadata of a JAR plugin cannot be null.");
        this.parent = notNull(parent, "The parent of a JAR plugin cannot be null.");
        this.jar = notNull(jar, "The JAR of a plugin cannot be null.");
        PluginIsolationConfig effective = isolationConfig == null
                ? PluginIsolationConfig.defaults()
                : isolationConfig;
        this.pluginClassLoader = new PluginClassLoader(parent.runtime().sharedClassLoader(), effective);
    }

    @Override
    public PluginMetadata metadata() {
        return this.metadata;
    }

    @Override
    public ClassLoader pluginClassLoader() {
        return this.pluginClassLoader;
    }

    @Override
    public FitRuntime runtime() {
        return this.parent.runtime();
    }

    @Override
    public Plugin parent() {
        return this.parent;
    }

    @Override
    protected void registerJars() {
        this.pluginClassLoader.add(NestedJarDiscovery.urlOfJar(this.jar.location()));
        NestedJarDiscovery discovery = new NestedJarDiscovery(this.jar);
        discovery.addConsumer(entry -> StringUtils.startsWithIgnoreCase(entry.name(), SHARED_DIRECTORY_NAME),
                this.runtime().registryOfSharedJars()::register);
        discovery.addConsumer(entry -> StringUtils.startsWithIgnoreCase(entry.name(), LIB_DIRECTORY_NAME),
                this.pluginClassLoader::add);
        discovery.addConsumer(entry -> StringUtils.startsWithIgnoreCase(entry.name(), THIRD_PARTY_DIRECTORY_NAME),
                this.pluginClassLoader::add);
        discovery.start();
    }

    @Override
    protected void dispose0() {
        super.dispose0();
        PluginClassLoaderCleaner.cleanup(this.pluginClassLoader, this.metadata.name());
    }

    private static PluginIsolationConfig resolveIsolationConfig(Plugin parent, PluginMetadata metadata) {
        if (parent == null || metadata == null || metadata.category() == PluginCategory.SYSTEM) {
            return PluginIsolationConfig.defaults();
        }
        FitRuntime runtime = parent.runtime();
        Config runtimeConfig = runtime == null ? null : runtime.config();
        if (runtimeConfig == null) {
            return PluginIsolationConfig.builder().pluginName(metadata.name()).build();
        }
        PluginIsolationConfig.Builder builder = PluginIsolationConfig.builder()
                .pluginName(metadata.name());

        Boolean childFirst = runtimeConfig.get(CONFIG_CHILD_FIRST, Boolean.class);
        if (Boolean.TRUE.equals(childFirst)) {
            builder.childFirst(true);
        }
        List<String> parentFirstPkgs = runtimeConfig.list(CONFIG_PARENT_FIRST_PACKAGES, String.class);
        if (parentFirstPkgs != null) {
            for (String entry : parentFirstPkgs) {
                if (entry == null) {
                    continue;
                }
                for (String token : entry.split(",")) {
                    if (StringUtils.isNotBlank(token)) {
                        builder.parentFirstPackage(token.trim());
                    }
                }
            }
        }

        String sandboxMode = runtimeConfig.get(CONFIG_SANDBOX_MODE, String.class);
        if (StringUtils.isNotBlank(sandboxMode) && !"off".equalsIgnoreCase(sandboxMode.trim())) {
            PluginSandboxPolicy base = PluginSandboxPolicy.fromMode(sandboxMode);
            if (base.isEnabled()) {
                Boolean allowFs = runtimeConfig.get(CONFIG_SANDBOX_ALLOW_FS, Boolean.class);
                Boolean allowEnv = runtimeConfig.get(CONFIG_SANDBOX_ALLOW_ENV, Boolean.class);
                if (allowFs != null || allowEnv != null) {
                    PluginSandboxPolicy.Builder sb = PluginSandboxPolicy.strictAdapterBuilder()
                            .allowFilesystem(allowFs != null ? allowFs : base.allowFilesystem())
                            .allowEnv(allowEnv != null ? allowEnv : base.allowEnv());
                    builder.sandboxPolicy(sb.build());
                } else {
                    builder.sandboxPolicy(base);
                }
            }
        }
        return builder.build();
    }
}
