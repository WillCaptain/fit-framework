/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import modelengine.fitframework.plugin.sandbox.PluginSandboxPolicy;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * ClassLoader isolation &amp; sandbox configuration for a FIT plugin.
 *
 * <p>Supports:
 * <ul>
 *   <li><b>Parent-first (default)</b>: standard JVM delegation for full compatibility.</li>
 *   <li><b>Child-first SDK isolation</b>: loads third-party dependencies bundled inside the
 *       plugin JAR / {@code FIT-INF/lib} before delegating to the host classpath, while always
 *       keeping JDK, FIT SPI, logging, and host-declared SPI prefixes parent-first so contracts
 *       never split across classloaders.</li>
 *   <li><b>Tier-1 Sandbox Policy</b>: optional {@link PluginSandboxPolicy} enforced on class
 *       definition (constant-pool bytecode inspection) and dynamic {@code loadClass}.</li>
 * </ul>
 *
 * @since 2027-01-01
 */
public final class PluginIsolationConfig {
    /** Default packages that must always resolve from the parent/host ClassLoader. */
    public static final Set<String> DEFAULT_PARENT_FIRST_PREFIXES = Set.of(
            "java.",
            "javax.",
            "jakarta.",
            "jdk.",
            "sun.",
            "com.sun.",
            "org.w3c.",
            "org.xml.",
            "org.ietf.",
            "modelengine.fitframework.",
            "org.slf4j.",
            "org.apache.logging.log4j.",
            "ch.qos.logback."
    );

    private static final PluginIsolationConfig DEFAULT = new Builder().build();

    private final String pluginName;
    private final boolean childFirst;
    private final Set<String> parentFirstPrefixes;
    private final PluginSandboxPolicy sandboxPolicy;

    private PluginIsolationConfig(Builder b) {
        this.pluginName = b.pluginName == null ? "" : b.pluginName;
        this.childFirst = b.childFirst;
        Set<String> merged = new LinkedHashSet<>(DEFAULT_PARENT_FIRST_PREFIXES);
        merged.addAll(b.extraParentFirstPrefixes);
        this.parentFirstPrefixes = Collections.unmodifiableSet(merged);
        this.sandboxPolicy = b.sandboxPolicy == null ? PluginSandboxPolicy.disabled() : b.sandboxPolicy;
    }

    /** Backward-compatible default: parent-first loading, sandbox disabled. */
    public static PluginIsolationConfig defaults() {
        return DEFAULT;
    }

    public static Builder builder() {
        return new Builder();
    }

    public String pluginName() {
        return this.pluginName;
    }

    public boolean childFirst() {
        return this.childFirst;
    }

    public Set<String> parentFirstPrefixes() {
        return this.parentFirstPrefixes;
    }

    public PluginSandboxPolicy sandboxPolicy() {
        return this.sandboxPolicy;
    }

    /** Returns {@code true} when {@code className} must delegate to the parent ClassLoader first. */
    public boolean isParentFirst(String className) {
        if (!this.childFirst || className == null) {
            return true;
        }
        for (String prefix : this.parentFirstPrefixes) {
            if (className.startsWith(prefix) || className.equals(prefix)) {
                return true;
            }
        }
        return false;
    }

    /** Fluent builder for {@link PluginIsolationConfig}. */
    public static final class Builder {
        private String pluginName = "";
        private boolean childFirst = false;
        private final Set<String> extraParentFirstPrefixes = new LinkedHashSet<>();
        private PluginSandboxPolicy sandboxPolicy = PluginSandboxPolicy.disabled();

        public Builder pluginName(String pluginName) {
            this.pluginName = pluginName == null ? "" : pluginName;
            return this;
        }

        public Builder childFirst(boolean childFirst) {
            this.childFirst = childFirst;
            return this;
        }

        public Builder parentFirstPackage(String pkgPrefix) {
            if (pkgPrefix != null && !pkgPrefix.isBlank()) {
                String p = pkgPrefix.trim();
                this.extraParentFirstPrefixes.add(p.endsWith(".") ? p : p + ".");
            }
            return this;
        }

        public Builder parentFirstPackages(Collection<String> prefixes) {
            if (prefixes != null) {
                for (String p : prefixes) {
                    this.parentFirstPackage(p);
                }
            }
            return this;
        }

        public Builder sandboxPolicy(PluginSandboxPolicy policy) {
            this.sandboxPolicy = policy == null ? PluginSandboxPolicy.disabled() : policy;
            return this;
        }

        public PluginIsolationConfig build() {
            return new PluginIsolationConfig(this);
        }
    }
}
