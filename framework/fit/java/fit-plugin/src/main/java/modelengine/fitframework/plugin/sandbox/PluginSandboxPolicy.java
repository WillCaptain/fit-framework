/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.sandbox;

import modelengine.fitframework.plugin.sandbox.PluginSandboxViolationException.ViolationType;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Tier-1 JVM ClassLoader &amp; bytecode guardrail policy for FIT {@code USER} plugins.
 *
 * <p>Enforces two defense layers before plugin bytecode executes:
 * <ol>
 *   <li><b>Class-reference &amp; ClassLoad guard</b>: blocks dangerous APIs (process execution,
 *       {@code sun.misc.Unsafe}, {@code jdk.internal.*}, scripting/compiler escapes, custom
 *       classloaders, and optionally filesystem access) in both constant-pool references and
 *       dynamic {@code loadClass} / {@code Class.forName} calls.</li>
 *   <li><b>Method-call guard</b>: inspects constant-pool {@code Methodref} entries before
 *       {@code defineClass} to block dangerous methods on otherwise-useful JDK classes (such as
 *       {@code System.exit}, {@code System.loadLibrary}, {@code System.getenv},
 *       {@code AccessibleObject.setAccessible}, and {@code MethodHandles.privateLookupIn}) while
 *       still permitting standard Java lambdas, Streams, and {@code java.net.http.HttpClient}.</li>
 * </ol>
 *
 * <p>Note: For completely untrusted multi-tenant code, combine this in-JVM guardrail with FIT's
 * out-of-process / containerized remote execution mode.
 *
 * @since 2027-01-01
 */
public final class PluginSandboxPolicy {
    private static final Set<String> PROCESS_CLASSES = Set.of(
            "java.lang.ProcessBuilder",
            "java.lang.Process",
            "java.lang.ProcessHandle",
            "java.lang.Runtime"
    );

    private static final Set<String> NATIVE_AND_INTERNAL_PREFIXES = Set.of(
            "sun.misc.Unsafe",
            "jdk.internal.",
            "jdk.vm.",
            "java.lang.foreign.",
            "java.lang.instrument.",
            "java.lang.management.",
            "com.sun.management.",
            "javax.script.",
            "javax.tools."
    );

    private static final Set<String> CLASSLOADER_CLASSES = Set.of(
            "java.lang.ClassLoader",
            "java.net.URLClassLoader",
            "java.security.SecureClassLoader"
    );

    private static final Set<String> FILESYSTEM_CLASSES = Set.of(
            "java.io.File",
            "java.io.FileInputStream",
            "java.io.FileOutputStream",
            "java.io.FileReader",
            "java.io.FileWriter",
            "java.io.RandomAccessFile",
            "java.nio.channels.FileChannel"
    );

    private static final Set<String> FILESYSTEM_PREFIXES = Set.of(
            "java.nio.file."
    );

    private static final PluginSandboxPolicy DISABLED = new Builder().enabled(false).build();
    private static final PluginSandboxPolicy STRICT_ADAPTER = strictAdapterBuilder().build();
    private static final PluginSandboxPolicy DB_ADAPTER = strictAdapterBuilder()
            .allowFilesystem(true)
            .build();

    private final boolean enabled;
    private final boolean allowFilesystem;
    private final boolean allowEnv;
    private final Set<String> deniedExactClasses;
    private final Set<String> deniedClassPrefixes;
    private final Set<String> allowedClassPrefixes;
    private final Map<String, Set<String>> deniedMethods;

    private PluginSandboxPolicy(Builder b) {
        this.enabled = b.enabled;
        this.allowFilesystem = b.allowFilesystem;
        this.allowEnv = b.allowEnv;
        this.deniedExactClasses = Collections.unmodifiableSet(new LinkedHashSet<>(b.deniedExactClasses));
        this.deniedClassPrefixes = Collections.unmodifiableSet(new LinkedHashSet<>(b.deniedClassPrefixes));
        this.allowedClassPrefixes = Collections.unmodifiableSet(new LinkedHashSet<>(b.allowedClassPrefixes));
        Map<String, Set<String>> methodsCopy = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> e : b.deniedMethods.entrySet()) {
            methodsCopy.put(e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
        }
        this.deniedMethods = Collections.unmodifiableMap(methodsCopy);
    }

    /** Policy with all sandbox checks disabled (default for full backward compatibility). */
    public static PluginSandboxPolicy disabled() {
        return DISABLED;
    }

    /**
     * Strict preset for HTTP / REST / GraphQL / MCP adapters (e.g., Entitir VirtualSet plugins
     * and user-one org connectors): blocks process execution, JVM exit/halt, native library loads,
     * Unsafe/jdk.internal, reflection access overrides, scripting engines, host environment reads,
     * and direct filesystem I/O while allowing JDK HttpClient, Collections, Streams, and lambdas.
     */
    public static PluginSandboxPolicy strictAdapter() {
        return STRICT_ADAPTER;
    }

    /**
     * Preset for database / JDBC connectors: same protections as {@link #strictAdapter()} except
     * filesystem access is permitted (for JDBC drivers / local truststores / embedded DBs).
     */
    public static PluginSandboxPolicy dbAdapter() {
        return DB_ADAPTER;
    }

    /** Resolves a policy preset by name ({@code "off"}, {@code "strict"}, {@code "db"}). */
    public static PluginSandboxPolicy fromMode(String mode) {
        if (mode == null || mode.isBlank()) {
            return DISABLED;
        }
        return switch (mode.trim().toLowerCase(Locale.ROOT)) {
            case "strict", "http-only", "adapter" -> STRICT_ADAPTER;
            case "db", "jdbc", "relaxed" -> DB_ADAPTER;
            default -> DISABLED;
        };
    }

    public static Builder builder() {
        return new Builder();
    }

    public static Builder strictAdapterBuilder() {
        Builder b = new Builder()
                .enabled(true)
                .allowFilesystem(false)
                .allowEnv(false);
        for (String c : PROCESS_CLASSES) {
            b.denyClass(c);
        }
        for (String c : CLASSLOADER_CLASSES) {
            b.denyClass(c);
        }
        for (String p : NATIVE_AND_INTERNAL_PREFIXES) {
            b.denyClassPrefix(p);
        }
        // Dangerous methods on java.lang.System
        b.denyMethod("java.lang.System", "exit");
        b.denyMethod("java.lang.System", "load");
        b.denyMethod("java.lang.System", "loadLibrary");
        b.denyMethod("java.lang.System", "setSecurityManager");
        b.denyMethod("java.lang.System", "setProperty");
        b.denyMethod("java.lang.System", "setProperties");
        b.denyMethod("java.lang.System", "clearProperty");
        // Dangerous methods on Runtime (belt-and-suspenders alongside blocked class)
        b.denyMethod("java.lang.Runtime", "exec");
        b.denyMethod("java.lang.Runtime", "halt");
        b.denyMethod("java.lang.Runtime", "exit");
        b.denyMethod("java.lang.Runtime", "load");
        b.denyMethod("java.lang.Runtime", "loadLibrary");
        // Reflection access bypasses (allow safe read-only introspection & Java lambdas)
        b.denyMethod("java.lang.reflect.AccessibleObject", "setAccessible");
        b.denyMethod("java.lang.reflect.Field", "setAccessible");
        b.denyMethod("java.lang.reflect.Method", "setAccessible");
        b.denyMethod("java.lang.reflect.Constructor", "setAccessible");
        b.denyMethod("java.lang.invoke.MethodHandles", "privateLookupIn");
        return b;
    }

    public boolean isEnabled() {
        return this.enabled;
    }

    public boolean allowFilesystem() {
        return this.allowFilesystem;
    }

    public boolean allowEnv() {
        return this.allowEnv;
    }

    /**
     * Checks whether a plugin is permitted to load or reference {@code className} (dot notation).
     *
     * @throws PluginSandboxViolationException if forbidden.
     */
    public void checkClassAccess(String pluginName, String definingClass, String className) {
        if (!this.enabled || className == null || className.isEmpty()) {
            return;
        }
        String dotName = className.replace('/', '.');
        for (String allowed : this.allowedClassPrefixes) {
            if (dotName.equals(allowed) || dotName.startsWith(allowed)) {
                return;
            }
        }
        if (this.deniedExactClasses.contains(dotName)) {
            throw new PluginSandboxViolationException(
                    pluginName,
                    definingClass,
                    classifyClass(dotName),
                    "Plugin sandbox blocked access to class '" + dotName
                            + "' from '" + definingClass + "'.");
        }
        for (String prefix : this.deniedClassPrefixes) {
            if (dotName.equals(prefix) || dotName.startsWith(prefix)) {
                throw new PluginSandboxViolationException(
                        pluginName,
                        definingClass,
                        classifyClass(dotName),
                        "Plugin sandbox blocked access to class '" + dotName
                                + "' (matched prefix '" + prefix + "') from '" + definingClass + "'.");
            }
        }
        if (!this.allowFilesystem) {
            if (FILESYSTEM_CLASSES.contains(dotName)) {
                throw new PluginSandboxViolationException(
                        pluginName,
                        definingClass,
                        ViolationType.BLOCKED_FILESYSTEM,
                        "Plugin sandbox blocked filesystem class '" + dotName
                                + "' from '" + definingClass + "' (allowFilesystem=false).");
            }
            for (String fsPrefix : FILESYSTEM_PREFIXES) {
                if (dotName.startsWith(fsPrefix)) {
                    throw new PluginSandboxViolationException(
                            pluginName,
                            definingClass,
                            ViolationType.BLOCKED_FILESYSTEM,
                            "Plugin sandbox blocked filesystem API '" + dotName
                                    + "' from '" + definingClass + "' (allowFilesystem=false).");
                }
            }
        }
    }

    /**
     * Checks whether a plugin class is permitted to invoke {@code ownerClass#methodName}.
     *
     * @throws PluginSandboxViolationException if forbidden.
     */
    public void checkMethodCall(String pluginName, String definingClass, String ownerClass, String methodName) {
        if (!this.enabled || ownerClass == null || methodName == null) {
            return;
        }
        String dotOwner = ownerClass.replace('/', '.');
        if (!this.allowEnv && "java.lang.System".equals(dotOwner) && "getenv".equals(methodName)) {
            throw new PluginSandboxViolationException(
                    pluginName,
                    definingClass,
                    ViolationType.BLOCKED_ENV,
                    "Plugin sandbox blocked System.getenv() call in '" + definingClass
                            + "' (pass credentials through plugin config instead of reading host env).");
        }
        Set<String> blocked = this.deniedMethods.get(dotOwner);
        if (blocked != null && (blocked.contains(methodName) || blocked.contains("*"))) {
            throw new PluginSandboxViolationException(
                    pluginName,
                    definingClass,
                    classifyMethod(dotOwner, methodName),
                    "Plugin sandbox blocked call to " + dotOwner + "#" + methodName
                            + "() in '" + definingClass + "'.");
        }
    }

    private static ViolationType classifyClass(String dotName) {
        if (dotName.startsWith("sun.misc.Unsafe") || dotName.startsWith("java.lang.foreign.")) {
            return ViolationType.BLOCKED_NATIVE_LOAD;
        }
        if (dotName.startsWith("java.lang.reflect.")) {
            return ViolationType.BLOCKED_REFLECTION;
        }
        return ViolationType.BLOCKED_CLASS;
    }

    private static ViolationType classifyMethod(String dotOwner, String methodName) {
        if ("load".equals(methodName) || "loadLibrary".equals(methodName)) {
            return ViolationType.BLOCKED_NATIVE_LOAD;
        }
        if ("setAccessible".equals(methodName) || "privateLookupIn".equals(methodName)) {
            return ViolationType.BLOCKED_REFLECTION;
        }
        return ViolationType.BLOCKED_METHOD_CALL;
    }

    /** Fluent builder for {@link PluginSandboxPolicy}. */
    public static final class Builder {
        private boolean enabled = true;
        private boolean allowFilesystem = false;
        private boolean allowEnv = false;
        private final Set<String> deniedExactClasses = new LinkedHashSet<>();
        private final Set<String> deniedClassPrefixes = new LinkedHashSet<>();
        private final Set<String> allowedClassPrefixes = new LinkedHashSet<>();
        private final Map<String, Set<String>> deniedMethods = new LinkedHashMap<>();

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public Builder allowFilesystem(boolean allowFilesystem) {
            this.allowFilesystem = allowFilesystem;
            return this;
        }

        public Builder allowEnv(boolean allowEnv) {
            this.allowEnv = allowEnv;
            return this;
        }

        public Builder denyClass(String fqcn) {
            if (fqcn != null && !fqcn.isBlank()) {
                this.deniedExactClasses.add(fqcn.trim().replace('/', '.'));
            }
            return this;
        }

        public Builder denyClassPrefix(String prefix) {
            if (prefix != null && !prefix.isBlank()) {
                this.deniedClassPrefixes.add(prefix.trim().replace('/', '.'));
            }
            return this;
        }

        public Builder allowClassPrefix(String prefix) {
            if (prefix != null && !prefix.isBlank()) {
                this.allowedClassPrefixes.add(prefix.trim().replace('/', '.'));
            }
            return this;
        }

        public Builder denyMethod(String ownerClass, String methodName) {
            Objects.requireNonNull(ownerClass, "ownerClass");
            Objects.requireNonNull(methodName, "methodName");
            String norm = ownerClass.trim().replace('/', '.');
            this.deniedMethods.computeIfAbsent(norm, k -> new LinkedHashSet<>()).add(methodName.trim());
            return this;
        }

        public PluginSandboxPolicy build() {
            return new PluginSandboxPolicy(this);
        }
    }
}
