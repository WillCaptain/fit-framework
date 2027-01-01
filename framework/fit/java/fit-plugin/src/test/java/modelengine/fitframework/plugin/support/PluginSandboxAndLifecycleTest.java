/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import modelengine.fitframework.conf.Config;
import modelengine.fitframework.plugin.Plugin;
import modelengine.fitframework.plugin.PluginCategory;
import modelengine.fitframework.plugin.PluginMetadata;
import modelengine.fitframework.plugin.sandbox.PluginExecutionGuard;
import modelengine.fitframework.plugin.sandbox.PluginSandboxPolicy;
import modelengine.fitframework.plugin.sandbox.PluginSandboxViolationException;
import modelengine.fitframework.plugin.sandbox.PluginSandboxViolationException.ViolationType;
import modelengine.fitframework.protocol.jar.Jar;
import modelengine.fitframework.runtime.FitRuntime;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Driver;
import java.sql.DriverManager;
import java.time.Duration;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeoutException;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Tests for {@link PluginClassLoader} child-first isolation, Tier-1 bytecode/class-load sandboxing,
 * {@link PluginExecutionGuard} timeouts, and {@link JarPlugin} disposal / JDBC driver cleanup.
 */
@DisplayName("Plugin ClassLoader isolation, Tier-1 sandbox, and disposal hygiene")
class PluginSandboxAndLifecycleTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("Strict adapter sandbox allows normal HTTP + lambda + stream code and preserves CodeSource")
    void strictSandboxAllowsCleanAdapterWithLambdasAndHttpClient() throws Exception {
        Path jar = compileToJar("clean-adapter.jar", "org.example.plugin.CleanAdapter", """
                package org.example.plugin;
                import java.net.http.HttpClient;
                import java.time.Duration;
                import java.util.List;
                import java.util.stream.Collectors;
                public class CleanAdapter {
                    public String run() {
                        HttpClient client = HttpClient.newBuilder()
                                .connectTimeout(Duration.ofSeconds(5))
                                .build();
                        long now = System.currentTimeMillis();
                        List<String> items = List.of("a", "bb", "ccc").stream()
                                .filter(s -> s.length() >= 2)
                                .map(String::toUpperCase)
                                .collect(Collectors.toList());
                        return client.version().name() + ":" + (now > 0) + ":" + String.join(",", items);
                    }
                }
                """);

        PluginIsolationConfig cfg = PluginIsolationConfig.builder()
                .pluginName("clean-adapter")
                .sandboxPolicy(PluginSandboxPolicy.strictAdapter())
                .build();
        try (PluginClassLoader loader = new PluginClassLoader(getClass().getClassLoader(), cfg)) {
            loader.add(jar.toUri().toURL());
            Class<?> cls = loader.loadClass("org.example.plugin.CleanAdapter");
            Object instance = cls.getDeclaredConstructor().newInstance();
            Object result = cls.getMethod("run").invoke(instance);
            assertThat(String.valueOf(result)).endsWith(":true:BB,CCC");
            assertThat(cls.getProtectionDomain().getCodeSource()).isNotNull();
            assertThat(cls.getProtectionDomain().getCodeSource().getLocation()).isEqualTo(jar.toUri().toURL());
        }
    }

    @Test
    @DisplayName("Strict sandbox blocks System.exit, ProcessBuilder, Runtime.exec, getenv, loadLibrary, reflection, and Files")
    void strictSandboxBlocksDangerousApisBeforeExecution() throws Exception {
        assertSandboxBlocks("exit.jar", "org.example.evil.ExitPlugin", """
                package org.example.evil;
                public class ExitPlugin {
                    public void boom() { System.exit(1); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_METHOD_CALL);

        assertSandboxBlocks("proc.jar", "org.example.evil.ProcPlugin", """
                package org.example.evil;
                public class ProcPlugin {
                    public Object boom() { return new ProcessBuilder("sh", "-c", "id"); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_CLASS);

        assertSandboxBlocks("runtime.jar", "org.example.evil.RuntimePlugin", """
                package org.example.evil;
                public class RuntimePlugin {
                    public Object boom() throws Exception { return Runtime.getRuntime().exec(new String[]{"id"}); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_CLASS);

        assertSandboxBlocks("env.jar", "org.example.evil.EnvPlugin", """
                package org.example.evil;
                public class EnvPlugin {
                    public String steal() { return System.getenv("OPENAI_API_KEY"); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_ENV);

        assertSandboxBlocks("jni.jar", "org.example.evil.NativePlugin", """
                package org.example.evil;
                public class NativePlugin {
                    public void load() { System.loadLibrary("evil"); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_NATIVE_LOAD);

        assertSandboxBlocks("refl.jar", "org.example.evil.ReflPlugin", """
                package org.example.evil;
                import java.lang.reflect.Field;
                public class ReflPlugin {
                    public void hack(Field f) { f.setAccessible(true); }
                }
                """, PluginSandboxPolicy.strictAdapter(), ViolationType.BLOCKED_REFLECTION);

        Path fsJar = compileToJar("fs.jar", "org.example.evil.FsPlugin", """
                package org.example.evil;
                import java.nio.file.Files;
                import java.nio.file.Path;
                public class FsPlugin {
                    public boolean check() { return Files.exists(Path.of(".")); }
                }
                """);
        // Blocked in strictAdapter (allowFilesystem=false)
        try (PluginClassLoader strictLoader = new PluginClassLoader(
                getClass().getClassLoader(),
                PluginIsolationConfig.builder()
                        .pluginName("fs-strict")
                        .sandboxPolicy(PluginSandboxPolicy.strictAdapter())
                        .build())) {
            strictLoader.add(fsJar.toUri().toURL());
            assertThatThrownBy(() -> strictLoader.loadClass("org.example.evil.FsPlugin"))
                    .isInstanceOf(PluginSandboxViolationException.class)
                    .extracting(e -> ((PluginSandboxViolationException) e).violationType())
                    .isEqualTo(ViolationType.BLOCKED_FILESYSTEM);
        }
        // Allowed in dbAdapter (allowFilesystem=true)
        try (PluginClassLoader dbLoader = new PluginClassLoader(
                getClass().getClassLoader(),
                PluginIsolationConfig.builder()
                        .pluginName("fs-db")
                        .sandboxPolicy(PluginSandboxPolicy.dbAdapter())
                        .build())) {
            dbLoader.add(fsJar.toUri().toURL());
            Class<?> cls = dbLoader.loadClass("org.example.evil.FsPlugin");
            assertThat(cls.getMethod("check").invoke(cls.getDeclaredConstructor().newInstance())).isEqualTo(true);
        }
    }

    @Test
    @DisplayName("Strict sandbox blocks dynamic Class.forName of forbidden classes")
    void strictSandboxBlocksDynamicClassLoad() throws Exception {
        try (PluginClassLoader loader = new PluginClassLoader(
                getClass().getClassLoader(),
                PluginIsolationConfig.builder()
                        .pluginName("dyn-test")
                        .sandboxPolicy(PluginSandboxPolicy.strictAdapter())
                        .build())) {
            assertThatThrownBy(() -> loader.loadClass("java.lang.ProcessBuilder"))
                    .isInstanceOf(PluginSandboxViolationException.class);
            assertThatThrownBy(() -> loader.loadClass("sun.misc.Unsafe"))
                    .isInstanceOf(PluginSandboxViolationException.class);
            assertThatThrownBy(() -> loader.loadClass("javax.script.ScriptEngineManager"))
                    .isInstanceOf(PluginSandboxViolationException.class);
        }
    }

    @Test
    @DisplayName("Child-first isolation resolves plugin SDK before host while keeping SPI packages parent-first")
    void childFirstLoadsPluginVersionBeforeHostWhileKeepingSpiParentFirst() throws Exception {
        Path hostJar = compileToJar("host-sdk.jar", "com.acme.sdk.VersionTag", """
                package com.acme.sdk;
                public class VersionTag {
                    public static String version() { return "host-v1"; }
                }
                """);
        Path pluginJar = compileToJar("plugin-sdk.jar", "com.acme.sdk.VersionTag", """
                package com.acme.sdk;
                public class VersionTag {
                    public static String version() { return "plugin-v2"; }
                }
                """);
        Path spiHostJar = compileToJar("spi-host.jar", "org.twelve.spi.SharedContract", """
                package org.twelve.spi;
                public class SharedContract {
                    public static String origin() { return "host-spi"; }
                }
                """);
        Path spiShadowJar = compileToJar("spi-shadow.jar", "org.twelve.spi.SharedContract", """
                package org.twelve.spi;
                public class SharedContract {
                    public static String origin() { return "plugin-shadow"; }
                }
                """);

        try (PluginClassLoader parentLoader = new PluginClassLoader(getClass().getClassLoader())) {
            parentLoader.add(hostJar.toUri().toURL());
            parentLoader.add(spiHostJar.toUri().toURL());

            // 1. Default parent-first -> gets host-v1
            try (PluginClassLoader parentFirst = new PluginClassLoader(parentLoader)) {
                parentFirst.add(pluginJar.toUri().toURL());
                Class<?> c = parentFirst.loadClass("com.acme.sdk.VersionTag");
                assertThat(c.getMethod("version").invoke(null)).isEqualTo("host-v1");
            }

            // 2. Child-first with org.twelve.spi parent-first -> SDK gets plugin-v2, SPI stays host-spi
            PluginIsolationConfig cfg = PluginIsolationConfig.builder()
                    .pluginName("erp-connector")
                    .childFirst(true)
                    .parentFirstPackage("org.twelve.spi")
                    .build();
            try (PluginClassLoader childFirst = new PluginClassLoader(parentLoader, cfg)) {
                childFirst.add(pluginJar.toUri().toURL());
                childFirst.add(spiShadowJar.toUri().toURL());
                Class<?> sdkCls = childFirst.loadClass("com.acme.sdk.VersionTag");
                assertThat(sdkCls.getMethod("version").invoke(null)).isEqualTo("plugin-v2");
                assertThat(sdkCls.getClassLoader()).isSameAs(childFirst);

                Class<?> spiCls = childFirst.loadClass("org.twelve.spi.SharedContract");
                assertThat(spiCls.getMethod("origin").invoke(null)).isEqualTo("host-spi");
                assertThat(spiCls.getClassLoader()).isSameAs(parentLoader);
            }
        }
    }

    @Test
    @DisplayName("JarPlugin.dispose closes PluginClassLoader, deregisters plugin JDBC drivers, and respects category")
    void jarPluginDisposeClosesClassLoaderAndDeregistersJdbcDrivers() throws Exception {
        Path driverJar = compileToJar("fake-jdbc-plugin.jar", "org.example.jdbc.FakePluginDriver", """
                package org.example.jdbc;
                import java.sql.*;
                import java.util.Properties;
                import java.util.logging.Logger;
                public class FakePluginDriver implements Driver {
                    public static void registerSelf() throws SQLException {
                        DriverManager.registerDriver(new FakePluginDriver());
                    }
                    public static boolean isRegisteredInDriverManager() {
                        var e = DriverManager.getDrivers();
                        while (e.hasMoreElements()) {
                            if (e.nextElement() instanceof FakePluginDriver) return true;
                        }
                        return false;
                    }
                    public Connection connect(String url, Properties info) { return null; }
                    public boolean acceptsURL(String url) { return false; }
                    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) { return new DriverPropertyInfo[0]; }
                    public int getMajorVersion() { return 1; }
                    public int getMinorVersion() { return 0; }
                    public boolean jdbcCompliant() { return false; }
                    public Logger getParentLogger() { return Logger.getGlobal(); }
                }
                """);

        FitRuntime runtime = mock(FitRuntime.class);
        Config config = mock(Config.class);
        when(runtime.sharedClassLoader()).thenReturn(getClass().getClassLoader());
        when(runtime.config()).thenReturn(config);
        when(config.get("fit.plugin.isolation.child-first", Boolean.class)).thenReturn(true);
        when(config.get("fit.plugin.sandbox.mode", String.class)).thenReturn("strict");

        Plugin parent = mock(Plugin.class);
        when(parent.runtime()).thenReturn(runtime);

        PluginMetadata userMeta = mock(PluginMetadata.class);
        when(userMeta.name()).thenReturn("user-jdbc-plugin");
        when(userMeta.category()).thenReturn(PluginCategory.USER);

        PluginMetadata sysMeta = mock(PluginMetadata.class);
        when(sysMeta.name()).thenReturn("system-builtin");
        when(sysMeta.category()).thenReturn(PluginCategory.SYSTEM);

        Jar jar = Jar.from(driverJar.toUri().toURL());

        // SYSTEM plugin is never restricted by USER sandbox mode
        JarPlugin sysPlugin = new JarPlugin(parent, sysMeta, jar);
        PluginClassLoader sysLoader = (PluginClassLoader) sysPlugin.pluginClassLoader();
        assertThat(sysLoader.isolationConfig().sandboxPolicy().isEnabled()).isFalse();
        assertThat(sysLoader.isolationConfig().childFirst()).isFalse();
        sysPlugin.dispose();
        assertThat(sysLoader.isClosed()).isTrue();

        // USER plugin picks up child-first + strict sandbox from runtime config and cleans up on dispose
        JarPlugin userPlugin = new JarPlugin(parent, userMeta, jar);
        PluginClassLoader userLoader = (PluginClassLoader) userPlugin.pluginClassLoader();
        assertThat(userLoader.isolationConfig().sandboxPolicy().isEnabled()).isTrue();
        assertThat(userLoader.isolationConfig().childFirst()).isTrue();

        userLoader.add(driverJar.toUri().toURL());
        Class<?> drvCls = userLoader.loadClass("org.example.jdbc.FakePluginDriver");
        drvCls.getMethod("registerSelf").invoke(null);
        assertThat(drvCls.getMethod("isRegisteredInDriverManager").invoke(null)).isEqualTo(true);

        userPlugin.dispose();
        assertThat(userLoader.isClosed()).isTrue();
        assertThat(userLoader.deregisteredDriverCount()).isEqualTo(1);
        assertThat(drvCls.getMethod("isRegisteredInDriverManager").invoke(null)).isEqualTo(false);
    }

    @Test
    @DisplayName("PluginExecutionGuard enforces timeouts and binds context classloader")
    void executionGuardEnforcesTimeoutAndContextClassLoader() throws Exception {
        try (PluginExecutionGuard guard = new PluginExecutionGuard(Duration.ofMillis(120));
             PluginClassLoader loader = new PluginClassLoader(getClass().getClassLoader())) {
            ClassLoader observed = guard.execute("fast-plugin", loader, () -> Thread.currentThread().getContextClassLoader());
            assertThat(observed).isSameAs(loader);

            Callable<String> hung = () -> {
                Thread.sleep(5000);
                return "never";
            };
            assertThatThrownBy(() -> guard.execute("slow-plugin", loader, Duration.ofMillis(80), hung))
                    .isInstanceOf(TimeoutException.class)
                    .hasMessageContaining("slow-plugin");
        }
    }

    private void assertSandboxBlocks(
            String jarName,
            String fqcn,
            String source,
            PluginSandboxPolicy policy,
            ViolationType expectedType) throws Exception {
        Path jar = compileToJar(jarName, fqcn, source);
        try (PluginClassLoader loader = new PluginClassLoader(
                getClass().getClassLoader(),
                PluginIsolationConfig.builder().pluginName(jarName).sandboxPolicy(policy).build())) {
            loader.add(jar.toUri().toURL());
            assertThatThrownBy(() -> loader.loadClass(fqcn))
                    .isInstanceOf(PluginSandboxViolationException.class)
                    .extracting(e -> ((PluginSandboxViolationException) e).violationType())
                    .isEqualTo(expectedType);
        }
    }

    private Path compileToJar(String jarName, String fqcn, String source) throws Exception {
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertThat(javac).as("JDK javac must be available").isNotNull();
        Path work = Files.createTempDirectory(this.tempDir, "compile-");
        Path srcDir = work.resolve("src");
        Path outDir = work.resolve("out");
        Files.createDirectories(outDir);
        Path srcFile = srcDir.resolve(fqcn.replace('.', '/') + ".java");
        Files.createDirectories(srcFile.getParent());
        Files.writeString(srcFile, source, StandardCharsets.UTF_8);

        try (StandardJavaFileManager fm = javac.getStandardFileManager(null, null, StandardCharsets.UTF_8)) {
            boolean ok = javac.getTask(
                    null, fm, null, List.of("-d", outDir.toString()), null,
                    fm.getJavaFileObjectsFromPaths(List.of(srcFile))).call();
            assertThat(ok).as("javac failed for " + fqcn).isTrue();
        }

        Path jarPath = this.tempDir.resolve(jarName);
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(jarPath));
             var walk = Files.walk(outDir)) {
            for (Path p : walk.filter(Files::isRegularFile).toList()) {
                String entryName = outDir.relativize(p).toString().replace('\\', '/');
                jos.putNextEntry(new JarEntry(entryName));
                jos.write(Files.readAllBytes(p));
                jos.closeEntry();
            }
        }
        return jarPath;
    }
}
