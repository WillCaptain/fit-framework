/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import modelengine.fitframework.plugin.sandbox.BytecodeSandboxVerifier;
import modelengine.fitframework.plugin.sandbox.PluginSandboxPolicy;

import java.io.IOException;
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.security.CodeSource;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * 为插件提供类加载器。
 *
 * <p>Supports optional child-first third-party SDK isolation ({@link PluginIsolationConfig}) and
 * Tier-1 bytecode &amp; class-load sandboxing ({@link PluginSandboxPolicy}) while keeping default
 * behavior 100% backward-compatible with standard parent-first delegation.
 *
 * @author 梁济时
 * @author 季聿阶
 * @since 2022-06-29
 */
public class PluginClassLoader extends URLClassLoader {
    static {
        ClassLoader.registerAsParallelCapable();
    }

    private final PluginIsolationConfig isolationConfig;
    private volatile boolean closed;
    private volatile int deregisteredDriverCount;

    /**
     * 使用默认（父优先、无沙箱）配置创建插件类加载器。
     *
     * @param parent 表示父类加载器的 {@link ClassLoader}。
     */
    public PluginClassLoader(ClassLoader parent) {
        this(parent, PluginIsolationConfig.defaults());
    }

    /**
     * 使用指定的隔离与沙箱配置创建插件类加载器。
     *
     * @param parent 表示父类加载器的 {@link ClassLoader}。
     * @param isolationConfig 表示插件类隔离与沙箱配置的 {@link PluginIsolationConfig}。
     */
    public PluginClassLoader(ClassLoader parent, PluginIsolationConfig isolationConfig) {
        super(new URL[0], parent);
        this.isolationConfig = isolationConfig == null ? PluginIsolationConfig.defaults() : isolationConfig;
        this.closed = false;
    }

    /**
     * 向插件类加载器中添加一个 URL。
     *
     * @param url 表示待添加的 {@link URL}。
     */
    public void add(URL url) {
        this.addURL(url);
    }

    /** Returns the active isolation &amp; sandbox configuration of this classloader. */
    public PluginIsolationConfig isolationConfig() {
        return this.isolationConfig;
    }

    /** Returns {@code true} after {@link #close()} has been invoked on this classloader. */
    public boolean isClosed() {
        return this.closed;
    }

    /** Returns the number of plugin-owned JDBC drivers deregistered during cleanup. */
    public int deregisteredDriverCount() {
        return this.deregisteredDriverCount;
    }

    void recordDeregisteredDrivers(int count) {
        this.deregisteredDriverCount += count;
    }

    /**
     * Defines an internal FIT cleanup helper class directly inside this ClassLoader (bypassing
     * parent delegation) so {@code @CallerSensitive} JDK APIs such as {@code DriverManager}
     * observe this ClassLoader as the caller.
     */
    Class<?> defineInternalHelper(String binaryName, byte[] bytecode) {
        Class<?> existing = this.findLoadedClass(binaryName);
        if (existing != null) {
            return existing;
        }
        return this.defineClass(binaryName, bytecode, 0, bytecode.length);
    }

    @Override
    public void close() throws IOException {
        this.closed = true;
        super.close();
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        synchronized (this.getClassLoadingLock(name)) {
            Class<?> loaded = this.findLoadedClass(name);
            if (loaded != null) {
                if (resolve) {
                    this.resolveClass(loaded);
                }
                return loaded;
            }

            PluginSandboxPolicy policy = this.isolationConfig.sandboxPolicy();
            if (policy.isEnabled()) {
                policy.checkClassAccess(this.isolationConfig.pluginName(), name, name);
            }

            if (this.isolationConfig.childFirst() && !this.isolationConfig.isParentFirst(name)) {
                try {
                    Class<?> child = this.findClass(name);
                    if (resolve) {
                        this.resolveClass(child);
                    }
                    return child;
                } catch (ClassNotFoundException ignored) {
                    // Fall through to parent delegation
                }
                Class<?> fromParent = this.loadFromParent(name);
                if (resolve) {
                    this.resolveClass(fromParent);
                }
                return fromParent;
            }

            return super.loadClass(name, resolve);
        }
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        PluginSandboxPolicy policy = this.isolationConfig.sandboxPolicy();
        if (!policy.isEnabled()) {
            return super.findClass(name);
        }
        String resourcePath = name.replace('.', '/') + ".class";
        URL resourceUrl = this.findResource(resourcePath);
        if (resourceUrl == null) {
            throw new ClassNotFoundException(name);
        }
        byte[] bytes;
        try (InputStream in = resourceUrl.openStream()) {
            bytes = in.readAllBytes();
        } catch (IOException ex) {
            throw new ClassNotFoundException("Failed to read bytecode for " + name, ex);
        }
        BytecodeSandboxVerifier.verify(this.isolationConfig.pluginName(), name, bytes, policy);

        int lastDot = name.lastIndexOf('.');
        if (lastDot > 0) {
            String pkgName = name.substring(0, lastDot);
            if (this.getDefinedPackage(pkgName) == null) {
                try {
                    this.definePackage(pkgName, null, null, null, null, null, null, null);
                } catch (IllegalArgumentException ignored) {
                    // Already defined concurrently
                }
            }
        }
        URL codeLoc = resolveCodeSourceUrl(resourceUrl, resourcePath);
        CodeSource codeSource = codeLoc == null ? null : new CodeSource(codeLoc, (Certificate[]) null);
        return this.defineClass(name, bytes, 0, bytes.length, codeSource);
    }

    @Override
    public URL getResource(String name) {
        if (this.isolationConfig.childFirst() && name != null && !"META-INF/MANIFEST.MF".equals(name)) {
            URL local = this.findResource(name);
            if (local != null) {
                return local;
            }
        }
        return super.getResource(name);
    }

    @Override
    public Enumeration<URL> getResources(String name) throws IOException {
        if (!this.isolationConfig.childFirst() || name == null || "META-INF/MANIFEST.MF".equals(name)) {
            return super.getResources(name);
        }
        List<URL> combined = new ArrayList<>();
        Enumeration<URL> local = this.findResources(name);
        while (local.hasMoreElements()) {
            combined.add(local.nextElement());
        }
        ClassLoader parent = this.getParent();
        if (parent != null) {
            Enumeration<URL> parentRes = parent.getResources(name);
            while (parentRes.hasMoreElements()) {
                URL u = parentRes.nextElement();
                if (!combined.contains(u)) {
                    combined.add(u);
                }
            }
        }
        return Collections.enumeration(combined);
    }

    private Class<?> loadFromParent(String name) throws ClassNotFoundException {
        ClassLoader parent = this.getParent();
        if (parent != null) {
            return parent.loadClass(name);
        }
        return Class.forName(name, false, null);
    }

    private static URL resolveCodeSourceUrl(URL resourceUrl, String resourcePath) {
        String ext = resourceUrl.toExternalForm();
        if ("jar".equalsIgnoreCase(resourceUrl.getProtocol())) {
            int sep = ext.indexOf("!/");
            if (sep > 4) {
                try {
                    return URI.create(ext.substring(4, sep)).toURL();
                } catch (IllegalArgumentException | MalformedURLException ignored) {
                    return resourceUrl;
                }
            }
        }
        if (ext.endsWith(resourcePath)) {
            try {
                return URI.create(ext.substring(0, ext.length() - resourcePath.length())).toURL();
            } catch (IllegalArgumentException | MalformedURLException ignored) {
                return resourceUrl;
            }
        }
        return resourceUrl;
    }
}
